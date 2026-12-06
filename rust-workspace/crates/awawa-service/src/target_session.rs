//! Decision pura de la sesion de Windows que atiende el acceso desatendido.
//!
//! Regla: si la consola tiene usuario, es la consola (comportamiento historico). Si la consola
//! esta ausente o sin usuario (`ERROR_NO_TOKEN`: servidor, equipo sin monitor o solo Escritorio
//! Remoto), se usa la UNICA sesion activa (`WTSActive`) con usuario; si hay varias o ninguna, no hay
//! sesion objetivo. Cualquier otro error al consultar la consola, o una enumeracion fallida,
//! tampoco deja sesion objetivo. La consulta de Windows vive en [`crate::agent_launcher`].

use crate::session_tracker::WTS_NO_SESSION;

/// `ERROR_NO_TOKEN`: `WTSQueryUserToken` falla asi cuando la sesion no tiene usuario.
pub const ERROR_NO_TOKEN: u32 = 1008;
/// `WTS_CONNECTSTATE_CLASS::WTSActive`.
pub const WTS_ACTIVE: i32 = 0;

/// Estado de la sesion de consola.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleState {
    /// `WTSGetActiveConsoleSessionId` devolvio `0xFFFFFFFF`.
    Absent,
    /// Sesion de consola con usuario.
    WithUser(u32),
    /// Sesion de consola sin usuario (`ERROR_NO_TOKEN`).
    NoUser(u32),
    /// Otro error Win32 al consultar el usuario de la consola.
    Failed(u32),
}

impl ConsoleState {
    /// Clasifica la sesion de consola (`console_id`) a partir del resultado de pedir su token:
    /// `Ok` o `Err(codigo Win32)`.
    pub fn classify(console_id: u32, user_token: impl FnOnce(u32) -> Result<(), u32>) -> Self {
        if console_id == WTS_NO_SESSION {
            return Self::Absent;
        }
        match user_token(console_id) {
            Ok(()) => Self::WithUser(console_id),
            Err(ERROR_NO_TOKEN) => Self::NoUser(console_id),
            Err(code) => Self::Failed(code),
        }
    }
}

/// Sesion enumerada por `WTSEnumerateSessionsW`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WtsSession {
    pub id: u32,
    /// `WTS_CONNECTSTATE_CLASS`.
    pub state: i32,
}

/// Elige la sesion objetivo. `enumerate` solo se invoca si la consola esta ausente o sin usuario
/// (`None` = fallo de enumeracion) y `has_user` solo para las candidatas activas.
pub fn pick_target_session(
    console: ConsoleState,
    enumerate: impl FnOnce() -> Option<Vec<WtsSession>>,
    mut has_user: impl FnMut(u32) -> bool,
) -> Option<u32> {
    let console_id = match console {
        ConsoleState::WithUser(id) => return Some(id),
        ConsoleState::Failed(_) => return None,
        ConsoleState::NoUser(id) => id,
        ConsoleState::Absent => WTS_NO_SESSION,
    };
    let sessions = enumerate()?;
    let mut candidates = sessions
        .iter()
        .filter(|s| s.state == WTS_ACTIVE && s.id != 0 && s.id != console_id)
        .map(|s| s.id)
        .filter(|&id| has_user(id));
    let first = candidates.next()?;
    candidates.next().is_none().then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WTS_DISCONNECTED: i32 = 4;
    const WTS_LISTEN: i32 = 6;

    fn s(id: u32, state: i32) -> WtsSession {
        WtsSession { id, state }
    }

    /// Ejecuta la decision; `with_user` son las sesiones cuyo usuario es obtenible.
    fn pick(
        console: ConsoleState,
        sessions: Option<Vec<WtsSession>>,
        with_user: &[u32],
    ) -> Option<u32> {
        pick_target_session(console, || sessions, |id| with_user.contains(&id))
    }

    #[test]
    fn consola_con_usuario_gana_sobre_las_rdp_y_no_enumera() {
        let r = pick_target_session(
            ConsoleState::WithUser(1),
            || panic!("no debe enumerar"),
            |_| panic!("no debe consultar usuarios"),
        );
        assert_eq!(r, Some(1));
    }

    #[test]
    fn consola_sin_usuario_y_una_rdp_activa_usa_la_rdp() {
        let list = vec![s(0, WTS_ACTIVE), s(1, WTS_ACTIVE), s(3, WTS_ACTIVE)];
        assert_eq!(pick(ConsoleState::NoUser(1), Some(list), &[3]), Some(3));
    }

    #[test]
    fn consola_sin_usuario_y_dos_rdp_activas_rechaza() {
        let list = vec![s(1, WTS_ACTIVE), s(3, WTS_ACTIVE), s(4, WTS_ACTIVE)];
        assert_eq!(pick(ConsoleState::NoUser(1), Some(list), &[3, 4]), None);
    }

    #[test]
    fn consola_ausente_y_una_rdp_activa_usa_la_rdp() {
        let list = vec![s(0, WTS_ACTIVE), s(2, WTS_ACTIVE)];
        assert_eq!(pick(ConsoleState::Absent, Some(list), &[2]), Some(2));
    }

    #[test]
    fn la_sesion_0_activa_con_usuario_se_excluye() {
        let list = vec![s(0, WTS_ACTIVE)];
        assert_eq!(pick(ConsoleState::Absent, Some(list), &[0]), None);
        let list = vec![s(0, WTS_ACTIVE), s(2, WTS_ACTIVE)];
        assert_eq!(pick(ConsoleState::Absent, Some(list), &[0, 2]), Some(2));
    }

    #[test]
    fn la_consola_en_la_enumeracion_no_cuenta_doble() {
        // Consola 1 sin usuario figura activa en la lista: se excluye, queda solo la RDP 3.
        let list = vec![s(1, WTS_ACTIVE), s(3, WTS_ACTIVE)];
        assert_eq!(pick(ConsoleState::NoUser(1), Some(list), &[1, 3]), Some(3));
        // Sin RDP, la consola sola no es candidata.
        let list = vec![s(1, WTS_ACTIVE)];
        assert_eq!(pick(ConsoleState::NoUser(1), Some(list), &[1]), None);
    }

    #[test]
    fn desconectadas_y_escucha_se_ignoran() {
        let list = vec![
            s(2, WTS_DISCONNECTED),
            s(65536, WTS_LISTEN),
            s(3, WTS_ACTIVE),
        ];
        assert_eq!(
            pick(ConsoleState::NoUser(1), Some(list), &[2, 65536, 3]),
            Some(3)
        );
    }

    #[test]
    fn activa_sin_usuario_se_ignora() {
        let list = vec![s(2, WTS_ACTIVE), s(3, WTS_ACTIVE)];
        assert_eq!(pick(ConsoleState::NoUser(1), Some(list), &[3]), Some(3));
        let list = vec![s(2, WTS_ACTIVE)];
        assert_eq!(pick(ConsoleState::NoUser(1), Some(list), &[]), None);
    }

    #[test]
    fn consola_con_otro_error_no_enumera_y_no_hay_sesion() {
        let r = pick_target_session(
            ConsoleState::Failed(5),
            || panic!("no debe enumerar"),
            |_| panic!("no debe consultar usuarios"),
        );
        assert_eq!(r, None);
    }

    #[test]
    fn enumeracion_fallida_no_deja_sesion() {
        assert_eq!(pick(ConsoleState::NoUser(1), None, &[3]), None);
        assert_eq!(pick(ConsoleState::Absent, None, &[3]), None);
    }

    #[test]
    fn clasifica_la_consola_segun_su_token() {
        assert_eq!(
            ConsoleState::classify(WTS_NO_SESSION, |_| panic!("sin consola no se consulta")),
            ConsoleState::Absent
        );
        assert_eq!(
            ConsoleState::classify(1, |_| Ok(())),
            ConsoleState::WithUser(1)
        );
        assert_eq!(
            ConsoleState::classify(1, |_| Err(ERROR_NO_TOKEN)),
            ConsoleState::NoUser(1)
        );
        assert_eq!(
            ConsoleState::classify(1, |_| Err(5)),
            ConsoleState::Failed(5)
        );
    }
}
