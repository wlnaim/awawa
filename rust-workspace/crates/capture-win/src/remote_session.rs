//! Detección de sesión remota (RDP): DXGI Desktop Duplication no está disponible allí y se
//! captura directamente con GDI.

use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::GetCurrentProcessId;
use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION};
use windows::core::w;

/// Decide si la sesión es remota. `sm_remote_session` es `GetSystemMetrics(SM_REMOTESESSION)`;
/// `glass_session_id` es el DWORD `GlassSessionId` de Terminal Server y `own_session_id` la
/// sesión del proceso. Sin alguno de los dos números no hay evidencia de sesión remota.
fn decide_remote_session(
    sm_remote_session: i32,
    glass_session_id: Option<u32>,
    own_session_id: Option<u32>,
) -> bool {
    if sm_remote_session != 0 {
        return true;
    }
    match (glass_session_id, own_session_id) {
        (Some(glass), Some(own)) => glass != own,
        _ => false,
    }
}

/// `true` si el proceso corre en una sesión de Escritorio remoto.
pub(crate) fn is_remote_session() -> bool {
    // SAFETY: consulta de métrica del sistema sin punteros.
    let sm_remote_session = unsafe { GetSystemMetrics(SM_REMOTESESSION) };
    if sm_remote_session != 0 {
        return true;
    }
    decide_remote_session(sm_remote_session, glass_session_id(), own_session_id())
}

fn glass_session_id() -> Option<u32> {
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: `value` y `size` son destinos locales válidos para un DWORD (4 bytes).
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Control\Terminal Server"),
            w!("GlassSessionId"),
            RRF_RT_REG_DWORD,
            None,
            Some((&mut value as *mut u32).cast()),
            Some(&mut size),
        )
    };
    status.is_ok().then_some(value)
}

fn own_session_id() -> Option<u32> {
    let mut session = 0u32;
    // SAFETY: `session` es un destino local válido.
    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) }
        .ok()
        .map(|()| session)
}

#[cfg(test)]
mod tests {
    use super::decide_remote_session;

    #[test]
    fn remote_session_decision_table() {
        // (SM_REMOTESESSION, GlassSessionId, sesión propia, esperado)
        let cases = [
            (1, None, None, true),
            (1, Some(1), Some(1), true),
            (0, Some(2), Some(2), false),
            (0, Some(1), Some(2), true),
            (0, Some(0), Some(0), false),
            (0, None, Some(2), false),
            (0, Some(1), None, false),
            (0, None, None, false),
        ];
        for (metric, glass, own, expected) in cases {
            assert_eq!(
                decide_remote_session(metric, glass, own),
                expected,
                "SM_REMOTESESSION={metric} glass={glass:?} own={own:?}"
            );
        }
    }
}
