//! Banner nativo Win32 del agente de sesion: respaldo cuando ni wgpu ni OpenGL llegan a crear la
//! interfaz egui (equipos sin aceleracion grafica). Usa la ventana compartida
//! `native_banner::NativeBanner` y reproduce lo que hace `banner::BannerApp`: mismos textos,
//! cerrar o minimizar equivale a pulsar el boton (kill-switch), ventanas del hilo registradas en la
//! `ProtectedWindowGuard`, rectangulo protegido en la compuerta, banner reafirmado encima y la senal
//! `ui_ready` solo con el banner pintado, visible y el atajo global armado.
//!
//! El banner no tiene ciclo propio: el agente lo atiende en su bucle de mensajes con un
//! temporizador del hilo y con el despertar que publican el banner y el atajo (`PostMessageW`).
//! Los eventos del banner solo se anotan en banderas del hilo; aqui se leen en el ciclo, sin ningun
//! estado prestado por el procedimiento de ventana.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use input_win::ProtectedWindowGuard;
use tokio::sync::watch;
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetMessageW, KillTimer, MSG, PostMessageW, SetTimer, TranslateMessage,
    WM_APP, WM_TIMER,
};

use crate::agent::{BannerInfo, KillSwitch, LocalStop};
use crate::banner::{BANNER_TITLE, RAISE_INTERVAL, controller_text, ready_to_signal};
use crate::gate::SessionGate;
use crate::native_banner::{self, BannerEvents, BannerState, NativeBanner, Wake};
use crate::session_clock::SessionClock;
use crate::win::{self, KillSwitchHotkey};
use crate::window_registry::WindowRegistry;

/// Despertar del ciclo desde el banner (sus eventos) y desde el hilo del atajo.
const WM_AGENT_WAKE: u32 = WM_APP + 1;

/// Mensaje que dispara un ciclo de trabajo: el temporizador del hilo propio (sin ventana) o el
/// despertar dirigido al banner. Cualquier otro mensaje se despacha sin mas.
fn is_cycle_message(message: u32, hwnd: isize, wparam: usize, banner: isize, timer: usize) -> bool {
    (message == WM_TIMER && hwnd == 0 && wparam == timer)
        || (message == WM_AGENT_WAKE && hwnd == banner && banner != 0)
}

/// Lo que ve un ciclo del banner.
#[derive(Debug, Clone, Copy)]
struct Observation {
    events: BannerEvents,
    state: BannerState,
    /// El banner ya se vio visible alguna vez.
    shown: bool,
    /// El kill-switch ya se pulso por la vigilancia del estado de la ventana.
    watch_fired: bool,
    /// Pintados reales con contenido desde que se puso el primer texto.
    paints: u32,
    hotkey_armed: bool,
    ready_sent: bool,
}

/// Lo que decide un ciclo del banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Plan {
    /// Pulsar el kill-switch.
    revoke: bool,
    /// Tras la vigilancia del estado de la ventana (no por un evento).
    watch_revoke: bool,
    /// El banner ya se vio visible.
    shown: bool,
    /// Publicar `ui_ready`.
    signal_ready: bool,
    /// La ventana ya no existe: termina el bucle.
    quit: bool,
}

/// La ventana nativa se muestra al crearse; eframe la presenta tras su primer cuadro y por eso
/// `ready_to_signal` pide dos. El primer pintado real con contenido de la nativa ya equivale a ese
/// segundo cuadro.
fn native_ready(paints: u32, visible: bool, hotkey_armed: bool) -> bool {
    ready_to_signal(paints.saturating_add(1), visible, hotkey_armed)
}

/// Decision de un ciclo: cerrar, minimizar o pulsar el boton equivalen al kill-switch (los eventos
/// se anotaron sin prestamos, antes de este punto). Con la ventana inexistente, minimizada o, una vez
/// mostrada, oculta, tambien se revoca (una sola vez). `ui_ready` solo sale con la ventana visible,
/// no minimizada, pintada y el atajo armado, y nunca en un ciclo que revoca.
fn plan(o: &Observation) -> Plan {
    let event = o.events.button_clicked || o.events.close_requested || o.events.minimize_requested;
    let on_screen = o.state.exists && o.state.visible && !o.state.iconic;
    let bad_state = !o.state.exists || o.state.iconic || (o.shown && !o.state.visible);
    let watch_revoke = bad_state && !o.watch_fired;
    let revoke = event || watch_revoke;
    Plan {
        revoke,
        watch_revoke,
        shown: o.shown || on_screen,
        signal_ready: !revoke && !o.ready_sent && native_ready(o.paints, on_screen, o.hotkey_armed),
        quit: !o.state.exists,
    }
}

/// Despertar para otros hilos y para el procedimiento del banner: solo `PostMessageW` con el HWND
/// como entero (0 hasta que existe la ventana y tras destruirla).
fn banner_wake(target: &Arc<AtomicIsize>) -> Wake {
    let target = Arc::clone(target);
    Arc::new(move || {
        let raw = target.load(Ordering::SeqCst);
        if raw != 0 {
            // SAFETY: PostMessageW es seguro entre hilos; con la ventana ya destruida solo falla.
            let _ = unsafe {
                PostMessageW(
                    Some(native_banner::hwnd(raw)),
                    WM_AGENT_WAKE,
                    WPARAM(0),
                    LPARAM(0),
                )
            };
        }
    })
}

/// Temporizador del hilo (sin ventana): entrega `WM_TIMER` con `hwnd` nulo al bucle de mensajes.
struct ThreadTimer(usize);

impl ThreadTimer {
    fn start() -> Result<Self, String> {
        let period = u32::try_from(RAISE_INTERVAL.as_millis()).unwrap_or(250);
        // SAFETY: sin ventana ni procedimiento: el sistema solo publica `WM_TIMER` en la cola.
        let id = unsafe { SetTimer(None, 0, period, None) };
        if id == 0 {
            return Err("SetTimer fallo".to_string());
        }
        Ok(Self(id))
    }
}

impl Drop for ThreadTimer {
    fn drop(&mut self) {
        // SAFETY: temporizador de este hilo; si ya no existe, el error se ignora.
        let _ = unsafe { KillTimer(None, self.0) };
    }
}

/// Estado del banner nativo y de lo que lo rodea, en el hilo de la UI.
struct Pump {
    info: Arc<Mutex<BannerInfo>>,
    kill: KillSwitch,
    gate: SessionGate,
    guard: ProtectedWindowGuard,
    registry: WindowRegistry,
    hotkey: KillSwitchHotkey,
    banner: NativeBanner,
    ui_ready: watch::Sender<bool>,
    last_raise: Instant,
    /// Pintados del banner antes de su primer texto (no cuentan).
    paints_base: Option<u32>,
    shown: bool,
    watch_fired: bool,
}

impl Pump {
    /// Un ciclo de trabajo. Devuelve `false` cuando la ventana ya no existe.
    fn cycle(&mut self) -> bool {
        let now = Instant::now();
        let events = NativeBanner::take_events();
        let info = self.info.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let clock = info
            .started_at
            .map(|started| SessionClock::start(started).label(now));
        self.banner.set_content(
            &controller_text(&info),
            clock.as_deref(),
            &self.hotkey.description(),
        );
        let paints = self.banner.paints();
        let base = *self.paints_base.get_or_insert(paints);

        // Ventanas del hilo en la guardia, banner encima y centrado, rectangulo protegido.
        self.registry.sync(&win::thread_windows(), &self.guard);
        if self.last_raise.elapsed() >= RAISE_INTERVAL {
            self.last_raise = now;
            if let Some(rect) = self.banner.raise() {
                self.gate.update_protected_rect(rect);
            }
        }

        let decision = plan(&Observation {
            events,
            state: self.banner.state(),
            shown: self.shown,
            watch_fired: self.watch_fired,
            paints: paints.saturating_sub(base),
            hotkey_armed: self.hotkey.is_armed(),
            ready_sent: *self.ui_ready.borrow(),
        });
        self.shown = decision.shown;
        if decision.revoke {
            self.watch_fired |= decision.watch_revoke;
            self.kill.trigger(LocalStop::KillSwitch);
        }
        if decision.signal_ready {
            self.ui_ready.send_replace(true);
        }
        !decision.quit
    }

    /// Salida del bucle: revoca, retira las ventanas de la guardia y suelta atajo y banner.
    fn close(self) {
        let Self {
            kill,
            guard,
            mut registry,
            hotkey,
            banner,
            ..
        } = self;
        kill.trigger(LocalStop::KillSwitch);
        registry.clear(&guard);
        drop(hotkey);
        drop(banner);
    }
}

/// Bucle de mensajes del hilo: se despachan todos (tambien los de ventanas de winit que dejaron los
/// intentos egui fallidos); los del ciclo no llegan a ningun procedimiento de ventana.
fn message_loop(pump: &mut Pump, banner: isize, timer: usize) {
    let mut msg = MSG::default();
    // SAFETY: `msg` es un MSG valido y exclusivo durante cada llamada.
    unsafe {
        while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
            if is_cycle_message(
                msg.message,
                msg.hwnd.0 as isize,
                msg.wParam.0,
                banner,
                timer,
            ) {
                if !pump.cycle() {
                    break;
                }
                continue;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

/// Abre el banner nativo y lo atiende hasta que termina el bucle. `Err` si no se pudo crear (el
/// llamador revoca y sigue con el flujo fatal); en ese caso no queda ninguna ventana, atajo ni
/// temporizador.
pub fn run(
    info: Arc<Mutex<BannerInfo>>,
    kill: KillSwitch,
    gate: SessionGate,
    guard: ProtectedWindowGuard,
    ui_ready: watch::Sender<bool>,
) -> Result<(), String> {
    native_banner::remove_raw_input()?;
    let timer = ThreadTimer::start()?;
    let target = Arc::new(AtomicIsize::new(0));
    let wake = banner_wake(&target);
    let banner = NativeBanner::create(BANNER_TITLE, wake.clone())?;
    let hwnd = banner.hwnd();
    target.store(hwnd, Ordering::SeqCst);
    let on_press = kill.clone();
    // El atajo corre en su hilo y revoca sin esperar a la UI; despues despierta el ciclo.
    let hotkey = KillSwitchHotkey::arm(
        wake,
        Arc::new(move || on_press.trigger(LocalStop::KillSwitch)),
    );
    // Sin ningun atajo registrado no hay kill-switch completo: la sesion no sigue (falla cerrado).
    if !hotkey.is_armed() {
        kill.trigger(LocalStop::HotkeyUnavailable);
    }
    let mut pump = Pump {
        info,
        kill,
        gate,
        guard,
        registry: WindowRegistry::new(),
        hotkey,
        banner,
        ui_ready,
        last_raise: Instant::now() - RAISE_INTERVAL,
        paints_base: None,
        shown: false,
        watch_fired: false,
    };
    // Primer ciclo antes de bombear mensajes: texto, registro en la guardia y rectangulo protegido.
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if pump.cycle() {
            // La ventana ya existe y la sesion no se activa hasta que el banner se pinte.
            awawa_diag::stage(awawa_diag::Stage::UiReady);
            awawa_diag::recapture_modules();
            message_loop(&mut pump, hwnd, timer.0);
        }
    }));
    // Pase lo que pase en el bucle: primero se revoca y se suelta todo, y despues se relanza un
    // panico (propio o atrapado en el procedimiento del banner).
    target.store(0, Ordering::SeqCst);
    pump.close();
    drop(timer);
    let panic: Option<Box<dyn Any + Send>> = outcome.err().or_else(NativeBanner::take_panic);
    if let Some(payload) = panic {
        resume_unwind(payload);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::WindowsAndMessaging::{
        BN_CLICKED, SC_CLOSE, SC_MINIMIZE, WM_CLOSE, WM_COMMAND, WM_SYSCOMMAND,
    };

    const VISIBLE: BannerState = BannerState {
        exists: true,
        visible: true,
        iconic: false,
    };

    fn quiet() -> Observation {
        Observation {
            events: BannerEvents::default(),
            state: VISIBLE,
            shown: true,
            watch_fired: false,
            paints: 1,
            hotkey_armed: true,
            ready_sent: false,
        }
    }

    /// Traduce mensajes Win32 del banner a eventos, como su procedimiento de ventana.
    fn events_of(messages: &[(u32, usize, isize)]) -> BannerEvents {
        let mut events = BannerEvents::default();
        for (msg, wparam, lparam) in messages {
            match native_banner::banner_message(*msg, *wparam, *lparam) {
                Some(native_banner::BannerMsg::Button) => events.button_clicked = true,
                Some(native_banner::BannerMsg::Close) => events.close_requested = true,
                Some(native_banner::BannerMsg::Minimize) => events.minimize_requested = true,
                None => {}
            }
        }
        events
    }

    #[test]
    fn cerrar_minimizar_o_pulsar_el_boton_revocan_en_el_mismo_ciclo() {
        let clic = usize::from(native_banner::BANNER_BUTTON_ID) | ((BN_CLICKED as usize) << 16);
        let casos: [(&str, (u32, usize, isize)); 4] = [
            ("WM_CLOSE", (WM_CLOSE, 0, 0)),
            ("SC_CLOSE", (WM_SYSCOMMAND, SC_CLOSE as usize, 0)),
            ("SC_MINIMIZE", (WM_SYSCOMMAND, SC_MINIMIZE as usize, 0)),
            ("boton", (WM_COMMAND, clic, 0x1234)),
        ];
        for (nombre, mensaje) in casos {
            let decision = plan(&Observation {
                events: events_of(&[mensaje]),
                ..quiet()
            });
            assert!(decision.revoke, "{nombre}");
            assert!(
                !decision.watch_revoke,
                "{nombre}: es un evento, no la vigilancia"
            );
            assert!(
                !decision.signal_ready,
                "{nombre}: un ciclo que revoca no senala la UI"
            );
            assert!(!decision.quit, "{nombre}: el banner no se cierra");
        }
    }

    #[test]
    fn otros_mensajes_del_banner_no_revocan() {
        let events = events_of(&[
            (WM_SYSCOMMAND, 0xF010, 0),
            (WM_COMMAND, 1, 0),
            (WM_COMMAND, 2, 0),
        ]);
        assert_eq!(events, BannerEvents::default());
        assert!(!plan(&Observation { events, ..quiet() }).revoke);
    }

    #[test]
    fn la_vigilancia_revoca_una_sola_vez_con_el_banner_minimizado_oculto_o_inexistente() {
        let minimizado = BannerState {
            iconic: true,
            ..VISIBLE
        };
        let oculto = BannerState {
            visible: false,
            ..VISIBLE
        };
        let inexistente = BannerState {
            exists: false,
            visible: false,
            iconic: false,
        };
        for (nombre, state, shown) in [
            ("minimizado", minimizado, true),
            ("minimizado sin haberse mostrado", minimizado, false),
            ("oculto tras mostrarse", oculto, true),
            ("inexistente", inexistente, false),
        ] {
            let p = plan(&Observation {
                state,
                shown,
                ..quiet()
            });
            assert!(p.revoke && p.watch_revoke, "{nombre}");
            let otra = plan(&Observation {
                state,
                shown,
                watch_fired: true,
                ..quiet()
            });
            assert!(!otra.revoke, "{nombre}: no se repite");
        }
        assert!(
            plan(&Observation {
                state: inexistente,
                ..quiet()
            })
            .quit
        );
        assert!(!plan(&quiet()).quit);
        // Antes de mostrarse, un banner oculto aun no es una revocacion.
        let antes = plan(&Observation {
            state: oculto,
            shown: false,
            ..quiet()
        });
        assert!(!antes.revoke && !antes.shown);
    }

    #[test]
    fn el_banner_visible_queda_marcado_como_mostrado() {
        let p = plan(&Observation {
            shown: false,
            ..quiet()
        });
        assert!(p.shown && !p.revoke);
    }

    #[test]
    fn ui_ready_exige_pintado_real_ventana_visible_y_atajo_armado() {
        assert!(!native_ready(0, true, true), "sin pintar");
        assert!(!native_ready(1, false, true), "no visible");
        assert!(!native_ready(1, true, false), "sin atajo");
        assert!(native_ready(1, true, true));
        assert!(native_ready(5, true, true));

        let listo = plan(&quiet());
        assert!(listo.signal_ready);
        let sin_pintar = plan(&Observation {
            paints: 0,
            ..quiet()
        });
        assert!(!sin_pintar.signal_ready);
        let sin_atajo = plan(&Observation {
            hotkey_armed: false,
            ..quiet()
        });
        assert!(!sin_atajo.signal_ready);
        let ya_enviada = plan(&Observation {
            ready_sent: true,
            ..quiet()
        });
        assert!(!ya_enviada.signal_ready);
        let minimizada = plan(&Observation {
            state: BannerState {
                iconic: true,
                ..VISIBLE
            },
            ..quiet()
        });
        assert!(!minimizada.signal_ready);
    }

    #[test]
    fn solo_el_temporizador_propio_y_el_despertar_del_banner_disparan_un_ciclo() {
        assert!(is_cycle_message(WM_TIMER, 0, 7, 100, 7));
        assert!(
            !is_cycle_message(WM_TIMER, 0, 8, 100, 7),
            "otro temporizador"
        );
        assert!(
            !is_cycle_message(WM_TIMER, 55, 7, 100, 7),
            "temporizador de otra ventana"
        );
        assert!(is_cycle_message(WM_AGENT_WAKE, 100, 0, 100, 7));
        assert!(
            !is_cycle_message(WM_AGENT_WAKE, 55, 0, 100, 7),
            "despertar de otra ventana"
        );
        assert!(!is_cycle_message(WM_AGENT_WAKE, 0, 0, 0, 7), "sin banner");
        assert!(!is_cycle_message(WM_CLOSE, 100, 0, 100, 7));
    }

    #[test]
    fn el_despertar_sin_ventana_no_hace_nada() {
        let target = Arc::new(AtomicIsize::new(0));
        let wake = banner_wake(&target);
        wake();
    }
}
