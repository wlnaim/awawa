//! Agente de sesion del acceso desatendido. Lo lanza el servicio (SYSTEM) con el token del usuario
//! de la sesion autorizada en `winsta0\default`:
//!
//! `awawa-session-agent --pipe \\.\pipe\Awawa.agent.<32 hex>`
//!
//! Abre la pipe del servicio (`GENERIC_READ | FILE_WRITE_DATA`), espera `Start` y solo entonces
//! activa la compuerta con `ApprovedActiveSession::for_session_agent`. Captura con
//! `ConsentGatedCapturer::open_windows()` e inyecta con `windows_input_dispatcher(guard)`, siempre
//! detras de la `SessionGate` del host (escritorio seguro, heartbeat, ventanas protegidas y
//! liberacion de teclas). Muestra el banner con el kill-switch mientras vive.
//!
//! Sin `--pipe` valido, o si la pipe no abre, sale sin capturar ni mostrar nada (falla cerrado).
//! `--once` hace un solo sondeo del escritorio de entrada e imprime el resultado (diagnostico).
//! `--restore-desktop` devuelve el escritorio que dejo optimizado un agente que murio en plena sesion
//! y sale, sin ventana ni captura (lo lanza el servicio).

#[cfg(not(target_os = "windows"))]
fn main() {
    eprintln!("awawa-session-agent solo esta disponible en Windows");
    std::process::exit(1);
}

#[cfg(target_os = "windows")]
#[path = "../../../awawa-host/src/backends.rs"]
#[allow(dead_code)]
mod backends;
#[cfg(target_os = "windows")]
#[path = "../../../awawa-host/src/banner_geometry.rs"]
#[allow(dead_code)]
mod banner_geometry;
#[cfg(target_os = "windows")]
#[path = "../../../awawa-host/src/gate.rs"]
#[allow(dead_code)]
mod gate;
#[cfg(target_os = "windows")]
#[path = "../../../awawa-host/src/native/banner.rs"]
#[allow(dead_code)]
mod native_banner;
#[cfg(target_os = "windows")]
#[path = "../../../awawa-host/src/net.rs"]
#[allow(dead_code)]
mod net;
#[cfg(target_os = "windows")]
#[path = "../../../awawa-host/src/session_clock.rs"]
#[allow(dead_code)]
mod session_clock;
#[cfg(target_os = "windows")]
#[path = "../../../awawa-host/src/win.rs"]
#[allow(dead_code)]
mod win;
#[cfg(target_os = "windows")]
#[path = "../../../awawa-host/src/window_registry.rs"]
#[allow(dead_code)]
mod window_registry;

#[cfg(target_os = "windows")]
#[path = "awawa-session-agent/agent.rs"]
mod agent;
#[cfg(target_os = "windows")]
#[path = "awawa-session-agent/banner.rs"]
mod banner;
#[cfg(target_os = "windows")]
#[path = "awawa-session-agent/native.rs"]
mod native;

// Vulkan fuera del binario: su driver puede terminar el proceso al enumerar adaptadores.
#[cfg(target_os = "windows")]
const _: () = {
    let compiled = wgpu::Instance::enabled_backend_features();
    assert!(!compiled.contains(wgpu::Backends::VULKAN));
    assert!(compiled.contains(wgpu::Backends::DX12));
};

/// Fallo de la interfaz: texto de causa para el diagnostico, que reune las causas de todos los
/// intentos.
#[cfg(target_os = "windows")]
struct UiFailure {
    cause: String,
    /// Ambos motores fallaron antes de crear la aplicacion: queda la interfaz nativa.
    before_app: bool,
}

/// Resultado de un intento de `eframe::run_native`, reducido a lo que decide el reintento.
#[cfg(target_os = "windows")]
enum Attempt {
    Done,
    /// Fallo antes de crear la aplicacion.
    Init(eframe::Error),
    /// Fallo con la aplicacion ya creada.
    Runtime(eframe::Error),
}

/// Clasifica el resultado de `run_native`: cualquier error con la aplicacion ya creada es de
/// ejecucion; antes de crearla es de inicializacion y habilita el reintento.
#[cfg(target_os = "windows")]
fn classify(result: eframe::Result, created: bool) -> Attempt {
    match result {
        Ok(()) => Attempt::Done,
        Err(e) if created => Attempt::Runtime(e),
        Err(e) => Attempt::Init(e),
    }
}

/// Texto de causa cuando ambos motores fallan al iniciar: la causa mas reciente (OpenGL) primero,
/// porque `awawa_diag` trunca el campo de error.
#[cfg(target_os = "windows")]
fn init_cause_text(wgpu: &str, glow: &str) -> String {
    format!("OpenGL: {glow}; wgpu: {wgpu}")
}

/// Cadena de intentos: wgpu primero; OpenGL solo si wgpu fallo sin crear la aplicacion. Ningun
/// intento revoca nada: la revocacion es definitiva y solo corresponde al resultado final.
#[cfg(target_os = "windows")]
fn run_chain(mut attempt: impl FnMut(eframe::Renderer) -> Attempt) -> Result<(), UiFailure> {
    let wgpu = match attempt(eframe::Renderer::Wgpu) {
        Attempt::Done => return Ok(()),
        Attempt::Runtime(error) => {
            return Err(UiFailure {
                cause: error.to_string(),
                before_app: false,
            });
        }
        Attempt::Init(error) => error,
    };
    match attempt(eframe::Renderer::Glow) {
        Attempt::Done => Ok(()),
        Attempt::Runtime(error) => Err(UiFailure {
            cause: error.to_string(),
            before_app: false,
        }),
        Attempt::Init(error) => Err(UiFailure {
            cause: init_cause_text(&wgpu.to_string(), &error.to_string()),
            before_app: true,
        }),
    }
}

/// Causa combinada cuando tampoco se pudo crear la interfaz nativa: la mas reciente primero, porque
/// `awawa_diag` trunca el campo de error.
#[cfg(target_os = "windows")]
fn native_failure_text(native: &str, graphics: &str) -> String {
    format!("nativa: {native}; {graphics}")
}

/// Si ni wgpu ni OpenGL llegaron a crear la aplicacion, el banner nativo Win32. Un fallo con la
/// aplicacion ya creada no lo abre.
#[cfg(target_os = "windows")]
fn with_native_fallback(
    graphics: Result<(), UiFailure>,
    native: impl FnOnce() -> Result<(), String>,
) -> Result<(), UiFailure> {
    match graphics {
        Err(failure) if failure.before_app => native().map_err(|cause| UiFailure {
            cause: native_failure_text(&cause, &failure.cause),
            ..failure
        }),
        other => other,
    }
}

/// Interfaz completa: cadena wgpu, OpenGL y banner nativo. Al terminar se revoca una sola vez: con
/// el kill-switch si el banner se cerro, o con `HotkeyUnavailable` si no hubo interfaz (devuelve
/// entonces la causa para el diagnostico fatal).
#[cfg(target_os = "windows")]
fn run_ui(
    attempt: impl FnMut(eframe::Renderer) -> Attempt,
    native: impl FnOnce() -> Result<(), String>,
    kill: &agent::KillSwitch,
) -> Option<String> {
    match with_native_fallback(run_chain(attempt), native) {
        Ok(()) => {
            kill.trigger(agent::LocalStop::KillSwitch);
            None
        }
        Err(failure) => {
            kill.trigger(agent::LocalStop::HotkeyUnavailable);
            Some(failure.cause)
        }
    }
}

/// Solo depuracion: `AWAWA_AGENT_UI=native` trata los intentos wgpu y OpenGL como fallidos de
/// inicializacion sin ejecutarlos, para abrir el banner nativo en un equipo con GPU. No existe en
/// release.
#[cfg(all(target_os = "windows", debug_assertions))]
fn forced_init_failure(renderer: eframe::Renderer) -> Option<Attempt> {
    std::env::var("AWAWA_AGENT_UI")
        .is_ok_and(|v| v == "native")
        .then(|| {
            Attempt::Init(eframe::Error::AppCreation(
                format!("forzado por AWAWA_AGENT_UI=native (solo debug, {renderer})").into(),
            ))
        })
}

#[cfg(all(target_os = "windows", not(debug_assertions)))]
fn forced_init_failure(_renderer: eframe::Renderer) -> Option<Attempt> {
    None
}

/// Salida del proceso una vez revocada la compuerta: restaura el escritorio, registra (`report` puede
/// esperar a la red) y termina.
#[cfg(target_os = "windows")]
fn exit_agent(code: i32, report: impl FnOnce()) -> ! {
    capture_win::desktop_tuning::shutdown();
    report();
    std::process::exit(code)
}

#[cfg(target_os = "windows")]
fn main() {
    use std::sync::{Arc, Mutex};

    use awawa_protocol::DesktopSessionMonitor;
    use awawa_service::input_desktop::probe_input_desktop;
    use capture_win::ConsentGatedCapturer;
    use capture_win::desktop_tuning::{self, LogonRecovery};
    use input_win::{ProtectedWindowGuard, windows_input_dispatcher};

    use crate::agent::{AgentConfig, AgentExit, BannerInfo, KillSwitch, open_service_pipe};
    use crate::backends::{CaptureSource, protected_window_focused};
    use crate::gate::SessionGate;
    use crate::net::{VideoSource, VideoSourceFactory};

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--once") {
        let first = probe_input_desktop();
        let monitor = DesktopSessionMonitor::new(first);
        println!(
            "input_desktop={first:?} state={:?} capture_allowed={} input_allowed={}",
            monitor.state(),
            monitor.capture_allowed(),
            monitor.input_allowed()
        );
        return;
    }
    if args == ["--restore-desktop"] {
        desktop_tuning::restore_desktop(LogonRecovery::Service);
        return;
    }
    let pipe_name = match args.as_slice() {
        [flag, name] if flag == "--pipe" => name.clone(),
        _ => {
            eprintln!("uso: awawa-session-agent --pipe <nombre> (lo lanza el servicio)");
            std::process::exit(2);
        }
    };
    awawa_diag::init(awawa_diag::Config {
        product: awawa_diag::Product::SessionAgent,
        version: env!("CARGO_PKG_VERSION"),
        mode: awawa_diag::Mode::FailureOnly,
        trail_dir: None,
    });
    let pipe = match open_service_pipe(&pipe_name) {
        Ok(file) => file,
        Err(e) => {
            eprintln!("awawa-session-agent: no se pudo abrir la pipe del servicio: {e}");
            // Aun no existe el kill-switch: no hay revocacion que preceder. Sin el nombre de la pipe.
            awawa_diag::fatal(awawa_diag::Stage::CliParsed, &e.to_string());
            awawa_diag::finish();
            std::process::exit(3);
        }
    };

    // Lo que haya dejado un agente anterior que murio en plena sesion.
    desktop_tuning::recover();

    let guard = ProtectedWindowGuard::new();
    // Unica via de inyeccion real: el despachador con consentimiento, guardia y heartbeat.
    let gate = SessionGate::new(Box::new(windows_input_dispatcher(guard.clone())));
    let (kill, local_stop) = KillSwitch::new(gate.clone());
    // La sesion solo se activa cuando el banner esta pintado con el atajo global armado.
    let (ui_ready_tx, ui_ready) = tokio::sync::watch::channel(false);
    let info = Arc::new(Mutex::new(BannerInfo::default()));
    let video: VideoSourceFactory = Arc::new(|| {
        let capturer = ConsentGatedCapturer::open_windows().map_err(|e| {
            if e == capture_win::CaptureError::NoDisplayAttached {
                capture_win::NO_DISPLAY_OPERATOR_NOTICE.to_string()
            } else {
                format!("{e:?}")
            }
        })?;
        // Antes del primer fotograma; nunca falla.
        let tuning = desktop_tuning::optimize(LogonRecovery::Service);
        let source = CaptureSource::new(capturer, crate::backends::probe_input_desktop, tuning)?;
        Ok(Box::new(source) as Box<dyn VideoSource>)
    });
    let focus_guard = guard.clone();
    let config = AgentConfig {
        gate: gate.clone(),
        video,
        keyboard_blocked: Arc::new(move || protected_window_focused(&focus_guard)),
        banner: info.clone(),
        local_stop,
        ui_ready,
        ui_ready_timeout: agent::UI_READY_TIMEOUT,
        display_available: capture_win::display_available,
    };

    // La pipe y la sesion viven en su propio hilo: al terminar, el proceso sale sin esperar a la UI.
    let spawned = std::thread::Builder::new()
        .name("agent-pipe".to_string())
        .spawn(move || {
            let (code, failure) = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime.block_on(async move {
                    use std::os::windows::io::IntoRawHandle;
                    // SAFETY: manejador de pipe recien abierto con FILE_FLAG_OVERLAPPED, cuyo
                    // unico dueno pasa a ser tokio.
                    let client = unsafe {
                        tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(
                            pipe.into_raw_handle(),
                        )
                    };
                    match client {
                        Ok(client) => {
                            let exit = agent::run_agent(client, config).await;
                            // Texto fijo: el motivo de `Failed` puede traer el detalle de la
                            // captura y hoy no se imprime ni se registra en ningun lado.
                            let failure = matches!(exit, AgentExit::Failed(_)).then_some((
                                awawa_diag::Stage::UiReady,
                                "el agente de sesion termino con fallo (detalle omitido)",
                            ));
                            (exit.code(), failure)
                        }
                        Err(_) => (
                            4,
                            Some((
                                awawa_diag::Stage::CliParsed,
                                "no se pudo adoptar la pipe del servicio",
                            )),
                        ),
                    }
                }),
                Err(_) => (
                    5,
                    Some((
                        awawa_diag::Stage::CliParsed,
                        "no se pudo crear el entorno asincrono del agente",
                    )),
                ),
            };
            // `run_agent` ya dejo la compuerta revocada: aqui no hay revocacion que preceder.
            exit_agent(code, || {
                if let Some((stage, text)) = failure {
                    awawa_diag::fatal(stage, text);
                }
                awawa_diag::finish();
            });
        });
    if spawned.is_err() {
        // Ninguna revocacion pendiente: la sesion nunca se activa sin el hilo de la pipe.
        awawa_diag::fatal(
            awawa_diag::Stage::CliParsed,
            "no se pudo crear el hilo de la pipe del agente",
        );
        awawa_diag::finish();
        std::process::exit(5);
    }

    awawa_diag::stage(awawa_diag::Stage::GuiInit);
    // Cada intento recibe sus propios clones: el creador de la aplicacion los consume y un intento
    // fallido no deja nada revocado.
    let fatal = run_ui(
        |renderer| {
            if let Some(forced) = forced_init_failure(renderer) {
                return forced;
            }
            let options = eframe::NativeOptions {
                viewport: banner::banner_viewport(),
                renderer,
                ..Default::default()
            };
            let (info, ui_kill, gate, guard, ui_ready_tx) = (
                info.clone(),
                kill.clone(),
                gate.clone(),
                guard.clone(),
                ui_ready_tx.clone(),
            );
            // Se marca al entrar en el creador: desde ahi el fallo ya no es de inicializacion.
            let created = std::cell::Cell::new(false);
            let result = eframe::run_native(
                "Awawa - sesion desatendida",
                options,
                Box::new(|cc| {
                    created.set(true);
                    let app = banner::BannerApp::new(
                        &cc.egui_ctx,
                        info,
                        ui_kill,
                        gate,
                        guard,
                        ui_ready_tx,
                    );
                    // La ventana y el motor grafico ya existen y la sesion no se activa hasta que el
                    // banner pinte su primer cuadro.
                    awawa_diag::stage(awawa_diag::Stage::UiReady);
                    awawa_diag::recapture_modules();
                    Ok(Box::new(app))
                }),
            );
            classify(result, created.get())
        },
        || {
            native::run(
                info.clone(),
                kill.clone(),
                gate.clone(),
                guard.clone(),
                ui_ready_tx.clone(),
            )
        },
        &kill,
    );
    // Sin banner no hay sesion: `run_ui` ya revoco y se deja salir al hilo de la pipe. La revocacion
    // va primero: `fatal` y `finish` pueden esperar a la red (hasta 1 s).
    exit_agent(0, || {
        if let Some(cause) = fatal {
            awawa_diag::fatal(awawa_diag::Stage::GuiInit, &cause);
        }
        awawa_diag::finish();
        std::thread::sleep(std::time::Duration::from_secs(2));
    });
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;
    use crate::agent::{KillSwitch, LocalStop, LocalStopRx};
    use crate::gate::SessionGate;
    use input_win::{ProtectedWindowGuard, windows_input_dispatcher};

    fn error_de_creacion(texto: &str) -> eframe::Error {
        eframe::Error::AppCreation(texto.into())
    }

    fn kill_switch() -> (KillSwitch, LocalStopRx) {
        let gate = SessionGate::new(Box::new(windows_input_dispatcher(
            ProtectedWindowGuard::new(),
        )));
        KillSwitch::new(gate)
    }

    /// Las dos salidas con sesion (hilo de la pipe e hilo principal) en un proceso hijo (este mismo
    /// ejecutable de pruebas) que sale de verdad por `exit_agent` con el escritorio optimizado desde
    /// otro hilo. El escritorio es simulado.
    #[test]
    fn cada_salida_restaura_el_escritorio_antes_de_registrar() {
        const CASE: &str = "AWAWA_PRUEBA_SALIDA";
        const DIR: &str = "AWAWA_PRUEBA_CARPETA";
        if let (Ok(case), Some(dir)) = (std::env::var(CASE), std::env::var_os(DIR)) {
            exit_with_live_tuning(&case, dir.into());
        }
        for (case, code) in [("pipe", 4), ("principal", 0)] {
            let dir =
                std::env::temp_dir().join(format!("agente-salida-{case}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "--nocapture"])
                .arg("tests::cada_salida_restaura_el_escritorio_antes_de_registrar")
                .envs([(CASE, case.as_ref()), (DIR, dir.as_os_str())])
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(code), "{case}: {output:?}");
            let log = std::fs::read_to_string(dir.join("registro.txt")).unwrap();
            let (before, after) = log.split_once("diagnostico").expect("sin diagnostico");
            assert!(before.contains("fondo quitado"), "{case}: {log}");
            assert!(before.contains("fondo repuesto"), "{case}: {log}");
            assert!(before.contains("transparencia Number(1)"), "{case}: {log}");
            assert_eq!(after.trim(), "", "{case}");
            assert!(!dir.join("Awawa").exists(), "{case}: quedo el archivo");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    fn exit_with_live_tuning(case: &str, dir: std::path::PathBuf) -> ! {
        use capture_win::desktop_tuning::{self, LogonRecovery};

        desktop_tuning::install_simulated(&dir);
        let (ready, applied) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _tuning = desktop_tuning::optimize(LogonRecovery::Service);
            ready.send(()).unwrap();
            loop {
                std::thread::park();
            }
        });
        applied.recv().unwrap();
        let report = move || {
            let mut log = std::fs::OpenOptions::new()
                .append(true)
                .open(dir.join("registro.txt"))
                .unwrap();
            std::io::Write::write_all(&mut log, b"diagnostico\n").unwrap();
        };
        if case == "principal" {
            exit_agent(0, report);
        }
        std::thread::spawn(move || exit_agent(4, report));
        loop {
            std::thread::park();
        }
    }

    #[test]
    fn el_texto_de_causa_combinado_pone_la_mas_reciente_primero() {
        assert_eq!(
            init_cause_text("sin adaptador wgpu", "sin OpenGL"),
            "OpenGL: sin OpenGL; wgpu: sin adaptador wgpu"
        );
        assert_eq!(
            native_failure_text("sin ventana", "OpenGL: a; wgpu: b"),
            "nativa: sin ventana; OpenGL: a; wgpu: b"
        );
    }

    #[test]
    fn el_fallo_antes_de_crear_la_app_es_de_inicializacion() {
        assert!(matches!(
            classify(Err(error_de_creacion("sin adaptador")), false),
            Attempt::Init(_)
        ));
        assert!(matches!(
            classify(Err(error_de_creacion("se cayo")), true),
            Attempt::Runtime(_)
        ));
        assert!(matches!(classify(Ok(()), true), Attempt::Done));
    }

    #[test]
    fn con_wgpu_correcto_no_se_intenta_glow_ni_la_nativa() {
        let (kill, mut rx) = kill_switch();
        let mut usados = Vec::new();
        let fatal = run_ui(
            |renderer| {
                usados.push(renderer);
                Attempt::Done
            },
            || panic!("no debe abrirse la nativa"),
            &kill,
        );
        assert_eq!(fatal, None);
        assert_eq!(usados, [eframe::Renderer::Wgpu]);
        // La salida normal del banner es el kill-switch.
        assert_eq!(rx.try_recv().ok(), Some(LocalStop::KillSwitch));
    }

    #[test]
    fn si_wgpu_falla_al_iniciar_se_intenta_glow_sin_revocar_en_medio() {
        let (kill, rx) = kill_switch();
        let mut usados = Vec::new();
        let fatal = run_ui(
            |renderer| {
                // Una revocacion entre intentos dejaria la marca persistente puesta.
                assert!(!rx.fired(), "revocado antes del intento {renderer}");
                usados.push(renderer);
                match renderer {
                    eframe::Renderer::Wgpu => Attempt::Init(error_de_creacion("sin adaptador")),
                    eframe::Renderer::Glow => Attempt::Done,
                }
            },
            || panic!("no debe abrirse la nativa"),
            &kill,
        );
        assert_eq!(fatal, None);
        assert_eq!(usados, [eframe::Renderer::Wgpu, eframe::Renderer::Glow]);
    }

    #[test]
    fn si_ambos_fallan_al_iniciar_se_abre_la_nativa_sin_revocar_antes() {
        let (kill, mut rx) = kill_switch();
        let mut intentos = 0;
        let mut nativa = 0;
        let fatal = run_ui(
            |renderer| {
                assert!(!rx.fired(), "revocado antes del intento {renderer}");
                intentos += 1;
                Attempt::Init(error_de_creacion("sin motor"))
            },
            || {
                // Tampoco antes de abrir la nativa: `fired` es persistente y activaria nada.
                assert!(!rx.fired(), "revocado antes de abrir la nativa");
                nativa += 1;
                Ok(())
            },
            &kill,
        );
        assert_eq!((intentos, nativa), (2, 1));
        assert_eq!(fatal, None);
        assert_eq!(rx.try_recv().ok(), Some(LocalStop::KillSwitch));
    }

    #[test]
    fn si_la_nativa_tampoco_abre_se_revoca_una_vez_y_la_causa_pone_la_nativa_primero() {
        let (kill, mut rx) = kill_switch();
        let fatal = run_ui(
            |renderer| {
                assert!(!rx.fired(), "revocado antes del intento {renderer}");
                match renderer {
                    eframe::Renderer::Wgpu => Attempt::Init(error_de_creacion("sin adaptador")),
                    eframe::Renderer::Glow => Attempt::Init(error_de_creacion("sin OpenGL")),
                }
            },
            || Err("sin ventana".to_string()),
            &kill,
        );
        let wgpu = error_de_creacion("sin adaptador").to_string();
        let glow = error_de_creacion("sin OpenGL").to_string();
        assert_eq!(
            fatal.as_deref(),
            Some(format!("nativa: sin ventana; OpenGL: {glow}; wgpu: {wgpu}").as_str())
        );
        assert_eq!(rx.try_recv().ok(), Some(LocalStop::HotkeyUnavailable));
        assert!(rx.try_recv().is_err(), "una sola revocacion");
    }

    #[test]
    fn un_fallo_con_la_app_creada_no_abre_la_nativa() {
        for ejecucion in [
            Box::new(|_: eframe::Renderer| Attempt::Runtime(error_de_creacion("se cayo")))
                as Box<dyn FnMut(eframe::Renderer) -> Attempt>,
            Box::new(|renderer| match renderer {
                eframe::Renderer::Wgpu => Attempt::Init(error_de_creacion("sin adaptador")),
                eframe::Renderer::Glow => Attempt::Runtime(error_de_creacion("se cayo")),
            }),
        ] {
            let (kill, mut rx) = kill_switch();
            let fatal = run_ui(ejecucion, || panic!("no debe abrirse la nativa"), &kill);
            assert_eq!(
                fatal.as_deref(),
                Some(error_de_creacion("se cayo").to_string().as_str())
            );
            assert_eq!(rx.try_recv().ok(), Some(LocalStop::HotkeyUnavailable));
        }
    }
}
