//! Cliente Receptor de soporte remoto bajo demanda (GUI).
//!
//! Genera ID y contrasena efimeros, los registra en el relay, muestra el modal de consentimiento
//! local obligatorio y, con la sesion activa, un banner siempre visible con el kill-switch.
//!
//! Uso:
//!
//! ```text
//! awawa-host --relay <host:puerto> --relay-secret <archivo>
//! ```
//!
//! - `--relay`: direccion del relay (por ejemplo `relay.example.org:4433` o `127.0.0.1:4433`).
//! - `--relay-secret`: archivo con la contrasena del relay cifrada con DPAPI por maquina
//!   (`host-relay.secret`).
//!
//! Sin esos argumentos (o si no son validos) el host no se conecta y lo indica en la ventana.
//!
//! `awawa-host --restore-desktop` (entrada `RunOnce` que crea el propio host) devuelve el escritorio
//! que dejo optimizado un host que murio en plena sesion y sale, sin ventana ni red.

#![cfg_attr(not(test), windows_subsystem = "windows")]

mod app;
mod backends;
mod banner_geometry;
mod consent_timer;
mod controller;
mod display_name;
mod gate;
mod native;
mod net;
#[cfg(test)]
mod net_tests;
mod revocation;
mod session_clock;
mod splash;
mod transport;
mod win;
mod window_registry;

use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;

use awawa_relay::{RelayCredential, read_secret_file};
use capture_win::ConsentGatedCapturer;
use capture_win::desktop_tuning::{self, LogonRecovery};
use input_win::{ProtectedWindowGuard, windows_input_dispatcher};

use crate::app::HostApp;
use crate::backends::{CaptureSource, probe_input_desktop, protected_window_focused};
use crate::gate::SessionGate;
use crate::net::{HostNet, HostNetConfig, OPERATOR_SILENCE_LIMIT, VideoSource, VideoSourceFactory};
use crate::transport::{DisconnectedTransport, HostTransport, RelayTransport};

// Vulkan fuera del binario: su driver puede terminar el proceso al enumerar adaptadores.
const _: () = {
    let compiled = wgpu::Instance::enabled_backend_features();
    assert!(!compiled.contains(wgpu::Backends::VULKAN));
    assert!(compiled.contains(wgpu::Backends::DX12));
};

const USAGE: &str = "Uso: awawa-host --relay <host:puerto> --relay-secret <archivo>";

/// Argumentos de linea de comandos ya separados (sin resolver ni leer archivos).
#[derive(Debug, PartialEq, Eq)]
struct RelayArgs {
    relay: String,
    secret_file: PathBuf,
}

fn parse_args(args: &[String]) -> Result<RelayArgs, String> {
    let (mut relay, mut secret_file) = (None, None);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it
            .next()
            .ok_or_else(|| format!("falta el valor de {flag}"))?;
        match flag.as_str() {
            "--relay" => relay = Some(value.clone()),
            "--relay-secret" => secret_file = Some(PathBuf::from(value)),
            other => return Err(format!("argumento desconocido: {other}")),
        }
    }
    match (relay, secret_file) {
        (Some(relay), Some(secret_file)) => Ok(RelayArgs { relay, secret_file }),
        _ => Err("faltan --relay y --relay-secret".to_string()),
    }
}

fn resolve(args: &RelayArgs) -> Result<(SocketAddr, RelayCredential), String> {
    let addr = args
        .relay
        .to_socket_addrs()
        .map_err(|e| format!("direccion del relay invalida ({}): {e}", args.relay))?
        .next()
        .ok_or_else(|| format!("direccion del relay sin resolver: {}", args.relay))?;
    let credential = read_secret_file(&args.secret_file)
        .map_err(|e| format!("no se pudo leer {}: {e}", args.secret_file.display()))?;
    Ok((addr, credential))
}

/// Quita los atajos de teclado propios de egui: Ctrl+-/+/0 encogerian el boton de revocar y
/// Ctrl+Q cerraria el host desde el teclado.
fn disable_builtin_shortcuts(ctx: &egui::Context) {
    ctx.options_mut(|o| {
        o.zoom_with_keyboard = false;
        o.quit_shortcuts.clear();
    });
}

fn connect_relay(
    args: &[String],
    gate: &SessionGate,
    guard: &ProtectedWindowGuard,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> Result<Box<dyn HostTransport>, String> {
    let (relay_addr, credential) = resolve(&parse_args(args)?)?;
    let video: VideoSourceFactory = Arc::new(|| {
        let capturer = ConsentGatedCapturer::open_windows().map_err(|e| {
            if e == capture_win::CaptureError::NoDisplayAttached {
                capture_win::NO_DISPLAY_OPERATOR_NOTICE.to_string()
            } else {
                format!("{e:?}")
            }
        })?;
        // Antes del primer fotograma; nunca falla.
        let tuning = desktop_tuning::optimize(LogonRecovery::RunOnce);
        let source = CaptureSource::new(capturer, probe_input_desktop, tuning)?;
        Ok(Box::new(source) as Box<dyn VideoSource>)
    });
    let focus_guard = guard.clone();
    let net = HostNet::start(HostNetConfig {
        relay_addr,
        credential,
        gate: gate.clone(),
        video,
        keyboard_blocked: Arc::new(move || protected_window_focused(&focus_guard)),
        operator_silence: OPERATOR_SILENCE_LIMIT,
        wake,
    })?;
    Ok(Box::new(RelayTransport::new(net)))
}

/// Transporte del relay o, si los argumentos no sirven, el desconectado con el aviso de uso.
fn relay_transport(
    args: &[String],
    gate: &SessionGate,
    guard: &ProtectedWindowGuard,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> (Box<dyn HostTransport>, Option<String>) {
    match connect_relay(args, gate, guard, wake) {
        Ok(transport) => (transport, None),
        Err(e) => (
            Box::new(DisconnectedTransport::default()) as Box<dyn HostTransport>,
            Some(format!("{e}. {USAGE}")),
        ),
    }
}

/// Texto del dialogo de fallo de la interfaz. `show_fatal_dialog` agrega debajo la linea con el
/// codigo de diagnostico.
fn gui_failure_text(cause: &str) -> String {
    format!(
        "La interfaz de Awawa no pudo iniciar.\n\nCausa: {cause}\n\nDicte a soporte el codigo de diagnostico que aparece abajo."
    )
}

/// Texto del dialogo tras un panico del hilo principal.
const GUI_PANIC_TEXT: &str =
    "Error interno de Awawa.\n\nDicte a soporte el codigo de diagnostico que aparece abajo.";

/// Fallo de la interfaz: el ultimo error de eframe (el que devuelve `main`) y el texto de causa para
/// el dialogo y el diagnostico, que reune las causas de todos los intentos.
struct UiFailure {
    error: eframe::Error,
    cause: String,
    /// Ambos motores fallaron antes de crear la aplicacion: queda la interfaz nativa.
    before_app: bool,
}

/// Resultado de un intento de `eframe::run_native`, reducido a lo que decide el reintento.
enum Attempt {
    Done,
    /// Fallo antes de crear la aplicacion.
    Init(eframe::Error),
    /// Fallo con la aplicacion ya creada.
    Runtime(eframe::Error),
}

/// Clasifica el resultado de `run_native`: cualquier error con la aplicacion ya creada es de
/// ejecucion; antes de crearla es de inicializacion y habilita el reintento.
fn classify(result: eframe::Result, created: bool) -> Attempt {
    match result {
        Ok(()) => Attempt::Done,
        Err(e) if created => Attempt::Runtime(e),
        Err(e) => Attempt::Init(e),
    }
}

/// Texto de causa cuando ambos motores fallan al iniciar: la causa mas reciente (OpenGL) primero,
/// porque `awawa_diag` trunca el campo de error.
fn init_cause_text(wgpu: &str, glow: &str) -> String {
    format!("OpenGL: {glow}; wgpu: {wgpu}")
}

/// Cadena de intentos: wgpu primero; OpenGL solo si wgpu fallo sin crear la aplicacion.
fn run_chain(mut attempt: impl FnMut(eframe::Renderer) -> Attempt) -> Result<(), UiFailure> {
    let wgpu = match attempt(eframe::Renderer::Wgpu) {
        Attempt::Done => return Ok(()),
        Attempt::Runtime(error) => {
            let cause = error.to_string();
            return Err(UiFailure {
                error,
                cause,
                before_app: false,
            });
        }
        Attempt::Init(error) => error,
    };
    match attempt(eframe::Renderer::Glow) {
        Attempt::Done => Ok(()),
        Attempt::Runtime(error) => {
            let cause = error.to_string();
            Err(UiFailure {
                error,
                cause,
                before_app: false,
            })
        }
        Attempt::Init(error) => {
            let cause = init_cause_text(&wgpu.to_string(), &error.to_string());
            Err(UiFailure {
                error,
                cause,
                before_app: true,
            })
        }
    }
}

/// Causa combinada cuando tampoco se pudo crear la interfaz nativa: la mas reciente primero, porque
/// `awawa_diag` trunca el campo de error.
fn native_failure_text(native: &str, graphics: &str) -> String {
    format!("nativa: {native}; {graphics}")
}

/// Si ni wgpu ni OpenGL llegaron a crear la aplicacion, la interfaz nativa Win32. Un fallo con la
/// aplicacion ya creada no la abre.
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

/// Solo depuracion: `AWAWA_HOST_UI=native` trata los intentos wgpu y OpenGL como fallidos de
/// inicializacion sin ejecutarlos, para abrir la interfaz nativa en un equipo con GPU. No existe en
/// release.
#[cfg(debug_assertions)]
fn forced_init_failure(renderer: eframe::Renderer) -> Option<Attempt> {
    std::env::var("AWAWA_HOST_UI")
        .is_ok_and(|v| v == "native")
        .then(|| {
            Attempt::Init(eframe::Error::AppCreation(
                format!("forzado por AWAWA_HOST_UI=native (solo debug, {renderer})").into(),
            ))
        })
}

#[cfg(not(debug_assertions))]
fn forced_init_failure(_renderer: eframe::Renderer) -> Option<Attempt> {
    None
}

fn run_ui() -> Result<(), UiFailure> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let graphics = run_chain(|renderer| {
        if let Some(forced) = forced_init_failure(renderer) {
            return forced;
        }
        // Cada intento arma su propio guardia y compuerta: el creador de la aplicacion las consume.
        let guard = ProtectedWindowGuard::new();
        // Unica via de inyeccion real: el despachador con consentimiento, guardia y heartbeat.
        let gate = SessionGate::new(Box::new(windows_input_dispatcher(guard.clone())));

        let options = eframe::NativeOptions {
            viewport: app::main_viewport(),
            renderer,
            ..Default::default()
        };
        // Se marca al entrar en el creador: desde ahi el fallo ya no es de inicializacion.
        let created = std::cell::Cell::new(false);
        let result = eframe::run_native(
            "Awawa - Este equipo",
            options,
            Box::new(|cc| {
                created.set(true);
                disable_builtin_shortcuts(&cc.egui_ctx);
                let repaint = cc.egui_ctx.clone();
                let (transport, notice) = relay_transport(
                    &args,
                    &gate,
                    &guard,
                    Arc::new(move || repaint.request_repaint()),
                );
                let app = HostApp::new(transport, gate, guard, notice);
                // La ventana y el motor grafico ya existen; todavia no hay ninguna sesion.
                awawa_diag::stage(awawa_diag::Stage::UiReady);
                awawa_diag::recapture_modules();
                Ok(Box::new(app))
            }),
        );
        classify(result, created.get())
    });
    with_native_fallback(graphics, || native::run(&args))
}

/// Ejecuta la interfaz y clasifica como termino. El escritorio se restaura en cuanto termina, antes
/// de cualquier dialogo: cubre el cierre de la ventana en plena sesion, los errores y los panicos.
fn run_to_exit(
    ui: impl FnOnce() -> Result<(), UiFailure> + std::panic::UnwindSafe,
    dialog: impl Fn(&str, &str),
) -> eframe::Result {
    use awawa_diag::Stage;

    let result = std::panic::catch_unwind(ui);
    desktop_tuning::shutdown();
    match result {
        Ok(Ok(())) => {
            awawa_diag::finish();
            Ok(())
        }
        Ok(Err(failure)) => {
            let code = awawa_diag::fatal(Stage::GuiInit, &failure.cause);
            dialog(&gui_failure_text(&failure.cause), &code);
            awawa_diag::finish();
            Err(failure.error)
        }
        Err(panic) => {
            // El gancho de panico del crate ya registro el `fatal`; el codigo de salida no cambia.
            dialog(GUI_PANIC_TEXT, &awawa_diag::code());
            std::panic::resume_unwind(panic)
        }
    }
}

fn main() -> eframe::Result {
    use awawa_diag::{Config, Mode, Product, Stage};

    if std::env::args().skip(1).eq(["--restore-desktop"]) {
        desktop_tuning::restore_desktop(LogonRecovery::RunOnce);
        return Ok(());
    }
    awawa_diag::init(Config {
        product: Product::Host,
        version: env!("CARGO_PKG_VERSION"),
        mode: Mode::Full,
        trail_dir: None,
    });
    // Lo que haya dejado un host anterior que murio en plena sesion.
    desktop_tuning::recover();
    awawa_diag::stage(Stage::GuiInit);
    // `run_ui` es una funcion sin estado compartido: no necesita `AssertUnwindSafe`.
    run_to_exit(run_ui, awawa_diag::show_fatal_dialog)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn gui_failure_text_carries_the_cause_and_points_to_the_code() {
        let text = gui_failure_text("sin adaptador grafico");
        assert!(text.contains("Causa: sin adaptador grafico"));
        assert!(text.ends_with("codigo de diagnostico que aparece abajo."));
    }

    #[test]
    fn builtin_zoom_and_quit_shortcuts_are_disabled() {
        let ctx = egui::Context::default();
        assert!(ctx.options(|o| o.zoom_with_keyboard && !o.quit_shortcuts.is_empty()));
        disable_builtin_shortcuts(&ctx);
        assert!(ctx.options(|o| !o.zoom_with_keyboard && o.quit_shortcuts.is_empty()));
    }

    #[test]
    fn relay_and_secret_are_required_and_simulation_is_gone() {
        assert_eq!(
            parse_args(&args(&[
                "--relay",
                "127.0.0.1:4433",
                "--relay-secret",
                "host-relay.secret"
            ])),
            Ok(RelayArgs {
                relay: "127.0.0.1:4433".into(),
                secret_file: PathBuf::from("host-relay.secret"),
            })
        );
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&args(&["--relay", "127.0.0.1:4433"])).is_err());
        assert!(parse_args(&args(&["--simulate"])).is_err());
    }

    #[test]
    fn unreadable_or_corrupt_secret_file_is_reported() {
        let parsed = RelayArgs {
            relay: "127.0.0.1:4433".into(),
            secret_file: PathBuf::from("no-existe-host-relay.secret"),
        };
        assert!(resolve(&parsed).unwrap_err().contains("no se pudo leer"));

        let tmp = std::env::temp_dir().join(format!("host-corrupt-{}.secret", std::process::id()));
        std::fs::write(&tmp, b"corrupto").unwrap();
        let corrupt = RelayArgs {
            relay: "127.0.0.1:4433".into(),
            secret_file: tmp.clone(),
        };
        assert!(resolve(&corrupt).is_err());
        let _ = std::fs::remove_file(&tmp);
    }

    fn error_de_creacion(texto: &str) -> eframe::Error {
        eframe::Error::AppCreation(texto.into())
    }

    #[test]
    fn el_fallo_antes_de_crear_la_app_es_de_inicializacion() {
        let intento = classify(Err(error_de_creacion("sin adaptador")), false);
        assert!(matches!(intento, Attempt::Init(_)));
    }

    #[test]
    fn el_fallo_con_la_app_creada_es_de_ejecucion() {
        let intento = classify(Err(error_de_creacion("se cayo")), true);
        assert!(matches!(intento, Attempt::Runtime(_)));
    }

    #[test]
    fn un_resultado_ok_termina_el_intento() {
        assert!(matches!(classify(Ok(()), true), Attempt::Done));
        assert!(matches!(classify(Ok(()), false), Attempt::Done));
    }

    #[test]
    fn con_wgpu_correcto_no_se_intenta_glow() {
        let mut usados = Vec::new();
        let resultado = run_chain(|renderer| {
            usados.push(renderer);
            Attempt::Done
        });
        assert!(resultado.is_ok());
        assert_eq!(usados, [eframe::Renderer::Wgpu]);
    }

    #[test]
    fn si_wgpu_falla_al_iniciar_se_intenta_glow() {
        let mut usados = Vec::new();
        let resultado = run_chain(|renderer| {
            usados.push(renderer);
            match renderer {
                eframe::Renderer::Wgpu => Attempt::Init(error_de_creacion("sin adaptador")),
                eframe::Renderer::Glow => Attempt::Done,
            }
        });
        assert!(resultado.is_ok());
        assert_eq!(usados, [eframe::Renderer::Wgpu, eframe::Renderer::Glow]);
    }

    #[test]
    fn si_wgpu_falla_con_la_app_creada_no_se_intenta_glow() {
        let mut usados = Vec::new();
        let resultado = run_chain(|renderer| {
            usados.push(renderer);
            Attempt::Runtime(error_de_creacion("se cayo"))
        });
        let fallo = resultado.expect_err("debe fallar");
        assert_eq!(fallo.cause, error_de_creacion("se cayo").to_string());
        assert_eq!(usados, [eframe::Renderer::Wgpu]);
    }

    #[test]
    fn si_glow_falla_con_la_app_creada_el_texto_es_solo_el_de_ese_error() {
        let resultado = run_chain(|renderer| match renderer {
            eframe::Renderer::Wgpu => Attempt::Init(error_de_creacion("sin adaptador")),
            eframe::Renderer::Glow => Attempt::Runtime(error_de_creacion("se cayo")),
        });
        let fallo = resultado.expect_err("debe fallar");
        assert_eq!(fallo.cause, error_de_creacion("se cayo").to_string());
    }

    #[test]
    fn si_ambos_fallan_al_iniciar_se_devuelve_el_error_de_glow_con_las_dos_causas() {
        let resultado = run_chain(|renderer| match renderer {
            eframe::Renderer::Wgpu => Attempt::Init(error_de_creacion("sin adaptador wgpu")),
            eframe::Renderer::Glow => Attempt::Init(error_de_creacion("sin OpenGL")),
        });
        let fallo = resultado.expect_err("debe fallar");
        assert_eq!(
            fallo.error.to_string(),
            error_de_creacion("sin OpenGL").to_string()
        );
        let wgpu = error_de_creacion("sin adaptador wgpu").to_string();
        let glow = error_de_creacion("sin OpenGL").to_string();
        assert_eq!(fallo.cause, format!("OpenGL: {glow}; wgpu: {wgpu}"));
    }

    #[test]
    fn el_texto_de_causa_combinado_pone_la_mas_reciente_primero() {
        assert_eq!(
            init_cause_text("sin adaptador wgpu", "sin OpenGL"),
            "OpenGL: sin OpenGL; wgpu: sin adaptador wgpu"
        );
    }

    fn ambos_fallan_al_iniciar() -> Result<(), UiFailure> {
        run_chain(|renderer| match renderer {
            eframe::Renderer::Wgpu => Attempt::Init(error_de_creacion("sin adaptador wgpu")),
            eframe::Renderer::Glow => Attempt::Init(error_de_creacion("sin OpenGL")),
        })
    }

    #[test]
    fn si_ambos_fallan_al_iniciar_se_abre_la_interfaz_nativa() {
        let mut abierta = false;
        let resultado = with_native_fallback(ambos_fallan_al_iniciar(), || {
            abierta = true;
            Ok(())
        });
        assert!(resultado.is_ok());
        assert!(abierta);
    }

    #[test]
    fn si_la_nativa_tampoco_abre_la_causa_combinada_pone_la_nativa_primero() {
        let resultado =
            with_native_fallback(ambos_fallan_al_iniciar(), || Err("sin ventana".to_string()));
        let fallo = resultado.expect_err("debe fallar");
        let wgpu = error_de_creacion("sin adaptador wgpu").to_string();
        let glow = error_de_creacion("sin OpenGL").to_string();
        assert_eq!(
            fallo.cause,
            format!("nativa: sin ventana; OpenGL: {glow}; wgpu: {wgpu}")
        );
        assert_eq!(fallo.error.to_string(), glow);
    }

    #[test]
    fn un_fallo_con_la_app_creada_no_abre_la_interfaz_nativa() {
        for intento in [
            run_chain(|_| Attempt::Runtime(error_de_creacion("se cayo"))),
            run_chain(|renderer| match renderer {
                eframe::Renderer::Wgpu => Attempt::Init(error_de_creacion("sin adaptador")),
                eframe::Renderer::Glow => Attempt::Runtime(error_de_creacion("se cayo")),
            }),
        ] {
            let resultado = with_native_fallback(intento, || panic!("no debe abrir la nativa"));
            let fallo = resultado.expect_err("debe fallar");
            assert_eq!(fallo.cause, error_de_creacion("se cayo").to_string());
        }
    }

    /// Cada salida de `main` en un proceso hijo (este mismo ejecutable de pruebas) que sale de verdad
    /// por `run_to_exit` con el escritorio optimizado desde otro hilo. El escritorio es simulado.
    #[test]
    fn cada_salida_restaura_el_escritorio_antes_de_cualquier_dialogo() {
        const CASE: &str = "AWAWA_PRUEBA_SALIDA";
        const DIR: &str = "AWAWA_PRUEBA_CARPETA";
        if let (Ok(case), Some(dir)) = (std::env::var(CASE), std::env::var_os(DIR)) {
            exit_with_live_tuning(&case, &PathBuf::from(dir));
        }
        for (case, code, dialog) in [("fin", 0, false), ("error", 1, true), ("panico", 101, true)] {
            let dir =
                std::env::temp_dir().join(format!("host-salida-{case}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "--nocapture"])
                .arg("tests::cada_salida_restaura_el_escritorio_antes_de_cualquier_dialogo")
                .envs([(CASE, case.as_ref()), (DIR, dir.as_os_str())])
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(code), "{case}: {output:?}");
            let log = std::fs::read_to_string(dir.join("registro.txt")).unwrap();
            let (before, after) = log.split_once("dialogo").unwrap_or((&log, ""));
            assert_eq!(log.contains("dialogo"), dialog, "{case}");
            assert!(before.contains("fondo quitado"), "{case}: {log}");
            assert!(before.contains("fondo repuesto"), "{case}: {log}");
            assert!(before.contains("transparencia Number(1)"), "{case}: {log}");
            assert_eq!(after.trim(), "", "{case}");
            assert!(!dir.join("Awawa").exists(), "{case}: quedo el archivo");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    fn exit_with_live_tuning(case: &str, dir: &std::path::Path) -> ! {
        desktop_tuning::install_simulated(dir);
        let (ready, applied) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _tuning = desktop_tuning::optimize(LogonRecovery::RunOnce);
            ready.send(()).unwrap();
            loop {
                std::thread::park();
            }
        });
        applied.recv().unwrap();
        let case = case.to_string();
        let ui = move || match case.as_str() {
            "fin" => Ok(()),
            "error" => Err(UiFailure {
                error: error_de_creacion("se cayo"),
                cause: "se cayo".to_string(),
                before_app: false,
            }),
            _ => panic!("panico de prueba"),
        };
        let result = run_to_exit(ui, |_, _| {
            let mut log = std::fs::OpenOptions::new()
                .append(true)
                .open(dir.join("registro.txt"))
                .unwrap();
            std::io::Write::write_all(&mut log, b"dialogo\n").unwrap();
        });
        // Como la salida de `main`: 1 con error. El panico ya salio por `resume_unwind`.
        std::process::exit(i32::from(result.is_err()))
    }

    #[test]
    fn con_la_interfaz_egui_correcta_no_se_abre_la_nativa() {
        let resultado =
            with_native_fallback(run_chain(|_| Attempt::Done), || panic!("no debe abrirse"));
        assert!(resultado.is_ok());
    }
}
