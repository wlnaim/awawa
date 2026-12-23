//! Agente de Soporte (operador): formulario, espera de aprobacion y visor remoto.
//!
//! Uso:
//!
//! ```text
//! awawa-operator --relay <host:puerto> --relay-secret <archivo> [--host-key <archivo>]
//! ```
//!
//! - `--relay`: direccion del relay (por ejemplo `relay.example.org:4433` o `127.0.0.1:4433`).
//! - `--relay-secret`: archivo con la contrasena del relay cifrada con DPAPI por maquina
//!   (`relay.secret`).
//! - `--host-key` (opcional, legado v1): clave publica Ed25519 del servicio del equipo desatendido
//!   (32 bytes crudos). Si se omite, el modo desatendido usa el protocolo v2 (solo ID + contrasena).
//!
//! El ID y la contrasena se escriben en el formulario; la contrasena solo entra al handshake
//! SPAKE2 y nunca viaja ni llega al relay.

mod app;
mod countdown;
mod form;
mod frame;
mod input_capture;
mod keymap;
mod net;
mod relay_transport;
mod session;
mod splash;
mod stations;
// Transporte simulado: ya no es modo de producto; se conserva con sus pruebas.
#[cfg(test)]
#[allow(dead_code)]
mod sim;
mod stats;
mod transport;
mod viewport;

use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use awawa_protocol::unattended_channel::VerifyingKey;
use awawa_relay::{RelayCredential, read_secret_file};

use relay_transport::RelayTransport;
use transport::{OperatorTransport, TransportFactory};

// Vulkan fuera del binario: su driver puede terminar el proceso al enumerar adaptadores.
const _: () = {
    let compiled = eframe::wgpu::Instance::enabled_backend_features();
    assert!(!compiled.contains(eframe::wgpu::Backends::VULKAN));
    assert!(compiled.contains(eframe::wgpu::Backends::DX12));
};

const USAGE: &str =
    "Uso: awawa-operator --relay <host:puerto> --relay-secret <archivo> [--host-key <archivo>]";

/// Argumentos de linea de comandos ya separados (sin resolver ni leer archivos).
#[derive(Debug, PartialEq, Eq)]
struct RelayArgs {
    relay: String,
    secret_file: PathBuf,
    host_key_file: Option<PathBuf>,
}

fn parse_args(args: &[String]) -> Result<RelayArgs, String> {
    let (mut relay, mut secret_file, mut host_key_file) = (None, None, None);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it
            .next()
            .ok_or_else(|| format!("Falta el valor de {flag}"))?;
        match flag.as_str() {
            "--relay" => relay = Some(value.clone()),
            "--relay-secret" => secret_file = Some(PathBuf::from(value)),
            "--host-key" => host_key_file = Some(PathBuf::from(value)),
            other => return Err(format!("Argumento desconocido: {other}")),
        }
    }
    match (relay, secret_file) {
        (Some(relay), Some(secret_file)) => Ok(RelayArgs {
            relay,
            secret_file,
            host_key_file,
        }),
        _ => Err("Faltan --relay y --relay-secret".to_string()),
    }
}

fn resolve(args: &RelayArgs) -> Result<(SocketAddr, RelayCredential), String> {
    let addr = args
        .relay
        .to_socket_addrs()
        .map_err(|e| format!("Direccion del relay invalida ({}): {e}", args.relay))?
        .next()
        .ok_or_else(|| format!("Direccion del relay sin resolver: {}", args.relay))?;
    let credential = read_secret_file(&args.secret_file)
        .map_err(|e| format!("No se pudo leer {}: {e}", args.secret_file.display()))?;
    Ok((addr, credential))
}

/// Lee y valida la clave publica del servicio (`--host-key`).
fn load_host_key(path: &Path) -> Result<VerifyingKey, String> {
    let bytes =
        std::fs::read(path).map_err(|e| format!("No se pudo leer {}: {e}", path.display()))?;
    form::parse_host_key(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// Texto del dialogo de fallo de la interfaz. `show_fatal_dialog` agrega debajo la linea con el
/// codigo de diagnostico.
fn gui_failure_text(cause: &str) -> String {
    format!(
        "La interfaz del agente de soporte no pudo iniciar.\n\nCausa: {cause}\n\nDicte a soporte el codigo de diagnostico que aparece abajo."
    )
}

/// Texto del dialogo tras un panico del hilo principal.
const GUI_PANIC_TEXT: &str = "Error interno del agente de soporte.\n\nDicte a soporte el codigo de diagnostico que aparece abajo.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let loaded = parse_args(&args).and_then(|a| {
        let (addr, credential) = resolve(&a)?;
        let host_key = a.host_key_file.as_deref().map(load_host_key).transpose()?;
        Ok((addr, credential, host_key))
    });
    let (relay_addr, credential, host_key) = match loaded {
        Ok(loaded) => loaded,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    awawa_diag::init(awawa_diag::Config {
        product: awawa_diag::Product::Operator,
        version: env!("CARGO_PKG_VERSION"),
        mode: awawa_diag::Mode::Full,
        trail_dir: None,
    });
    awawa_diag::stage(awawa_diag::Stage::GuiInit);
    match std::panic::catch_unwind(move || run_ui(relay_addr, credential, host_key)) {
        Ok(Ok(())) => {
            awawa_diag::finish();
            ExitCode::SUCCESS
        }
        Ok(Err(e)) => {
            eprintln!("Error de interfaz: {e}");
            let text = e.to_string();
            let code = awawa_diag::fatal(awawa_diag::Stage::GuiInit, &text);
            awawa_diag::show_fatal_dialog(&gui_failure_text(&text), &code);
            awawa_diag::finish();
            ExitCode::FAILURE
        }
        Err(panic) => {
            // El gancho de panico del crate ya registro el `fatal`; el codigo de salida no cambia.
            awawa_diag::show_fatal_dialog(GUI_PANIC_TEXT, &awawa_diag::code());
            std::panic::resume_unwind(panic)
        }
    }
}

/// Fallo de la interfaz grafica.
#[derive(Debug)]
enum GuiFailure {
    /// Ni wgpu ni OpenGL llegaron a crear la aplicacion (no hay adaptador grafico utilizable).
    Init { wgpu: String, glow: String },
    /// Fallo con la aplicacion ya creada en alguno de los intentos: no se reintenta.
    Runtime(eframe::Error),
}

impl std::fmt::Display for GuiFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Init { wgpu, glow } => f.write_str(&init_cause_text(wgpu, glow)),
            Self::Runtime(e) => e.fmt(f),
        }
    }
}

/// Texto de causa de un fallo de inicializacion: la causa mas reciente (OpenGL) primero, porque
/// `awawa_diag` trunca el campo de error.
fn init_cause_text(wgpu: &str, glow: &str) -> String {
    format!("OpenGL: {glow}; wgpu: {wgpu}")
}

/// Resultado de un intento de `eframe::run_native`, reducido a lo que decide el reintento.
#[derive(Debug)]
enum Attempt {
    Done,
    /// Fallo antes de crear la aplicacion (texto de la causa).
    Init(String),
    /// Fallo con la aplicacion ya creada.
    Runtime(eframe::Error),
}

/// Clasifica el resultado de `run_native`: cualquier error con la aplicacion ya creada es de
/// ejecucion; antes de crearla es de inicializacion y habilita el reintento.
fn classify(result: eframe::Result, created: bool) -> Attempt {
    match result {
        Ok(()) => Attempt::Done,
        Err(e) if created => Attempt::Runtime(e),
        Err(e) => Attempt::Init(e.to_string()),
    }
}

/// Cadena de intentos: wgpu primero; OpenGL solo si wgpu fallo sin crear la aplicacion.
fn run_chain(mut attempt: impl FnMut(eframe::Renderer) -> Attempt) -> Result<(), GuiFailure> {
    let wgpu = match attempt(eframe::Renderer::Wgpu) {
        Attempt::Done => return Ok(()),
        Attempt::Runtime(e) => return Err(GuiFailure::Runtime(e)),
        Attempt::Init(cause) => cause,
    };
    match attempt(eframe::Renderer::Glow) {
        Attempt::Done => Ok(()),
        Attempt::Runtime(e) => Err(GuiFailure::Runtime(e)),
        Attempt::Init(glow) => Err(GuiFailure::Init { wgpu, glow }),
    }
}

fn run_ui(
    relay_addr: SocketAddr,
    credential: RelayCredential,
    host_key: Option<VerifyingKey>,
) -> Result<(), GuiFailure> {
    run_chain(|renderer| {
        let options = eframe::NativeOptions {
            renderer,
            // Ctrl+C/V/X, Ctrl+Insert, Shift+Insert y Shift+Supr deben llegar al visor como teclas
            // fisicas; el formulario obtiene copiar/pegar con `RequestCopy/Paste` (ver `app.rs`).
            clipboard_shortcuts: false,
            viewport: egui::ViewportBuilder::default()
                .with_title("Awawa - Agente de Soporte")
                .with_icon(splash::window_icon())
                .with_inner_size([1100.0, 720.0])
                .with_min_inner_size([640.0, 420.0]),
            ..Default::default()
        };
        // Se marca al entrar en el creador: desde ahi el fallo ya no es de inicializacion.
        let created = std::cell::Cell::new(false);
        let result = eframe::run_native(
            "awawa-operator",
            options,
            Box::new(|cc| {
                created.set(true);
                let fingerprint = host_key.as_ref().map(form::host_key_fingerprint);
                // Cada intento usa su propia copia: la fabrica de transportes la consume.
                let credential = credential.clone();
                let factory: TransportFactory = Box::new(move |params, ctx| {
                    Box::new(RelayTransport::spawn(
                        relay_addr,
                        credential.clone(),
                        host_key,
                        params,
                        ctx,
                    )) as Box<dyn OperatorTransport>
                });
                let mut app = app::OperatorApp::new(cc.egui_ctx.clone(), factory)
                    .with_host_key_fingerprint(fingerprint)
                    .with_splash();
                if let Some(path) = stations::StationBook::default_path() {
                    app = app.with_station_book_path(path);
                }
                // La ventana y el motor grafico ya existen; todavia no hay ninguna sesion.
                awawa_diag::stage(awawa_diag::Stage::UiReady);
                awawa_diag::recapture_modules();
                Ok(Box::new(app))
            }),
        );
        classify(result, created.get())
    })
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
    fn relay_and_secret_are_required() {
        assert_eq!(
            parse_args(&args(&[
                "--relay-secret",
                "relay.secret",
                "--relay",
                "127.0.0.1:4433"
            ])),
            Ok(RelayArgs {
                relay: "127.0.0.1:4433".into(),
                secret_file: PathBuf::from("relay.secret"),
                host_key_file: None,
            })
        );
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&args(&["--relay", "127.0.0.1:4433"])).is_err());
    }

    #[test]
    fn host_key_is_optional_and_needs_a_value() {
        let parsed = parse_args(&args(&[
            "--relay",
            "127.0.0.1:4433",
            "--host-key",
            "svc.key",
            "--relay-secret",
            "relay.secret",
        ]))
        .unwrap();
        assert_eq!(parsed.host_key_file, Some(PathBuf::from("svc.key")));
        assert!(
            parse_args(&args(&[
                "--relay",
                "127.0.0.1:4433",
                "--relay-secret",
                "relay.secret",
                "--host-key"
            ]))
            .is_err()
        );
        // `--host-key` solo no basta: siguen siendo obligatorios --relay y --relay-secret.
        assert!(parse_args(&args(&["--host-key", "svc.key"])).is_err());
    }

    fn temp_key_file(name: &str, bytes: &[u8]) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("awawa-operator-{}-{name}", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn host_key_file_must_be_32_valid_bytes() {
        let good = temp_key_file(
            "good.key",
            &[
                0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
                0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
                0xf7, 0x07, 0x51, 0x1a,
            ],
        );
        assert!(load_host_key(&good).is_ok());
        let short = temp_key_file("short.key", &[7u8; 31]);
        assert!(load_host_key(&short).unwrap_err().contains("32 bytes"));
        let long = temp_key_file("long.key", &[7u8; 33]);
        assert!(load_host_key(&long).is_err());
        // y = 2 no corresponde a ningun punto de la curva.
        let mut bad = [0u8; 32];
        bad[0] = 2;
        let off_curve = temp_key_file("bad.key", &bad);
        assert!(load_host_key(&off_curve).is_err());
        let missing = std::env::temp_dir().join("awawa-operator-no-existe.key");
        assert!(
            load_host_key(&missing)
                .unwrap_err()
                .contains("No se pudo leer")
        );
        for p in [good, short, long, off_curve] {
            let _ = std::fs::remove_file(p);
        }
    }

    fn error_de_creacion(texto: &str) -> eframe::Error {
        eframe::Error::AppCreation(texto.into())
    }

    #[test]
    fn el_fallo_antes_de_crear_la_app_es_de_inicializacion() {
        let intento = classify(Err(error_de_creacion("sin adaptador")), false);
        assert!(matches!(intento, Attempt::Init(texto) if texto.contains("sin adaptador")));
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
                eframe::Renderer::Wgpu => Attempt::Init("sin adaptador".into()),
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
        assert!(matches!(resultado, Err(GuiFailure::Runtime(_))));
        assert_eq!(usados, [eframe::Renderer::Wgpu]);
    }

    #[test]
    fn si_glow_falla_con_la_app_creada_es_de_ejecucion() {
        let resultado = run_chain(|renderer| match renderer {
            eframe::Renderer::Wgpu => Attempt::Init("sin adaptador".into()),
            eframe::Renderer::Glow => Attempt::Runtime(error_de_creacion("se cayo")),
        });
        assert!(matches!(resultado, Err(GuiFailure::Runtime(_))));
    }

    #[test]
    fn si_ambos_fallan_al_iniciar_se_reportan_las_dos_causas() {
        let resultado = run_chain(|renderer| match renderer {
            eframe::Renderer::Wgpu => Attempt::Init("sin adaptador wgpu".into()),
            eframe::Renderer::Glow => Attempt::Init("sin OpenGL".into()),
        });
        match resultado {
            Err(GuiFailure::Init { wgpu, glow }) => {
                assert_eq!(wgpu, "sin adaptador wgpu");
                assert_eq!(glow, "sin OpenGL");
            }
            otro => panic!("resultado inesperado: {otro:?}"),
        }
    }

    #[test]
    fn el_texto_de_causa_combinado_pone_la_mas_reciente_primero() {
        let texto = GuiFailure::Init {
            wgpu: "sin adaptador wgpu".into(),
            glow: "sin OpenGL".into(),
        }
        .to_string();
        assert_eq!(texto, "OpenGL: sin OpenGL; wgpu: sin adaptador wgpu");
    }

    #[test]
    fn el_texto_de_un_fallo_de_ejecucion_es_el_del_error() {
        let error = error_de_creacion("se cayo");
        let esperado = error.to_string();
        assert_eq!(GuiFailure::Runtime(error).to_string(), esperado);
    }

    #[test]
    fn simulation_is_no_longer_a_product_mode() {
        assert!(parse_args(&args(&["--sim", "approve"])).is_err());
        assert!(parse_args(&args(&["--sim"])).is_err());
    }

    #[test]
    fn unreadable_secret_file_and_bad_address_are_reported() {
        let missing = RelayArgs {
            relay: "127.0.0.1:4433".into(),
            secret_file: PathBuf::from("no-existe-relay.secret"),
            host_key_file: None,
        };
        assert!(resolve(&missing).unwrap_err().contains("No se pudo leer"));
        let bad = RelayArgs {
            relay: "sin-puerto".into(),
            secret_file: PathBuf::from("x"),
            host_key_file: None,
        };
        assert!(resolve(&bad).is_err());
    }
}
