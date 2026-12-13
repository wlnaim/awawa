//! `Awawa-Setup`: instalador grafico de Awawa.
//!
//! Roles:
//! - **Equipo que recibe soporte (Host)**: `awawa-host` + secreto DPAPI del relay (`--relay-secret`)
//!   y, opcionalmente, relay local (tarea al iniciar el sistema como LOCAL SERVICE, UDP 4433 abierto
//!   solo para el relay) y/o servicio de acceso desatendido. Puede exportar un `.rrs` opcional.
//! - **Agente de soporte (operador)**: `awawa-operator` + secreto DPAPI del relay (`--relay-secret`)
//!   y clave opcional del host (solo legado v1) importada de `.rrs` o a mano.
//! - **Mantenimiento**: reconfigurar (volver a elegir rol) o desinstalar.
//!
//! Sin argumentos abre la interfaz. `--dry-run` imprime el plan de acciones sin ejecutar nada:
//!
//! ```text
//! awawa-installer --dry-run --host [--unattended] [--autostart] (--relay <ip:puerto> | --ip <IPv4|nombre>) [--out <archivo.rrs>]
//! awawa-installer --dry-run --operator (--relay <ip:puerto> [--host-key <archivo>] | --connection <archivo.rrs>)
//! awawa-installer --dry-run --uninstall [--remove-data]
//! ```
//!
//! Las contrasenas (relay y acceso desatendido) solo se piden en la interfaz: nunca por argumentos,
//! nunca en disco en claro ni en el registro del instalador.
#![cfg_attr(not(test), windows_subsystem = "windows")]

mod app;
mod cmdline;
mod connection;
mod ipv4;
mod native;
mod paths;
mod payload;
mod plan;
mod real;
mod splash;
mod system;
mod win32;

use std::path::PathBuf;
use std::process::ExitCode;

use connection::ConnectionInfo;
use paths::Layout;
use plan::{HostOptions, OperatorOptions, UninstallOptions};

const USAGE: &str = "uso: awawa-installer [--dry-run (--host [--unattended] [--autostart] (--relay <ip:puerto> | --ip <IPv4|nombre>) [--out <archivo.rrs>] | --operator (--relay <ip:puerto> [--host-key <archivo>] | --connection <archivo.rrs>) | --uninstall [--remove-data])]";

#[derive(Debug, Clone, PartialEq, Eq)]
enum RoleArgs {
    Host {
        unattended: bool,
        autostart: bool,
        ip: Option<String>,
        relay: Option<String>,
        out: Option<PathBuf>,
    },
    Operator {
        connection: Option<PathBuf>,
        relay: Option<String>,
        host_key: Option<PathBuf>,
    },
    Uninstall {
        remove_data: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Cli {
    Gui,
    DryRun(RoleArgs),
}

fn parse_cli(args: &[String]) -> Result<Cli, String> {
    if args.is_empty() {
        return Ok(Cli::Gui);
    }
    let mut it = args.iter();
    if it.next().map(String::as_str) != Some("--dry-run") {
        return Err("solo se admite --dry-run como primer argumento".into());
    }
    let mut role = match it.next().map(String::as_str) {
        Some("--host") => RoleArgs::Host {
            unattended: false,
            autostart: false,
            ip: None,
            relay: None,
            out: None,
        },
        Some("--operator") => RoleArgs::Operator {
            connection: None,
            relay: None,
            host_key: None,
        },
        Some("--uninstall") => RoleArgs::Uninstall { remove_data: false },
        _ => return Err("--dry-run necesita --host, --operator o --uninstall".into()),
    };
    while let Some(flag) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("falta el valor de {flag}"))
        };
        match (&mut role, flag.as_str()) {
            (RoleArgs::Host { unattended, .. }, "--unattended") => *unattended = true,
            (RoleArgs::Host { autostart, .. }, "--autostart") => *autostart = true,
            (RoleArgs::Host { ip, .. }, "--ip") => *ip = Some(value()?),
            (RoleArgs::Host { relay, .. }, "--relay") => *relay = Some(value()?),
            (RoleArgs::Host { out, .. }, "--out") => *out = Some(value()?.into()),
            (RoleArgs::Operator { connection, .. }, "--connection") => {
                *connection = Some(value()?.into());
            }
            (RoleArgs::Operator { relay, .. }, "--relay") => *relay = Some(value()?),
            (RoleArgs::Operator { host_key, .. }, "--host-key") => {
                *host_key = Some(value()?.into());
            }
            (RoleArgs::Uninstall { remove_data }, "--remove-data") => *remove_data = true,
            (_, other) => return Err(format!("opcion no valida para este rol: {other}")),
        }
    }
    if let RoleArgs::Operator {
        connection,
        relay,
        host_key,
    } = &role
    {
        if connection.is_some() == relay.is_some() {
            return Err(
                "--operator necesita exactamente una fuente: --relay <ip:puerto> o --connection <archivo.rrs>"
                    .into(),
            );
        }
        if connection.is_some() && host_key.is_some() {
            return Err("--host-key solo se combina con --relay".into());
        }
    }
    if let RoleArgs::Host { ip, relay, .. } = &role
        && ip.is_some() == relay.is_some()
    {
        return Err(
            "--host necesita exactamente uno de --relay <ip:puerto> o --ip <IPv4|nombre>".into(),
        );
    }
    Ok(Cli::DryRun(role))
}

/// Datos de conexion del rol operador desde la linea de comandos (solo lectura de archivos).
fn operator_connection(role: &RoleArgs) -> Result<ConnectionInfo, String> {
    match role {
        RoleArgs::Operator {
            connection: Some(file),
            ..
        } => connection::load_file(file),
        RoleArgs::Operator {
            relay: Some(relay),
            host_key,
            ..
        } => connection::from_files(&plan::public_relay_addr(relay)?, host_key.as_deref()),
        _ => Err("no es el rol operador".into()),
    }
}

/// Texto completo del `--dry-run`: rutas, plan numerado y notas. No ejecuta nada.
fn dry_run_text(role: &RoleArgs, layout: &Layout) -> Result<String, String> {
    let mut out = format!(
        "Awawa-Setup {} --dry-run: plan de acciones (NO se ejecuta nada)\n",
        env!("CARGO_PKG_VERSION")
    );
    out.push_str(&format!(
        "Carga embebida: {}\n",
        if payload::is_present() {
            payload::names().join(", ")
        } else {
            "ninguna (instalador de desarrollo: no puede instalar)".into()
        }
    ));
    let plan = match role {
        RoleArgs::Host {
            unattended,
            autostart,
            ip,
            relay,
            out: file,
        } => {
            let (public_relay, local_relay) = match (relay, ip) {
                (Some(r), None) => (plan::public_relay_addr(r)?, false),
                (None, Some(i)) => (plan::public_relay_addr(i)?, true),
                _ => unreachable!("validado en parse_cli"),
            };
            let opts = HostOptions {
                unattended: *unattended,
                autostart: *autostart,
                public_relay,
                local_relay,
                connection_file: file.clone(),
            };
            out.push_str(&format!(
                "Rol: Equipo que recibe soporte (Host). Desatendido: {}. Al iniciar sesion: {}.\n",
                si_no(opts.unattended),
                si_no(opts.autostart),
            ));
            if opts.local_relay {
                out.push_str(&format!(
                    "Relay local en este equipo ({})\n",
                    opts.public_relay
                ));
            } else {
                out.push_str(&format!("Servidor de relay {}\n", opts.public_relay));
            }
            out.push_str("La contrasena del relay se pide en la interfaz (12-128 caracteres); no aparece en el plan.\n");
            if opts.unattended {
                out.push_str("La contrasena desatendida se pide en la interfaz (12-128 caracteres, con confirmacion); no aparece en el plan.\n");
            }
            plan::host_plan(layout, &opts)?
        }
        RoleArgs::Operator { .. } => {
            let connection = operator_connection(role)?;
            out.push_str(&format!(
                "Rol: Agente de soporte (operador). Relay {}\n",
                connection.relay_addr
            ));
            out.push_str("La contrasena del relay se pide en la interfaz (12-128 caracteres); no aparece en el plan.\n");
            if let Some(host) = &connection.host {
                out.push_str(&format!(
                    "Clave de equipo desatendido (legado v1): ID {} | huella {}\n",
                    host.id
                        .map(connection::format_host_id)
                        .unwrap_or_else(|| "(sin ID)".into()),
                    connection::host_key_fingerprint(&host.key)
                ));
            }
            plan::operator_plan(layout, &OperatorOptions { connection })?
        }
        RoleArgs::Uninstall { remove_data } => {
            out.push_str(&format!(
                "Rol: Desinstalar. Conservar datos de ProgramData: {}\n",
                si_no(!remove_data)
            ));
            plan::uninstall_plan(
                layout,
                UninstallOptions {
                    keep_data: !remove_data,
                },
            )
        }
    };
    out.push('\n');
    out.push_str(&plan::render(&plan));
    Ok(out)
}

fn si_no(value: bool) -> &'static str {
    if value { "si" } else { "no" }
}

/// Un binario de subsistema Windows no tiene consola: si la salida no esta redirigida se adjunta a la
/// del proceso padre para que `--dry-run` se vea en la terminal.
fn attach_parent_console() {
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(n: u32) -> *mut core::ffi::c_void;
        fn AttachConsole(pid: u32) -> i32;
    }
    // SAFETY: constantes documentadas; sin punteros de entrada.
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle.is_null() || handle as isize == -1 {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

/// Texto del dialogo de fallo de la interfaz. `show_fatal_dialog` agrega debajo la linea con el
/// codigo de diagnostico.
fn gui_failure_text(cause: &str) -> String {
    format!(
        "La interfaz del instalador no pudo iniciar.\n\nCausa: {cause}\n\nDicte a soporte el codigo de diagnostico que aparece abajo."
    )
}

/// Texto del dialogo tras un panico del hilo principal.
const GUI_PANIC_TEXT: &str =
    "Error interno del instalador.\n\nDicte a soporte el codigo de diagnostico que aparece abajo.";

/// Registra el fallo de la interfaz, muestra el dialogo fatal y termina con error.
fn gui_fatal(text: &str) -> ExitCode {
    let code = awawa_diag::fatal(awawa_diag::Stage::GuiInit, text);
    awawa_diag::show_fatal_dialog(&gui_failure_text(text), &code);
    awawa_diag::finish();
    ExitCode::FAILURE
}

/// Causa combinada cuando tampoco se pudo crear la interfaz nativa: la mas reciente primero, porque
/// `awawa_diag` trunca el campo de error.
fn native_failure_text(native: &str, graphics: &app::GuiFailure) -> String {
    format!("nativa: {native}; {graphics}")
}

/// Interfaz egui (wgpu y despues OpenGL); si ninguno de los dos llega a crear la aplicacion, la
/// interfaz nativa Win32. `Err` con el texto de causa del flujo fatal.
fn gui() -> Result<(), String> {
    match app::run() {
        Ok(()) => Ok(()),
        Err(failure @ app::GuiFailure::Init { .. }) => {
            native::run().map_err(|native| native_failure_text(&native, &failure))
        }
        Err(app::GuiFailure::Runtime(e)) => Err(e.to_string()),
    }
}

/// Ruta de interfaz con diagnostico remoto: `init` solo aqui, tras interpretar los argumentos, de modo
/// que `--dry-run` y el error de uso no crean rastros ni trafico.
fn run_gui() -> ExitCode {
    use awawa_diag::{Config, Mode, Product, Stage};

    awawa_diag::init(Config {
        product: Product::Installer,
        version: env!("CARGO_PKG_VERSION"),
        mode: Mode::Full,
        trail_dir: None,
    });
    awawa_diag::stage(Stage::CliParsed);
    awawa_diag::stage(Stage::ProbeDxgi);
    awawa_diag::probe_dxgi();
    awawa_diag::probe_exe_hash();
    awawa_diag::stage(Stage::GuiInit);
    // `gui` es un puntero a funcion sin estado compartido: no necesita `AssertUnwindSafe`. Un panico
    // de la interfaz nativa se relanza al salir de su bucle y tambien llega aqui.
    match std::panic::catch_unwind(gui) {
        Ok(Ok(())) => {
            awawa_diag::finish();
            ExitCode::SUCCESS
        }
        Ok(Err(text)) => gui_fatal(&text),
        Err(panic) => {
            // El gancho de panico del crate ya registro el `fatal`; el codigo de salida no cambia.
            awawa_diag::show_fatal_dialog(GUI_PANIC_TEXT, &awawa_diag::code());
            std::panic::resume_unwind(panic)
        }
    }
}

fn main() -> ExitCode {
    // Primera instruccion: las cargas dinamicas (wgpu: d3d12, dxgi, d3dcompiler_47, vulkan-1...) y las
    // diferidas de build.rs (shell32, opengl32, user32...) solo buscan en System32, nunca en la carpeta
    // del Setup. Ninguna funcion de una DLL diferida debe llamarse antes de esta linea.
    win32::restrict_dll_search_to_system32();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_cli(&args) {
        Ok(cli) => cli,
        Err(e) => {
            attach_parent_console();
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match cli {
        Cli::Gui => run_gui(),
        Cli::DryRun(role) => {
            attach_parent_console();
            match Layout::detect().and_then(|layout| dry_run_text(&role, &layout)) {
                Ok(text) => {
                    println!("{text}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn sin_argumentos_abre_la_interfaz() {
        assert_eq!(parse_cli(&[]), Ok(Cli::Gui));
    }

    #[test]
    fn el_dialogo_de_fallo_dice_la_causa_y_pide_el_codigo() {
        let text = gui_failure_text("no se encontro ningun adaptador grafico");
        assert!(text.contains("no pudo iniciar"));
        assert!(text.contains("Causa: no se encontro ningun adaptador grafico"));
        assert!(text.contains("codigo de diagnostico"));
        // El codigo lo agrega `show_fatal_dialog`: el texto no lo duplica.
        assert!(!text.contains("Codigo de diagnostico:"));
        assert!(GUI_PANIC_TEXT.contains("Error interno"));
        assert!(GUI_PANIC_TEXT.contains("codigo de diagnostico"));
    }

    #[test]
    fn sin_interfaz_nativa_la_causa_lleva_las_tres_mas_reciente_primero() {
        let failure = app::GuiFailure::Init {
            wgpu: "sin adaptador wgpu".into(),
            glow: "sin OpenGL".into(),
        };
        assert_eq!(
            native_failure_text("RegisterClassExW fallo (Win32=5)", &failure),
            "nativa: RegisterClassExW fallo (Win32=5); OpenGL: sin OpenGL; wgpu: sin adaptador wgpu"
        );
    }

    #[test]
    fn analiza_los_roles_del_dry_run() {
        assert_eq!(
            parse_cli(&args(&[
                "--dry-run",
                "--host",
                "--unattended",
                "--ip",
                "10.0.0.2"
            ])),
            Ok(Cli::DryRun(RoleArgs::Host {
                unattended: true,
                autostart: false,
                ip: Some("10.0.0.2".into()),
                relay: None,
                out: None
            }))
        );
        assert_eq!(
            parse_cli(&args(&[
                "--dry-run",
                "--host",
                "--unattended",
                "--relay",
                "203.0.113.10:4433"
            ])),
            Ok(Cli::DryRun(RoleArgs::Host {
                unattended: true,
                autostart: false,
                ip: None,
                relay: Some("203.0.113.10:4433".into()),
                out: None
            }))
        );
        assert_eq!(
            parse_cli(&args(&["--dry-run", "--uninstall", "--remove-data"])),
            Ok(Cli::DryRun(RoleArgs::Uninstall { remove_data: true }))
        );
        assert!(parse_cli(&args(&["--dry-run", "--operator", "--connection", "a.rrs"])).is_ok());
        assert!(
            parse_cli(&args(&[
                "--dry-run",
                "--operator",
                "--relay",
                "203.0.113.10:4433"
            ]))
            .is_ok()
        );
        assert!(parse_cli(&args(&["--dry-run", "--operator"])).is_err());
        assert!(
            parse_cli(&args(&[
                "--dry-run",
                "--operator",
                "--connection",
                "a",
                "--relay",
                "b"
            ]))
            .is_err()
        );
        assert!(parse_cli(&args(&["--dry-run"])).is_err());
        assert!(parse_cli(&args(&["--host"])).is_err());
        assert!(parse_cli(&args(&["--dry-run", "--host", "--remove-data"])).is_err());
        assert!(parse_cli(&args(&["--dry-run", "--host", "--ip"])).is_err());
        assert!(
            parse_cli(&args(&[
                "--dry-run",
                "--host",
                "--ip",
                "10.0.0.2",
                "--relay",
                "1.2.3.4:4433"
            ]))
            .is_err()
        );
        assert!(parse_cli(&args(&["--dry-run", "--host", "--relay"])).is_err());
        // Flags retirados y contrasena nunca se aceptan por argumentos.
        assert!(parse_cli(&args(&["--list-relays"])).is_err());
        assert!(parse_cli(&args(&["--dry-run", "--host", "--relay-id", "A1"])).is_err());
        assert!(parse_cli(&args(&["--dry-run", "--host", "--relay-pin", "r.der"])).is_err());
        assert!(parse_cli(&args(&["--dry-run", "--host", "--password", "x"])).is_err());
    }

    #[test]
    fn dry_run_del_host_y_de_desinstalar() {
        let layout = Layout::for_tests();
        let text = dry_run_text(
            &RoleArgs::Host {
                unattended: true,
                autostart: true,
                ip: Some("192.168.1.20".into()),
                relay: None,
                out: Some(PathBuf::from(r"C:\Users\Prueba\Desktop\Awawa-conexion.rrs")),
            },
            &layout,
        )
        .unwrap();
        assert!(text.contains("NO se ejecuta nada"));
        assert!(text.contains("relay=192.168.1.20:4433"));
        assert!(text.contains(r"C:\Users\Prueba\Desktop\Awawa-conexion.rrs"));
        let text = dry_run_text(&RoleArgs::Uninstall { remove_data: false }, &layout).unwrap();
        assert!(text.contains("Conservar datos de ProgramData: si"));
    }

    #[test]
    fn dry_run_del_host_con_relay_publico() {
        let layout = Layout::for_tests();
        let role = |relay: &str| RoleArgs::Host {
            unattended: true,
            autostart: false,
            ip: None,
            relay: Some(relay.into()),
            out: None,
        };
        let text = dry_run_text(&role("203.0.113.10"), &layout).unwrap();
        let bad_addr = dry_run_text(&role("203.0.113.10 & calc"), &layout);
        assert!(text.contains("Servidor de relay 203.0.113.10:4433"));
        assert!(text.contains(r"conexion\host-relay.secret"));
        assert!(!text.contains("Escribir archivo de conexion"));
        assert!(!text.contains("Extraer awawa-relay.exe"));
        assert!(!text.contains("IPv4 detectadas"));
        assert!(bad_addr.is_err());
    }

    #[test]
    fn dry_run_del_operador_con_relay() {
        let layout = Layout::for_tests();
        let op_text = dry_run_text(
            &RoleArgs::Operator {
                connection: None,
                relay: Some("203.0.113.10:4433".into()),
                host_key: None,
            },
            &layout,
        )
        .unwrap();
        assert!(op_text.contains("203.0.113.10:4433"));
        assert!(op_text.contains(r"conexion\relay.secret"));
        assert!(op_text.contains("Extraer awawa-operator.exe"));
    }
}
