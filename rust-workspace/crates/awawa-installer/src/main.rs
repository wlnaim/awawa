//! `Awawa-Setup`: instalador grafico de Awawa.
//!
//! Roles:
//! - **Equipo que recibe soporte (Host)**: `awawa-host` + `awawa-relay` local (tarea al iniciar el
//!   sistema como LOCAL SERVICE, UDP 4433 abierto solo para el relay), accesos directos y, con la
//!   casilla "Acceso desatendido", el servicio con su contrasena. Con "Relay publico" no instala
//!   relay local: host y servicio salen hacia un relay en un servidor externo (`--relay` y
//!   `--relay-pin` en `--dry-run`), para conexiones desde redes externas. Genera el archivo de
//!   conexion `.rrs` para el otro equipo.
//! - **Agente de soporte (operador)**: `awawa-operator` + el pin del relay y la clave del host
//!   importados del `.rrs` (o a mano).
//! - **Mantenimiento**: reconfigurar (volver a elegir rol) o desinstalar.
//!
//! Sin argumentos abre la interfaz. `--dry-run` imprime el plan de acciones sin ejecutar nada:
//!
//! ```text
//! awawa-installer --dry-run --host [--unattended] [--autostart] (--ip <IPv4|nombre> | --relay <host:puerto> --relay-pin <relay-cert.der>) [--out <archivo.rrs>]
//! awawa-installer --dry-run --operator --connection <archivo.rrs>
//! awawa-installer --dry-run --operator --relay <ip:puerto> --relay-pin <relay-cert.der> [--host-key <archivo>]
//! awawa-installer --dry-run --uninstall [--remove-data]
//! ```
//!
//! La contrasena desatendida solo se pide en la interfaz: nunca por argumentos, nunca en disco ni en
//! el registro del instalador.
#![cfg_attr(not(test), windows_subsystem = "windows")]

mod app;
mod cmdline;
mod connection;
mod ipv4;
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

const USAGE: &str = "uso: awawa-installer [--list-relays | --dry-run (--host [--unattended] [--autostart] [--relay-id <ID> | --ip <IPv4|nombre> | --relay <host:puerto> --relay-pin <relay-cert.der>] [--out <archivo.rrs>] | --operator (--relay-id <ID> [--host-key <archivo>] | --connection <archivo.rrs> | --relay <ip:puerto> --relay-pin <relay-cert.der> [--host-key <archivo>]) | --uninstall [--remove-data])]";

#[derive(Debug, Clone, PartialEq, Eq)]
enum RoleArgs {
    Host {
        unattended: bool,
        autostart: bool,
        relay_id: Option<String>,
        ip: Option<String>,
        relay: Option<String>,
        relay_pin: Option<PathBuf>,
        out: Option<PathBuf>,
    },
    Operator {
        relay_id: Option<String>,
        connection: Option<PathBuf>,
        relay: Option<String>,
        pin: Option<PathBuf>,
        host_key: Option<PathBuf>,
    },
    Uninstall {
        remove_data: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Cli {
    Gui,
    ListRelays,
    DryRun(RoleArgs),
}

fn parse_cli(args: &[String]) -> Result<Cli, String> {
    if args.is_empty() {
        return Ok(Cli::Gui);
    }
    if args.len() == 1 && args[0] == "--list-relays" {
        return Ok(Cli::ListRelays);
    }
    let mut it = args.iter();
    if it.next().map(String::as_str) != Some("--dry-run") {
        return Err("solo se admite --dry-run o --list-relays como primer argumento".into());
    }
    let mut role = match it.next().map(String::as_str) {
        Some("--host") => RoleArgs::Host {
            unattended: false,
            autostart: false,
            relay_id: None,
            ip: None,
            relay: None,
            relay_pin: None,
            out: None,
        },
        Some("--operator") => RoleArgs::Operator {
            relay_id: None,
            connection: None,
            relay: None,
            pin: None,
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
            (RoleArgs::Host { relay_id, .. }, "--relay-id") => *relay_id = Some(value()?),
            (RoleArgs::Host { ip, .. }, "--ip") => *ip = Some(value()?),
            (RoleArgs::Host { relay, .. }, "--relay") => *relay = Some(value()?),
            (RoleArgs::Host { relay_pin, .. }, "--relay-pin") => *relay_pin = Some(value()?.into()),
            (RoleArgs::Host { out, .. }, "--out") => *out = Some(value()?.into()),
            (RoleArgs::Operator { relay_id, .. }, "--relay-id") => *relay_id = Some(value()?),
            (RoleArgs::Operator { connection, .. }, "--connection") => {
                *connection = Some(value()?.into());
            }
            (RoleArgs::Operator { relay, .. }, "--relay") => *relay = Some(value()?),
            (RoleArgs::Operator { pin, .. }, "--relay-pin") => *pin = Some(value()?.into()),
            (RoleArgs::Operator { host_key, .. }, "--host-key") => {
                *host_key = Some(value()?.into());
            }
            (RoleArgs::Uninstall { remove_data }, "--remove-data") => *remove_data = true,
            (_, other) => return Err(format!("opcion no valida para este rol: {other}")),
        }
    }
    if let RoleArgs::Operator {
        relay_id,
        connection,
        relay,
        ..
    } = &role
    {
        let sources = usize::from(relay_id.is_some())
            + usize::from(connection.is_some())
            + usize::from(relay.is_some());
        if sources != 1 {
            return Err(
                "--operator necesita exactamente una fuente: --relay-id, --connection o bien --relay y --relay-pin"
                    .into(),
            );
        }
    }
    if let RoleArgs::Host {
        relay_id,
        ip,
        relay,
        relay_pin,
        ..
    } = &role
    {
        if relay.is_some() != relay_pin.is_some() {
            return Err("--host con relay publico necesita --relay y --relay-pin".into());
        }
        if relay.is_some() && ip.is_some() {
            return Err("--relay no se combina con --ip".into());
        }
        if relay_id.is_some() && (ip.is_some() || relay.is_some() || relay_pin.is_some()) {
            return Err("--relay-id no se combina con --ip, --relay ni --relay-pin".into());
        }
    }
    Ok(Cli::DryRun(role))
}

fn catalog_relay(id: &str) -> Result<&'static awawa_protocol::RelayEntry, String> {
    let entry = awawa_protocol::embedded_catalog()
        .find(id)
        .ok_or_else(|| format!("relay desconocido en el catalogo: {id}"))?;
    if !entry.active {
        return Err(format!("el relay {id} no esta activo en el catalogo"));
    }
    Ok(entry)
}

fn catalog_connection(
    entry: &awawa_protocol::RelayEntry,
    host_key_path: Option<&std::path::Path>,
) -> Result<ConnectionInfo, String> {
    let host = match host_key_path {
        Some(path) => {
            let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let key: [u8; connection::HOST_KEY_LEN] = bytes
                .try_into()
                .map_err(|_| "la clave del host debe tener exactamente 32 bytes".to_string())?;
            Some(connection::HostIdentity { id: None, key })
        }
        None => None,
    };
    let info = ConnectionInfo {
        relay_addr: entry.addr.clone(),
        relay_pin: entry.primary_pin().to_vec(),
        host,
    };
    info.validate()?;
    Ok(info)
}

fn list_relays_text() -> String {
    let cat = awawa_protocol::embedded_catalog();
    let mut out = format!("Catalogo de relays de Awawa (revision {})\n", cat.revision);
    for r in &cat.relays {
        out.push_str(&format!(
            "- {} | {} | {} | activo={} | defecto={} | huella={}\n",
            r.id,
            r.display_label(),
            r.addr,
            si_no(r.active),
            si_no(r.is_default),
            r.pin_fingerprint()
        ));
    }
    out
}

/// Datos de conexion del rol operador desde la linea de comandos (solo lectura de archivos).
fn operator_connection(role: &RoleArgs) -> Result<ConnectionInfo, String> {
    match role {
        RoleArgs::Operator {
            relay_id: Some(id),
            host_key,
            ..
        } => {
            let entry = catalog_relay(id)?;
            catalog_connection(entry, host_key.as_deref())
        }
        RoleArgs::Operator {
            connection: Some(file),
            ..
        } => connection::load_file(file),
        RoleArgs::Operator {
            relay: Some(relay),
            pin: Some(pin),
            host_key,
            ..
        } => connection::from_files(relay, pin, host_key.as_deref()),
        RoleArgs::Operator { .. } => Err("--relay necesita --relay-pin".into()),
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
            relay_id,
            ip,
            relay,
            relay_pin,
            out: file,
        } => {
            let external = match (relay_id, relay, relay_pin) {
                (Some(id), _, _) => {
                    let entry = catalog_relay(id)?;
                    Some(catalog_connection(entry, None)?)
                }
                (None, Some(relay), Some(pin)) => Some(connection::from_files(
                    &plan::public_relay_addr(relay)?,
                    pin,
                    None,
                )?),
                _ => None,
            };
            let host = match ip {
                Some(ip) => ip.clone(),
                None => ipv4::local_ipv4()
                    .first()
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "127.0.0.1".into()),
            };
            let connection_file = if relay_id.is_some() {
                file.clone()
            } else {
                Some(
                    file.clone()
                        .unwrap_or_else(|| layout.default_connection_file()),
                )
            };
            let opts = HostOptions {
                unattended: *unattended,
                autostart: *autostart,
                public_relay: match &external {
                    Some(info) => info.relay_addr.clone(),
                    None => plan::public_relay_addr(&host)?,
                },
                external_relay_pin: external.as_ref().map(|info| info.relay_pin.clone()),
                connection_file,
            };
            out.push_str(&format!(
                "Rol: Equipo que recibe soporte (Host). Desatendido: {}. Al iniciar sesion: {}.\n",
                si_no(opts.unattended),
                si_no(opts.autostart),
            ));
            match &external {
                Some(info) => out.push_str(&format!(
                    "Relay publico {} | huella del pin {}\n",
                    info.relay_addr,
                    connection::pin_fingerprint(&info.relay_pin)
                )),
                None => out.push_str(&format!(
                    "IPv4 detectadas: {}\n",
                    ipv4::local_ipv4()
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )),
            }
            if opts.unattended {
                out.push_str("La contrasena desatendida se pide en la interfaz (12-128 caracteres, con confirmacion); no aparece en el plan.\n");
            }
            plan::host_plan(layout, &opts)?
        }
        RoleArgs::Operator { .. } => {
            let connection = operator_connection(role)?;
            out.push_str(&format!(
                "Rol: Agente de soporte (operador). Relay {} | huella del pin {}\n",
                connection.relay_addr,
                connection::pin_fingerprint(&connection.relay_pin)
            ));
            if let Some(host) = &connection.host {
                out.push_str(&format!(
                    "Equipo desatendido: ID {} | huella de la clave {}\n",
                    host.id
                        .map(|id| id.to_string())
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

/// Ruta de interfaz con diagnostico remoto: `init` solo aqui, tras interpretar los argumentos, de modo
/// que `--dry-run`, `--list-relays` y el error de uso no crean rastros ni trafico.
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
    // `app::run` es un puntero a funcion sin estado compartido: no necesita `AssertUnwindSafe`.
    match std::panic::catch_unwind(app::run) {
        Ok(Ok(())) => {
            awawa_diag::finish();
            ExitCode::SUCCESS
        }
        Ok(Err(e)) => {
            let text = e.to_string();
            let code = awawa_diag::fatal(Stage::GuiInit, &text);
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
        Cli::ListRelays => {
            attach_parent_console();
            print!("{}", list_relays_text());
            ExitCode::SUCCESS
        }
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
                relay_id: None,
                ip: Some("10.0.0.2".into()),
                relay: None,
                relay_pin: None,
                out: None
            }))
        );
        assert_eq!(
            parse_cli(&args(&[
                "--dry-run",
                "--host",
                "--unattended",
                "--relay",
                "203.0.113.10:4433",
                "--relay-pin",
                "relay-cert.der"
            ])),
            Ok(Cli::DryRun(RoleArgs::Host {
                unattended: true,
                autostart: false,
                relay_id: None,
                ip: None,
                relay: Some("203.0.113.10:4433".into()),
                relay_pin: Some("relay-cert.der".into()),
                out: None
            }))
        );
        assert_eq!(parse_cli(&args(&["--list-relays"])), Ok(Cli::ListRelays));
        assert_eq!(
            parse_cli(&args(&["--dry-run", "--host", "--relay-id", "A1"])),
            Ok(Cli::DryRun(RoleArgs::Host {
                unattended: false,
                autostart: false,
                relay_id: Some("A1".into()),
                ip: None,
                relay: None,
                relay_pin: None,
                out: None
            }))
        );
        assert!(parse_cli(&args(&["--dry-run", "--operator", "--relay-id", "A1"])).is_ok());
        assert!(
            parse_cli(&args(&[
                "--dry-run",
                "--host",
                "--relay-id",
                "A1",
                "--ip",
                "10.0.0.2"
            ]))
            .is_err()
        );
        assert_eq!(
            parse_cli(&args(&["--dry-run", "--uninstall", "--remove-data"])),
            Ok(Cli::DryRun(RoleArgs::Uninstall { remove_data: true }))
        );
        assert!(parse_cli(&args(&["--dry-run", "--operator", "--connection", "a.rrs"])).is_ok());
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
        // El relay publico exige direccion y pin juntos y no se combina con --ip.
        assert!(parse_cli(&args(&["--dry-run", "--host", "--relay", "1.2.3.4:4433"])).is_err());
        assert!(parse_cli(&args(&["--dry-run", "--host", "--relay-pin", "r.der"])).is_err());
        assert!(
            parse_cli(&args(&[
                "--dry-run",
                "--host",
                "--ip",
                "10.0.0.2",
                "--relay",
                "1.2.3.4:4433",
                "--relay-pin",
                "r.der"
            ]))
            .is_err()
        );
        assert!(parse_cli(&args(&["--dry-run", "--host", "--relay"])).is_err());
        // La contrasena nunca se acepta por argumentos.
        assert!(parse_cli(&args(&["--dry-run", "--host", "--password", "x"])).is_err());
    }

    #[test]
    fn dry_run_del_host_y_de_desinstalar() {
        let layout = Layout::for_tests();
        let text = dry_run_text(
            &RoleArgs::Host {
                unattended: true,
                autostart: true,
                relay_id: None,
                ip: Some("192.168.1.20".into()),
                relay: None,
                relay_pin: None,
                out: None,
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
        let pin = std::env::temp_dir().join(format!("awawa-prueba-pin-{}.der", std::process::id()));
        std::fs::write(&pin, connection::tests::sample_pin()).unwrap();
        let role = |relay: &str, pin: &std::path::Path| RoleArgs::Host {
            unattended: true,
            autostart: false,
            relay_id: None,
            ip: None,
            relay: Some(relay.into()),
            relay_pin: Some(pin.to_path_buf()),
            out: None,
        };
        let text = dry_run_text(&role("203.0.113.10", &pin), &layout);
        let bad_addr = dry_run_text(&role("203.0.113.10 & calc", &pin), &layout);
        let missing = dry_run_text(
            &role("203.0.113.10:4433", &pin.with_extension("no")),
            &layout,
        );
        std::fs::remove_file(&pin).unwrap();
        let text = text.unwrap();
        assert!(text.contains("Relay publico 203.0.113.10:4433 | huella del pin"));
        assert!(text.contains("relay=203.0.113.10:4433"));
        assert!(text.contains(r"conexion\host-relay-cert.der"));
        assert!(!text.contains("Extraer awawa-relay.exe"));
        assert!(!text.contains("IPv4 detectadas"));
        assert!(bad_addr.is_err());
        assert!(missing.is_err());
    }

    #[test]
    fn dry_run_con_catalogo_a1_para_host_y_operador() {
        let layout = Layout::for_tests();
        let host_text = dry_run_text(
            &RoleArgs::Host {
                unattended: false,
                autostart: false,
                relay_id: Some("A1".into()),
                ip: None,
                relay: None,
                relay_pin: None,
                out: None,
            },
            &layout,
        )
        .unwrap();
        assert!(host_text.contains("35.211.161.155:4433"));
        assert!(!host_text.contains("Escribir archivo de conexion"));
        assert!(!host_text.contains("Extraer awawa-relay.exe"));

        let op_text = dry_run_text(
            &RoleArgs::Operator {
                relay_id: Some("A1".into()),
                connection: None,
                relay: None,
                pin: None,
                host_key: None,
            },
            &layout,
        )
        .unwrap();
        assert!(op_text.contains("35.211.161.155:4433"));
        assert!(op_text.contains("Extraer awawa-operator.exe"));
    }
}
