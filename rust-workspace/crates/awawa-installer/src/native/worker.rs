//! Hilo de trabajo de la interfaz nativa: mismo registro, cabecera y eventos de diagnostico que
//! `app::InstallerApp::start`, generico sobre [`System`] para probarlo con `FakeSystem`.

use std::io::Write as _;
use std::path::Path;

use awawa_diag::Stage;

use crate::app::plan_failure_event;
use crate::plan::Action;
use crate::system::{Outcome, Secrets, System, run_plan};

pub(super) enum WorkerMsg {
    Line(String),
    Done(Result<Outcome, String>),
}

/// Ejecuta `plan` con `sys`, escribe el registro en `log_path` (`create_new`) y envia cada linea y
/// el resultado por `send`. `secrets` se suelta en cuanto termina el plan.
pub(super) fn run_job(
    job: &str,
    plan: &[Action],
    secrets: Secrets,
    sys: &mut dyn System,
    log_path: &Path,
    send: &mut dyn FnMut(WorkerMsg),
) {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(log_path)
        .ok();
    let stamp = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    };
    let mut log = |line: &str| {
        if let Some(f) = file.as_mut() {
            let _ = writeln!(f, "{} {line}", stamp());
        }
        send(WorkerMsg::Line(line.to_owned()));
    };
    log(&format!(
        "=== Awawa-Setup {} - {job} ===",
        env!("CARGO_PKG_VERSION")
    ));
    awawa_diag::stage(Stage::PlanStart);
    let result = run_plan(plan, sys, &secrets, &mut log);
    drop(secrets);
    let result = match result {
        Ok(outcome) => {
            awawa_diag::stage(Stage::PlanDone);
            Ok(outcome)
        }
        Err(e) => {
            // Sin dialogo: la interfaz ya muestra el fallo.
            if let Some((action, step, label)) = plan_failure_event(plan, &e) {
                awawa_diag::fatal_plan_run(action, step, label, &e.message);
            }
            Err(e.message)
        }
    };
    send(WorkerMsg::Done(result));
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;
    use crate::paths::Layout;
    use crate::plan::{self, HostOptions, UninstallOptions};
    use crate::system::fake::FakeSystem;

    const PASSWORD: &str = "Contrasena-Secreta-2026";
    const RELAY_PASSWORD: &str = "Contrasena-Relay-2026";

    fn host_plan(unattended: bool) -> Vec<Action> {
        plan::host_plan(
            &Layout::for_tests(),
            &HostOptions {
                unattended,
                autostart: false,
                public_relay: "192.168.1.20:4433".into(),
                local_relay: true,
                connection_file: Some(r"C:\Users\Prueba\Desktop\Awawa-conexion.rrs".into()),
            },
        )
        .unwrap()
    }

    fn uninstall_plan() -> Vec<Action> {
        plan::uninstall_plan(&Layout::for_tests(), UninstallOptions { keep_data: true })
    }

    fn log_file(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "awawa-native-worker-{name}-{}-{}.log",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

    type Run = (Vec<String>, Option<Result<Outcome, String>>);

    fn run(job: &str, plan: &[Action], secrets: Secrets, sys: &mut FakeSystem, path: &Path) -> Run {
        let mut lines = Vec::new();
        let mut done = None;
        run_job(job, plan, secrets, sys, path, &mut |msg| match msg {
            WorkerMsg::Line(line) => lines.push(line),
            WorkerMsg::Done(result) => {
                assert!(done.is_none(), "un solo Done");
                done = Some(result);
            }
        });
        (lines, done)
    }

    #[test]
    fn cabecera_formato_del_registro_y_mensajes() {
        let path = log_file("ok");
        let (lines, done) = run(
            "Desinstalar",
            &uninstall_plan(),
            Secrets::default(),
            &mut FakeSystem::new(),
            &path,
        );
        let text = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let cabecera = format!(
            "=== Awawa-Setup {} - Desinstalar ===",
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(lines.first(), Some(&cabecera));
        assert_eq!(
            lines.last().map(String::as_str),
            Some("Terminado sin errores.")
        );
        assert!(matches!(done, Some(Ok(_))));
        // Una linea del archivo por mensaje: "<segundos> <linea>".
        let file_lines: Vec<&str> = text.lines().collect();
        assert_eq!(file_lines.len(), lines.len());
        for (file_line, line) in file_lines.iter().zip(&lines) {
            let (stamp, rest) = file_line.split_once(' ').unwrap();
            assert!(stamp.parse::<u64>().unwrap() > 0, "{file_line}");
            assert_eq!(rest, line);
        }
    }

    #[test]
    fn el_fallo_del_plan_llega_como_done_con_error() {
        let path = log_file("err");
        let mut sys = FakeSystem::new();
        sys.fail_validation = true;
        let secrets = Secrets {
            password: None,
            relay_password: Some(Zeroizing::new(RELAY_PASSWORD.to_owned())),
        };
        let (lines, done) = run(
            "Recibir soporte",
            &host_plan(false),
            secrets,
            &mut sys,
            &path,
        );
        let _ = std::fs::remove_file(&path);
        let Some(Err(message)) = done else {
            panic!("se esperaba Done(Err)");
        };
        assert!(message.contains("dueno no confiable"));
        assert!(lines.iter().any(|l| l.starts_with("    ERROR: ")));
    }

    #[test]
    fn la_contrasena_llega_al_sistema_y_no_al_registro() {
        let layout = Layout::for_tests();
        let path = log_file("pw");
        let mut sys = FakeSystem::new();
        sys.relay_cert = Some((layout.relay_cert(), vec![0x30, 0x03, 1, 2, 3]));
        let secrets = Secrets {
            password: Some(Zeroizing::new(PASSWORD.to_owned())),
            relay_password: Some(Zeroizing::new(RELAY_PASSWORD.to_owned())),
        };
        let (lines, done) = run(
            "Recibir soporte",
            &host_plan(true),
            secrets,
            &mut sys,
            &path,
        );
        let text = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(matches!(done, Some(Ok(_))), "{lines:?}");
        assert_eq!(sys.delivered, [PASSWORD]);
        assert!(!text.contains(PASSWORD));
        assert!(!text.contains(RELAY_PASSWORD));
        assert!(
            lines
                .iter()
                .all(|l| !l.contains(PASSWORD) && !l.contains(RELAY_PASSWORD))
        );
    }

    #[test]
    fn sin_poder_crear_el_registro_sigue_enviando_lineas() {
        // `create_new` falla si el archivo ya existe: no se sobrescribe ni se sigue un enlace.
        let path = log_file("existe");
        std::fs::write(&path, b"previo").unwrap();
        let (lines, done) = run(
            "Desinstalar",
            &uninstall_plan(),
            Secrets::default(),
            &mut FakeSystem::new(),
            &path,
        );
        let text = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(text, "previo");
        assert!(!lines.is_empty());
        assert!(matches!(done, Some(Ok(_))));
    }
}
