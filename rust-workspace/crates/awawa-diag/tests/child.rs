//! Pruebas de integracion con procesos hijos reales (`awawa-diag-test-child`): fallos no
//! controlados, carga diferida, `TerminateProcess`, bucle de cierres, panicos, `finish` desde varios
//! hilos y modos. Todo el trafico va a un colector local en 127.0.0.1 y los rastros a carpetas bajo
//! `CARGO_TARGET_TMPDIR`, nunca a la carpeta temporal real.

#[path = "../src/testsrv.rs"]
#[allow(dead_code)]
mod testsrv;

use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use testsrv::{Behavior, TestServer, closed_port};

const CHILD: &str = env!("CARGO_BIN_EXE_awawa-diag-test-child");
const TIMEOUT: Duration = Duration::from_secs(60);
const ACCESS_VIOLATION: i32 = 0xC000_0005_u32 as i32;
const DELAY_MOD: i32 = 0xC06D_007E_u32 as i32;
const DELAY_PROC: i32 = 0xC06D_007F_u32 as i32;

/// Carpeta vacia y propia de la prueba.
fn test_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("diag-child-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn trails(dir: &Path) -> Vec<PathBuf> {
    let mut list: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("Awawa-Diag-"))
        })
        .collect();
    list.sort();
    list
}

fn only_trail(dir: &Path) -> String {
    let list = trails(dir);
    assert_eq!(list.len(), 1, "se esperaba un rastro: {list:?}");
    std::fs::read_to_string(&list[0]).unwrap()
}

/// Hijo que se termina al soltarse (nunca quedan procesos vivos si una asercion falla).
struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn(scenario: &str, dir: &Path, port: Option<u16>) -> Guard {
    let mut cmd = Command::new(CHILD);
    cmd.arg(scenario).arg(dir);
    if let Some(port) = port {
        cmd.arg(port.to_string());
    }
    Guard(
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("hijo"),
    )
}

/// Lineas de la salida estandar del hijo, leidas en otro hilo.
fn stdout_lines(child: &mut Guard) -> Receiver<String> {
    let out = child.0.stdout.take().unwrap();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

fn expect_line(rx: &Receiver<String>, prefix: &str) -> String {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let line = rx
            .recv_timeout(left)
            .unwrap_or_else(|_| panic!("sin linea {prefix}"));
        if let Some(rest) = line.strip_prefix(prefix) {
            return rest.trim().to_string();
        }
    }
}

fn wait_exit(child: &mut Guard) -> Option<i32> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            return status.code();
        }
        assert!(Instant::now() < deadline, "el hijo no termino a tiempo");
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct Output {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run(scenario: &str, dir: &Path, port: Option<u16>) -> Output {
    let mut child = spawn(scenario, dir, port);
    let mut out = child.0.stdout.take().unwrap();
    let mut err = child.0.stderr.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = out.read_to_string(&mut text);
        text
    });
    let err_reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = err.read_to_string(&mut text);
        text
    });
    let code = wait_exit(&mut child);
    Output {
        code,
        stdout: reader.join().unwrap(),
        stderr: err_reader.join().unwrap(),
    }
}

fn code_of(out: &Output) -> String {
    out.stdout
        .lines()
        .find_map(|l| l.strip_prefix("CODE "))
        .expect("codigo")
        .to_string()
}

#[test]
fn violacion_de_acceso_registra_crash_y_conserva_el_codigo_de_salida() {
    let base = run("noinit-av", &test_dir("av-base"), None);
    assert_eq!(base.code, Some(ACCESS_VIOLATION));
    let dir = test_dir("av");
    let out = run("av", &dir, None);
    assert_eq!(
        out.code, base.code,
        "el filtro no debe cambiar el codigo de salida"
    );
    let trail = only_trail(&dir);
    let last = trail.lines().last().unwrap();
    assert!(
        last.contains(r#""kind":"crash","name":"crash","data":{"code":3221225477,"offset":"#),
        "{last}"
    );
    assert!(
        last.ends_with(r#","module":"awawa-diag-test-child.exe"}}"#),
        "{last}"
    );
    assert!(trail.contains(r#""name":"gui_init""#));
}

#[test]
fn carga_diferida_de_modulo_y_de_procedimiento() {
    for (scenario, exit, tail) in [
        (
            "delay-mod",
            DELAY_MOD,
            r#""module":"KERNELBASE.dll","dll":"dxgi.dll","proc":""}}"#,
        ),
        (
            "delay-proc",
            DELAY_PROC,
            r#""module":"KERNELBASE.dll","dll":"user32.dll","proc":"CreateWindowExW"}}"#,
        ),
    ] {
        let base = run(
            &format!("noinit-{scenario}"),
            &test_dir(&format!("{scenario}-base")),
            None,
        );
        assert_eq!(base.code, Some(exit), "{scenario}");
        let dir = test_dir(scenario);
        let out = run(scenario, &dir, None);
        assert_eq!(out.code, Some(exit), "{scenario}");
        let trail = only_trail(&dir);
        let last = trail.lines().last().unwrap();
        let code = exit as u32;
        assert!(
            last.contains(&format!(
                r#""kind":"crash","name":"crash","data":{{"code":{code},"#
            )),
            "{last}"
        );
        assert!(last.ends_with(tail), "{last}");
    }
}

#[test]
fn terminate_process_conserva_la_ultima_etapa() {
    let dir = test_dir("terminate");
    let mut child = spawn("hang", &dir, None);
    let lines = stdout_lines(&mut child);
    expect_line(&lines, "READY");
    child.0.kill().unwrap();
    wait_exit(&mut child);
    let trail = only_trail(&dir);
    let last = trail.lines().last().unwrap();
    assert!(
        last.contains(r#""kind":"stage","name":"gui_init""#),
        "{last}"
    );
}

#[test]
fn bucle_de_cierres_el_colector_recibe_n_antes_del_riesgo_de_n_mas_1() {
    let server = TestServer::start(Behavior::NoContent);
    let dir = test_dir("loop");
    let mut previous: Option<String> = None;
    for _ in 0..3 {
        let mut child = spawn("loop", &dir, Some(server.port));
        let lines = stdout_lines(&mut child);
        let code = expect_line(&lines, "CODE ");
        expect_line(&lines, "RISK");
        if let Some(prev) = &previous {
            // Al llegar a la etapa de riesgo, el colector ya tiene el `crash` de la corrida anterior.
            let received = server.wait_for(0, Duration::ZERO);
            assert!(
                received
                    .iter()
                    .any(|r| r.body.contains(&format!(r#""run":"{prev}"#))
                        && r.body.contains(r#""kind":"crash""#)),
                "la corrida {prev} no se entrego antes del riesgo de {code}"
            );
        }
        assert_eq!(wait_exit(&mut child), Some(ACCESS_VIOLATION));
        previous = Some(code);
    }
    // Solo queda el rastro de la ultima corrida; los anteriores se borraron tras el 204.
    let left = trails(&dir);
    assert_eq!(left.len(), 1, "{left:?}");
    let name = left[0].file_name().unwrap().to_string_lossy().to_string();
    assert!(
        name.starts_with(&format!("Awawa-Diag-{}", previous.unwrap())),
        "{name}"
    );
}

#[test]
fn panico_en_hilo_secundario_se_registra_y_encadena_el_gancho_previo() {
    let server = TestServer::start(Behavior::NoContent);
    let dir = test_dir("panic-thread");
    let out = run("panic-thread", &dir, Some(server.port));
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(out.stderr.matches("PREV_HOOK").count(), 2, "{}", out.stderr);
    let code = code_of(&out);
    let received = server.wait_for(1, Duration::from_secs(5));
    let all: String = received.iter().map(|r| r.body.as_str()).collect();
    assert!(all.contains(&format!(r#""run":"{code}"#)));
    assert!(
        !all.contains("secreto"),
        "un panico con formato no se envia"
    );
    assert!(all.contains(
        r#""kind":"fatal","name":"ui_ready","data":{"error":"panico con mensaje con formato (omitido)","location":""#
    ));
    assert!(all.contains(
        r#""kind":"fatal","name":"ui_ready","data":{"error":"mensaje fijo","location":""#
    ));
    assert!(all.contains(r#"awawa-diag-test-child.rs:"#));
    assert!(all.contains(r#""thread_main":false"#));
    assert!(!all.contains(r#""thread_main":true"#));
    // Entregado (204): el rastro se borro.
    assert!(trails(&dir).is_empty());
}

#[test]
fn panico_en_el_hilo_principal_no_cambia_el_codigo_de_salida() {
    let base = run("noinit-panic-main", &test_dir("panic-main-base"), None);
    let dir = test_dir("panic-main");
    let out = run("panic-main", &dir, None);
    assert_eq!(base.code, Some(101));
    assert_eq!(out.code, base.code);
    assert_eq!(out.stderr.matches("PREV_HOOK").count(), 1, "{}", out.stderr);
    let trail = only_trail(&dir);
    let last = trail.lines().last().unwrap();
    assert!(
        last.contains(r#""kind":"fatal","name":"ui_ready","data":{"error":"mensaje fijo principal","location":""#),
        "{last}"
    );
    assert!(last.ends_with(r#""thread_main":true}}"#), "{last}");
}

#[test]
fn finish_desde_dos_hilos_borra_el_rastro_una_vez() {
    let server = TestServer::start(Behavior::NoContent);
    let dir = test_dir("finish-threads");
    let out = run("finish-threads", &dir, Some(server.port));
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(trails(&dir).is_empty());
    let received = server.wait_for(3, Duration::from_secs(5));
    let all: String = received.iter().map(|r| r.body.as_str()).collect();
    assert_eq!(all.matches(r#""kind":"end""#).count(), 1, "{all}");
}

#[test]
fn failure_only_sana_no_envia_nada_y_borra_el_rastro() {
    let server = TestServer::start(Behavior::NoContent);
    let dir = test_dir("failure-only");
    let out = run("failure-only", &dir, Some(server.port));
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(server.wait_for(1, Duration::from_millis(1500)).is_empty());
    assert!(trails(&dir).is_empty());
}

#[test]
fn fatal_sin_entrega_conserva_el_rastro_y_con_entrega_lo_borra() {
    let dir = test_dir("fatal-down");
    let out = run("fatal", &dir, Some(closed_port()));
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    let trail = only_trail(&dir);
    assert!(trail.contains(r#""kind":"fatal","name":"gui_init""#));
    assert!(!trail.contains("alice"), "{trail}");
    let fatal_code = out
        .stdout
        .lines()
        .find_map(|l| l.strip_prefix("FATAL "))
        .unwrap()
        .to_string();
    assert_eq!(fatal_code, code_of(&out));
    assert_eq!(fatal_code.len(), 8);

    let server = TestServer::start(Behavior::NoContent);
    let dir = test_dir("fatal-up");
    let out = run("fatal", &dir, Some(server.port));
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(trails(&dir).is_empty());
    let all: String = server
        .wait_for(1, Duration::from_secs(5))
        .iter()
        .map(|r| r.body.as_str())
        .collect();
    assert!(all.contains(r#""kind":"fatal","name":"gui_init""#));
    assert!(!all.contains("alice"));
}

#[test]
fn api_completa_contra_el_colector_local() {
    let server = TestServer::start(Behavior::NoContent);
    let dir = test_dir("api");
    let out = run("api", &dir, Some(server.port));
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    let received = server.wait_for(1, Duration::from_secs(5));
    let all: String = received.iter().map(|r| r.body.as_str()).collect();
    for needle in [
        r#""kind":"start","name":"start""#,
        r#""kind":"probe","name":"dxgi_adapters""#,
        r#""kind":"probe","name":"exe_hash""#,
        r#""kind":"stage","name":"plan_start""#,
        r#""action":"Run","step":20,"label":"Registrar tarea del relay (inicio del sistema, LOCAL SERVICE)""#,
        r#""kind":"end","name":"end""#,
    ] {
        assert!(all.contains(needle), "falta {needle}");
    }
    for r in &received {
        assert_eq!(r.method, "POST");
        assert_eq!(r.path, "/v1/events");
    }
    assert!(trails(&dir).is_empty());
}
