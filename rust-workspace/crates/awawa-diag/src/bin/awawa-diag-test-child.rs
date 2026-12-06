//! Proceso hijo de las pruebas de integracion de `awawa-diag` (solo con `test-support`; no se
//! distribuye). Uso: `awawa-diag-test-child <escenario> <carpeta del rastro> [puerto local]`.
//! Con el prefijo `noinit-` el escenario corre sin llamar a `init` (linea base de comportamiento).

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use awawa_diag::{Config, Mode, PlanAction, Product, Stage};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetErrorMode(mode: u32) -> u32;
    fn RaiseException(code: u32, flags: u32, count: u32, args: *const usize);
}

/// `DelayLoadInfo` de `delayimp.h`, como la deja en la pila el ayudante de carga diferida.
#[repr(C)]
struct DelayLoadInfo {
    cb: u32,
    pidd: usize,
    ppfn: usize,
    dll: *const u8,
    import_by_name: i32,
    proc_name: *const u8,
    module: usize,
    function: usize,
    last_error: u32,
}

static DXGI: &[u8] = b"dxgi.dll\0";
static USER32: &[u8] = b"user32.dll\0";
static CREATE_WINDOW: &[u8] = b"CreateWindowExW\0";

fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn access_violation() -> ! {
    // SAFETY: no lo es a proposito: escribe en una direccion sin mapear para provocar 0xC0000005.
    unsafe { std::ptr::write_volatile(std::ptr::without_provenance_mut::<u8>(16), 1) };
    unreachable!("la escritura anterior no vuelve");
}

/// Simula el fallo del ayudante de carga diferida: `RaiseException` con el puntero a
/// `DelayLoadInfo` en `ExceptionInformation[0]`.
fn delay_load_failure(code: u32, by_name: bool) -> ! {
    let info = DelayLoadInfo {
        cb: size_of::<DelayLoadInfo>() as u32,
        pidd: 0,
        ppfn: 0,
        dll: if by_name {
            USER32.as_ptr()
        } else {
            DXGI.as_ptr()
        },
        import_by_name: i32::from(by_name),
        proc_name: if by_name {
            CREATE_WINDOW.as_ptr()
        } else {
            std::ptr::null()
        },
        module: 0,
        function: 0,
        last_error: 126,
    };
    let args = [(&raw const info) as usize];
    // SAFETY: un parametro: el puntero a `info`, vivo en la pila de este hilo.
    unsafe { RaiseException(code, 0, 1, args.as_ptr()) };
    unreachable!("una excepcion no continuable no vuelve");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (Some(scenario), Some(dir)) = (args.get(1), args.get(2)) else {
        eprintln!("uso: awawa-diag-test-child <escenario> <carpeta> [puerto]");
        std::process::exit(2);
    };
    let port: Option<u16> = args.get(3).and_then(|p| p.parse().ok());
    // Sin cuadro de Windows Error Reporting: igual con y sin `init`, asi los codigos se comparan.
    // SAFETY: SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX.
    unsafe { SetErrorMode(0x0001 | 0x0002) };
    let (with_init, scenario) = match scenario.strip_prefix("noinit-") {
        Some(s) => (false, s),
        None => (true, scenario.as_str()),
    };
    if scenario.starts_with("panic") {
        // Gancho previo: el de `awawa-diag` debe encadenarlo.
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            eprintln!("PREV_HOOK");
            default(info);
        }));
    }
    if with_init {
        awawa_diag::test_support::set_identity("alice", "DESKTOP-EXAMPLE");
        if let Some(port) = port {
            awawa_diag::test_support::use_local_collector(port);
        }
        let (product, mode) = if scenario == "failure-only" {
            (Product::SessionAgent, Mode::FailureOnly)
        } else {
            (Product::Installer, Mode::Full)
        };
        awawa_diag::init(Config {
            product,
            version: "0.1.0",
            mode,
            trail_dir: Some(PathBuf::from(dir)),
        });
        say(&format!("CODE {}", awawa_diag::code()));
    }
    match scenario {
        "av" => {
            awawa_diag::stage(Stage::CliParsed);
            awawa_diag::stage(Stage::GuiInit);
            access_violation();
        }
        "delay-mod" => {
            awawa_diag::stage(Stage::GuiInit);
            delay_load_failure(0xC06D_007E, false);
        }
        "delay-proc" => {
            awawa_diag::stage(Stage::GuiInit);
            delay_load_failure(0xC06D_007F, true);
        }
        "hang" => {
            awawa_diag::stage(Stage::CliParsed);
            awawa_diag::stage(Stage::GuiInit);
            say("READY");
            std::thread::sleep(Duration::from_secs(60));
        }
        "loop" => {
            awawa_diag::stage(Stage::CliParsed);
            awawa_diag::stage(Stage::GuiInit);
            say("RISK");
            access_violation();
        }
        "panic-thread" => {
            awawa_diag::stage(Stage::UiReady);
            let secret = 42;
            let _ = std::thread::spawn(move || panic!("secreto {secret}")).join();
            let _ = std::thread::spawn(|| panic!("mensaje fijo")).join();
            awawa_diag::finish();
        }
        "panic-main" => {
            awawa_diag::stage(Stage::UiReady);
            panic!("mensaje fijo principal");
        }
        "finish-threads" => {
            awawa_diag::stage(Stage::UiReady);
            let threads: Vec<_> = (0..2)
                .map(|_| std::thread::spawn(awawa_diag::finish))
                .collect();
            for t in threads {
                let _ = t.join();
            }
            awawa_diag::finish();
        }
        "failure-only" => {
            awawa_diag::stage(Stage::GuiInit);
            awawa_diag::stage(Stage::UiReady);
            awawa_diag::finish();
        }
        "fatal" => {
            awawa_diag::stage(Stage::GuiInit);
            let code = awawa_diag::fatal(
                Stage::GuiInit,
                "No se pudo crear la ventana en C:\\Users\\alice\\x",
            );
            say(&format!("FATAL {code}"));
            awawa_diag::finish();
        }
        "api" => {
            awawa_diag::stage(Stage::CliParsed);
            awawa_diag::stage(Stage::ProbeDxgi);
            awawa_diag::probe_dxgi();
            awawa_diag::probe_exe_hash();
            awawa_diag::stage(Stage::GuiInit);
            awawa_diag::recapture_modules();
            awawa_diag::stage(Stage::UiReady);
            awawa_diag::stage(Stage::PlanStart);
            std::thread::sleep(Duration::from_secs(2));
            let code = awawa_diag::fatal_plan_run(
                PlanAction::Run,
                20,
                Some("Registrar tarea del relay (inicio del sistema, LOCAL SERVICE)"),
                "El comando termino con codigo 1",
            );
            if args.iter().any(|a| a == "dialog") {
                awawa_diag::show_fatal_dialog("Prueba", &code);
            }
            awawa_diag::finish();
        }
        other => {
            eprintln!("escenario desconocido: {other}");
            std::process::exit(2);
        }
    }
}
