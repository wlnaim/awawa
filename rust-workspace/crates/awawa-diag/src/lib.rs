//! Diagnostico remoto de Awawa (plan `docs\plan-diagnostico-remoto.md`, contrato v1 en
//! `diag-collector\contract\README.md`).
//!
//! Cada corrida instrumentada deja un rastro de etapas en disco (`Awawa-Diag-<run>.jsonl`), escrito y
//! sincronizado de forma sincrona en cada llamada, y lo envia al colector con WinHTTP en un hilo
//! aparte. Registra fallos controlados (`fatal`), panicos (gancho que encadena al anterior) y cierres
//! abruptos (filtro de excepciones no controladas que escribe una linea `crash`). Al arrancar sube los
//! rastros de corridas anteriores que no terminaron.
//!
//! # Garantias
//!
//! - Ninguna funcion publica entra en panico ni devuelve un error que haya que manejar: todo fallo
//!   de la instrumentacion se descarta en silencio. Si `init` no se llamo, todo lo demas es no-op.
//! - Toda espera de red esta acotada: 3 s (1 s para [`Product::SessionAgent`]). En una corrida sin
//!   pendientes que subir, el arranque no espera a la red.
//! - Reintentos: tras cada envio fallido consecutivo la espera se duplica (30 s, 60 s, 120 s, 240 s)
//!   y al quinto fallo el hilo de envio deja de reintentar por su cuenta durante el resto del
//!   proceso; el rastro sigue en disco y lo sube una corrida posterior. Un 204 reinicia la cuenta;
//!   `fatal` y `finish` conservan su intento forzado (acotado por el presupuesto de red).
//! - Importaciones estaticas solo de `kernel32`, `ntdll` y `bcryptprimitives`; `winhttp`, `user32`,
//!   `dxgi` y `advapi32` se cargan solo desde System32.
//! - Sin anulacion del endpoint en tiempo de ejecucion: lo fija `build.rs` con `AWAWA_DIAG_ENDPOINT`
//!   y `AWAWA_DIAG_KEY`; sin ellas (desarrollo, `cargo test`) no sale nada a la red y solo queda el
//!   rastro local.
//! - Jamas se registra usuario, equipo, dominio, SID, IP, IDs de sesion, contrasenas ni claves: todo
//!   texto pasa por la depuracion del contrato (seccion 7). De la linea de comandos no se registra
//!   nada (no hay API para ello).
//!
//! # Modos
//!
//! - [`Mode::Full`]: cada evento se envia conforme ocurre.
//! - [`Mode::FailureOnly`]: el rastro se escribe igual, pero no sale nada a la red (tampoco
//!   `start`) salvo que la corrida registre un `fatal`; entonces se envian todos sus eventos y los
//!   siguientes. Un `crash` no se envia en la corrida que muere (el filtro no usa la red): lo sube la
//!   corrida siguiente como pendiente.
//!
//! # Rastro en disco y pendientes
//!
//! - Ubicacion: la carpeta temporal de la cuenta, o [`Config::trail_dir`] (el servicio pasa
//!   `%ProgramData%\Awawa\diag`; el crate crea solo esa ultima carpeta, que hereda la DACL de la
//!   carpeta de datos ya endurecida).
//! - Tope de 65536 bytes por rastro; el escritor comparte solo lectura.
//! - [`finish`] borra el rastro por su manejador, salvo que la corrida tenga un `fatal` cuya entrega
//!   no se confirmo (204): entonces queda en disco y lo sube la siguiente corrida.
//! - Pendientes, al arrancar: como mucho 8 rastros procesados por arranque (no cuentan los rechazados
//!   por confianza ni los saltados por escritor vivo; se examinan como mucho 64 por arranque); uno
//!   con mas de 30 dias se borra sin subir. Solo se aceptan archivos regulares, de un enlace, cuyo
//!   dueno sea el `TokenOwner` del proceso; se suben segun la tabla 5.1 del contrato y se borran por
//!   manejador tras el 204. Si hay algo que subir, la primera etapa de riesgo ([`Stage::ProbeDxgi`] o
//!   [`Stage::GuiInit`]) espera esa subida con el presupuesto de red.
//!
//! # Integracion por binario
//!
//! Instalador (`awawa-installer`, solo la ruta de interfaz, despues de interpretar los argumentos;
//! `win32::restrict_dll_search_to_system32()` sigue siendo la primera instruccion de `main`):
//!
//! ```no_run
//! use awawa_diag::{Config, Mode, PlanAction, Product, Stage};
//! # fn run_gui() -> Result<(), String> { Ok(()) }
//! # fn run_plan() -> Result<(), (PlanAction, u32, Option<&'static str>, String)> { Ok(()) }
//! awawa_diag::init(Config {
//!     product: Product::Installer,
//!     version: env!("CARGO_PKG_VERSION"),
//!     mode: Mode::Full,
//!     trail_dir: None,
//! });
//! awawa_diag::stage(Stage::CliParsed);
//! awawa_diag::stage(Stage::ProbeDxgi); // etapa de riesgo: aqui se espera la subida de pendientes
//! awawa_diag::probe_dxgi();
//! awawa_diag::probe_exe_hash(); // en otro hilo
//! awawa_diag::stage(Stage::GuiInit);
//! let result = std::panic::catch_unwind(run_gui); // dentro: stage(UiReady), recapture_modules()...
//! match result {
//!     Ok(Ok(())) => awawa_diag::finish(),
//!     Ok(Err(e)) => {
//!         let code = awawa_diag::fatal(Stage::GuiInit, &e);
//!         awawa_diag::show_fatal_dialog(&format!("No se pudo iniciar la interfaz: {e}"), &code);
//!         awawa_diag::finish();
//!         std::process::exit(1);
//!     }
//!     Err(panic) => {
//!         // El gancho de panico ya registro el `fatal`; solo se muestra el codigo.
//!         awawa_diag::show_fatal_dialog("Error interno del instalador.", &awawa_diag::code());
//!         std::panic::resume_unwind(panic);
//!     }
//! }
//! // Dentro de la interfaz, al ejecutar el plan:
//! awawa_diag::stage(Stage::PlanStart);
//! match run_plan() {
//!     Ok(()) => awawa_diag::stage(Stage::PlanDone),
//!     Err((action, step, label, error)) => {
//!         // Sin dialogo: la interfaz ya muestra el fallo.
//!         awawa_diag::fatal_plan_run(action, step, label, &error);
//!     }
//! }
//! ```
//!
//! Tras `GuiInit`, cuando ya cargaron el controlador grafico y sus DLL, el instalador llama a
//! [`recapture_modules`] para que un `crash` dentro de ellas lleve su nombre.
//!
//! Host y operador (`Mode::Full`; etapas `GuiInit`, `UiReady`; dialogo desde `main`; el operador
//! conserva el mensaje que ya imprime):
//!
//! ```no_run
//! use awawa_diag::{Config, Mode, Product, Stage};
//! # fn run_native() -> Result<(), String> { Ok(()) }
//! awawa_diag::init(Config {
//!     product: Product::Host, // o Product::Operator
//!     version: env!("CARGO_PKG_VERSION"),
//!     mode: Mode::Full,
//!     trail_dir: None,
//! });
//! awawa_diag::stage(Stage::GuiInit);
//! if let Err(e) = run_native() {
//!     let code = awawa_diag::fatal(Stage::GuiInit, &e);
//!     awawa_diag::show_fatal_dialog(&format!("No se pudo iniciar la interfaz: {e}"), &code);
//! }
//! awawa_diag::finish();
//! ```
//!
//! Agente de sesion (`Mode::FailureOnly`, presupuesto de 1 s; `init` despues de validar los
//! argumentos y nunca con `--once`; nunca dialogos; toda salida por `process::exit` llama antes a
//! `finish` o a `fatal`):
//!
//! ```no_run
//! use awawa_diag::{Config, Mode, Product, Stage};
//! # fn open_pipe() -> Result<(), String> { Ok(()) }
//! awawa_diag::init(Config {
//!     product: Product::SessionAgent,
//!     version: env!("CARGO_PKG_VERSION"),
//!     mode: Mode::FailureOnly,
//!     trail_dir: None,
//! });
//! if let Err(e) = open_pipe() {
//!     awawa_diag::fatal(Stage::CliParsed, &e);
//!     awawa_diag::finish();
//!     std::process::exit(3);
//! }
//! awawa_diag::stage(Stage::GuiInit);
//! awawa_diag::stage(Stage::UiReady);
//! awawa_diag::finish();
//! ```
//!
//! Servicio (`Mode::FailureOnly`, solo al correr como servicio, no en `install`/`uninstall`; rastro
//! en su carpeta de datos; nunca dialogos; no carga `user32` ni ejecuta la sonda DXGI):
//!
//! ```no_run
//! use awawa_diag::{Config, Mode, Product, Stage};
//! # let data_dir = std::path::PathBuf::from(r"C:\ProgramData\Awawa");
//! # fn service_main() -> Result<(), String> { Ok(()) }
//! awawa_diag::init(Config {
//!     product: Product::Service,
//!     version: env!("CARGO_PKG_VERSION"),
//!     mode: Mode::FailureOnly,
//!     trail_dir: Some(data_dir.join("diag")),
//! });
//! awawa_diag::stage(Stage::ServiceRun);
//! if let Err(e) = service_main() {
//!     awawa_diag::fatal(Stage::ServiceRun, &e);
//! }
//! awawa_diag::finish();
//! ```

mod contract;
mod crash;
#[cfg(test)]
mod endpoint;
mod json;
mod net;
mod pending;
mod probe;
mod scrub;
mod snapshot;
mod sys;
#[cfg(test)]
mod testsrv;

use std::cell::Cell;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use contract::Header;
use json::Value;
use net::{Endpoint, Sender};
use scrub::Scrubber;

/// Binario que emite la corrida (contrato, seccion 8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Product {
    Installer,
    Host,
    Operator,
    SessionAgent,
    Service,
}

impl Product {
    fn as_str(self) -> &'static str {
        match self {
            Product::Installer => "installer",
            Product::Host => "host",
            Product::Operator => "operator",
            Product::SessionAgent => "session-agent",
            Product::Service => "service",
        }
    }
}

/// Que se envia de la corrida (ver "Modos" arriba).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Full,
    FailureOnly,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Mode::Full => "full",
            Mode::FailureOnly => "failure_only",
        }
    }
}

/// Etapas (lista cerrada del contrato, seccion 8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    CliParsed,
    /// Etapa de riesgo: antes de la sonda DXGI.
    ProbeDxgi,
    /// Etapa de riesgo: antes de crear la ventana.
    GuiInit,
    UiReady,
    PlanStart,
    PlanDone,
    ServiceRun,
}

const STAGES: [Stage; 7] = [
    Stage::CliParsed,
    Stage::ProbeDxgi,
    Stage::GuiInit,
    Stage::UiReady,
    Stage::PlanStart,
    Stage::PlanDone,
    Stage::ServiceRun,
];

impl Stage {
    fn as_str(self) -> &'static str {
        contract::STAGES[self as usize]
    }

    fn is_risk(self) -> bool {
        matches!(self, Stage::ProbeDxgi | Stage::GuiInit)
    }
}

/// Variante de `plan::Action` del instalador que fallo (contrato, seccion 8.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanAction {
    Run,
    CreateInstallDir,
    Extract,
    ValidateProgramFiles,
    CreateRelayDataDir,
    CreateDir,
    WriteFile,
    RemoveFile,
    RemoveDir,
    RemoveDirIfEmpty,
    WaitForFile,
    CreateShortcut,
    RemoveService,
    StartService,
    RestartService,
    ConfigurePassword,
    ReadServiceIdentity,
    WriteConnectionFile,
}

impl PlanAction {
    fn as_str(self) -> &'static str {
        contract::ACTIONS[self as usize]
    }
}

/// Configuracion de [`init`].
#[derive(Clone, Debug)]
pub struct Config {
    pub product: Product,
    /// Version del binario (`env!("CARGO_PKG_VERSION")`); de 1 a 32 caracteres de
    /// `[0-9A-Za-z.+_-]`, si no la instrumentacion queda desactivada.
    pub version: &'static str,
    pub mode: Mode,
    /// Carpeta del rastro y de los pendientes; `None` = carpeta temporal de la cuenta. Si no
    /// existe se crea (solo el ultimo nivel).
    pub trail_dir: Option<PathBuf>,
}

/// Texto que reemplaza el mensaje de un panico con formato (que puede llevar datos): no se envia.
const FORMATTED_PANIC: &str = "panico con mensaje con formato (omitido)";

const FILE_APPEND_DATA: u32 = 0x0004;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const DELETE: u32 = 0x0001_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_SHARE_READ: u32 = 0x1;

struct Inner {
    trail: Option<File>,
    /// Eventos ya escritos de la corrida (para `FailureOnly`, que los envia todos al primer fallo).
    lines: Vec<String>,
    failure: bool,
}

struct State {
    product: Product,
    mode: Mode,
    run: String,
    scrubber: Scrubber,
    budget: Duration,
    init_thread: u32,
    exe: Option<PathBuf>,
    sender: Option<Sender>,
    inner: Mutex<Inner>,
    finished: AtomicBool,
    pending_uploads: AtomicBool,
    risk_waited: AtomicBool,
}

static STATE: OnceLock<Option<State>> = OnceLock::new();
/// Ultima etapa emitida (0 = ninguna; si no, indice + 1), para el `fatal` del gancho de panico.
static LAST_STAGE: AtomicU8 = AtomicU8::new(0);

thread_local! {
    /// El hilo ya esta dentro de la instrumentacion (evita reentrar desde el gancho de panico).
    static IN_DIAG: Cell<bool> = const { Cell::new(false) };
}

struct Reentry;

impl Reentry {
    fn enter() -> Option<Self> {
        if IN_DIAG.get() {
            return None;
        }
        IN_DIAG.set(true);
        Some(Reentry)
    }
}

impl Drop for Reentry {
    fn drop(&mut self) {
        IN_DIAG.set(false);
    }
}

fn initialized() -> Option<&'static State> {
    STATE.get().and_then(Option::as_ref)
}

fn active() -> Option<&'static State> {
    initialized().filter(|st| !st.finished.load(Ordering::Acquire))
}

fn lock(m: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn current_thread() -> u32 {
    // SAFETY: sin argumentos.
    unsafe { sys::GetCurrentThreadId() }
}

fn identity() -> (String, String) {
    #[cfg(feature = "test-support")]
    if let Some(pair) = test_support::identity() {
        return pair;
    }
    let var = |k: &str| {
        std::env::var_os(k)
            .map(|v| v.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    (var("USERNAME"), var("COMPUTERNAME"))
}

fn endpoint() -> Option<Endpoint> {
    #[cfg(feature = "test-support")]
    if let Some(port) = test_support::local_port() {
        return Some(Endpoint {
            host: "127.0.0.1".into(),
            port,
            path: "/v1/events".into(),
            key: test_support::KEY.into(),
            secure: false,
        });
    }
    Endpoint::from_build()
}

/// Crea el rastro (`create_new`, comparte solo lectura) y escribe la cabecera.
fn open_trail(dir: &Path, header: &Header) -> Option<File> {
    let file = OpenOptions::new()
        .append(true)
        .create_new(true)
        .access_mode(FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE)
        .share_mode(FILE_SHARE_READ)
        .open(dir.join(format!("Awawa-Diag-{}.jsonl", header.run)))
        .ok()?;
    let line = header.line() + "\n";
    if !crash::reserve(line.len()) || (&file).write_all(line.as_bytes()).is_err() {
        sys::delete_on_close(&file);
        return None;
    }
    let _ = file.sync_data();
    Some(file)
}

fn build_state(config: &Config) -> Option<State> {
    if !contract::valid_version(config.version) {
        return None;
    }
    let mut raw = [0u8; 16];
    sys::random(&mut raw);
    let run: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    crash::start_clock();
    let (user, host) = identity();
    let header = Header {
        run: run.clone(),
        product: config.product.as_str().into(),
        version: config.version.into(),
        mode: config.mode.as_str().into(),
    };
    let dir = match &config.trail_dir {
        Some(dir) => {
            let _ = std::fs::create_dir(dir);
            dir.clone()
        }
        None => std::env::temp_dir(),
    };
    let trail = open_trail(&dir, &header);
    let budget = if config.product == Product::SessionAgent {
        Duration::from_secs(1)
    } else {
        Duration::from_secs(3)
    };
    let sender = endpoint().map(|ep| {
        let prefix =
            contract::envelope_prefix(&ep.key, &run, config.product.as_str(), config.version);
        Sender::new(ep, budget, prefix)
    });
    crash::install_filter(&user, &host);
    Some(State {
        product: config.product,
        mode: config.mode,
        run,
        scrubber: Scrubber::client(&user, &host),
        budget,
        init_thread: current_thread(),
        exe: std::env::current_exe().ok(),
        sender,
        inner: Mutex::new(Inner {
            trail,
            lines: Vec::new(),
            failure: false,
        }),
        finished: AtomicBool::new(false),
        pending_uploads: AtomicBool::new(false),
        risk_waited: AtomicBool::new(false),
    })
}

/// Inicia la instrumentacion de la corrida: identificador aleatorio (`ProcessPrng`), rastro, gancho
/// de panico, filtro de excepciones, evento `start` y procesamiento de pendientes. Solo la primera
/// llamada tiene efecto. No espera a la red.
pub fn init(config: Config) {
    let mut first = false;
    let state = STATE.get_or_init(|| {
        first = true;
        build_state(&config)
    });
    let (true, Some(st)) = (first, state.as_ref()) else {
        return;
    };
    let dir = config.trail_dir.clone().unwrap_or_else(std::env::temp_dir);
    if let Some(file) = &lock(&st.inner).trail {
        crash::attach_trail(file.as_raw_handle());
    }
    crash::publish_modules(crash::capture_modules(&st.scrubber));
    install_panic_hook();
    let info = snapshot::collect(st.product, st.exe.as_deref());
    record(st, "start", "start", info.data());
    let key = st.sender.as_ref().map(|s| s.key().to_string());
    let outcome = pending::process(
        &dir,
        &st.run,
        &pending::ExpectedOwner::Process,
        key.as_deref(),
    );
    if let Some(sender) = &st.sender {
        for job in outcome.jobs {
            st.pending_uploads.store(true, Ordering::Release);
            sender.push_pending(job);
        }
    }
}

/// Escribe el evento en disco (sincrono) y lo encola segun el modo. `false` si no se registro.
fn record(st: &State, kind: &str, name: &str, data: Vec<(&'static str, Value)>) -> bool {
    let Some(_guard) = Reentry::enter() else {
        return false;
    };
    let mut inner = lock(&st.inner);
    let seq = crash::SEQ.fetch_add(1, Ordering::AcqRel);
    let event = contract::event(seq, crash::elapsed_ms(), kind, name, data);
    let Some(event) = contract::canon_event(&event, &st.scrubber) else {
        return false;
    };
    let line = event.json;
    if !crash::reserve(line.len() + 1) {
        return false;
    }
    if let Some(file) = &inner.trail {
        let mut bytes = Vec::with_capacity(line.len() + 1);
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');
        let _ = (&*file).write_all(&bytes);
        let _ = file.sync_data();
    }
    let failure_now = kind == "fatal";
    if let Some(sender) = &st.sender {
        match st.mode {
            Mode::Full => sender.push_own([line.clone()]),
            Mode::FailureOnly if inner.failure => sender.push_own([line.clone()]),
            Mode::FailureOnly if failure_now => {
                sender.push_own(inner.lines.iter().cloned().chain([line.clone()]));
            }
            Mode::FailureOnly => {}
        }
    }
    inner.lines.push(line);
    inner.failure |= failure_now;
    true
}

fn fatal_data(error: &str, location: &str, thread_main: bool) -> Vec<(&'static str, Value)> {
    vec![
        ("error", Value::str(error)),
        ("location", Value::str(location)),
        ("thread_main", Value::Bool(thread_main)),
    ]
}

fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        on_panic(info);
        previous(info);
    }));
}

/// Mensaje que se registra de un panico: solo una carga `&'static str`.
fn panic_message(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&'static str>()
        .copied()
        .unwrap_or(FORMATTED_PANIC)
}

/// Solo registra: no vacia, no muestra dialogos, no cambia nada del panico.
fn on_panic(info: &std::panic::PanicHookInfo<'_>) {
    let Some(st) = active() else { return };
    let location = info
        .location()
        .map(|l| format!("{}:{}", l.file(), l.line()))
        .unwrap_or_default();
    let stage = match LAST_STAGE.load(Ordering::Acquire) {
        0 => Stage::CliParsed,
        n => STAGES[usize::from(n - 1)],
    };
    let data = fatal_data(
        panic_message(info.payload()),
        &location,
        current_thread() == st.init_thread,
    );
    record(st, "fatal", stage.as_str(), data);
}

/// Escribe la etapa en disco antes de volver y la encola. La primera etapa de riesgo espera, con el
/// presupuesto de red, la subida de los pendientes que haya.
pub fn stage(stage: Stage) {
    let Some(st) = active() else { return };
    if stage.is_risk()
        && st.pending_uploads.load(Ordering::Acquire)
        && !st.risk_waited.swap(true, Ordering::AcqRel)
        && let Some(sender) = &st.sender
    {
        sender.wait_pending(st.budget);
    }
    LAST_STAGE.store(stage as u8 + 1, Ordering::Release);
    record(st, "stage", stage.as_str(), Vec::new());
}

fn finish_fatal(st: &State) -> String {
    if let Some(sender) = &st.sender {
        sender.flush(st.budget);
    }
    st.run[..8].to_string()
}

/// Registra un fallo controlado en `stage` (la etapa en que ocurrio), vacia con espera acotada y
/// devuelve el codigo de diagnostico (8 caracteres; vacio si `init` no se llamo).
pub fn fatal(stage: Stage, error: &str) -> String {
    let Some(st) = active() else {
        return String::new();
    };
    record(
        st,
        "fatal",
        stage.as_str(),
        fatal_data(error, "", current_thread() == st.init_thread),
    );
    finish_fatal(st)
}

/// Como [`fatal`], para el fallo del plan de instalacion (`fatal` de nombre `plan_run`): `action`
/// que fallo, `step` (indice base 0 en el plan) y, solo con [`PlanAction::Run`], su etiqueta fija
/// (se conservan solo los caracteres ASCII imprimibles; con otra accion se ignora).
pub fn fatal_plan_run(action: PlanAction, step: u32, label: Option<&str>, error: &str) -> String {
    let Some(st) = active() else {
        return String::new();
    };
    let mut data = fatal_data(error, "", current_thread() == st.init_thread);
    data.push(("action", Value::str(action.as_str())));
    data.push(("step", Value::Int(step.into())));
    if action == PlanAction::Run
        && let Some(label) = label
    {
        let label: String = label.chars().filter(|c| (' '..='~').contains(c)).collect();
        data.push(("label", Value::Str(label)));
    }
    record(st, "fatal", "plan_run", data);
    finish_fatal(st)
}

/// Escribe `end`, vacia con espera acotada y borra el rastro por su manejador; si la corrida tiene
/// un `fatal` sin entrega confirmada, el rastro queda para la siguiente corrida. Idempotente y
/// segura desde varios hilos; despues, todo es no-op.
pub fn finish() {
    let Some(st) = initialized() else { return };
    if st.finished.swap(true, Ordering::AcqRel) {
        return;
    }
    record(st, "end", "end", Vec::new());
    let delivered = st.sender.as_ref().is_some_and(|s| s.flush(st.budget));
    let mut inner = lock(&st.inner);
    let keep = inner.failure && !delivered;
    if let Some(file) = inner.trail.take() {
        crash::detach_trail();
        if !keep {
            sys::delete_on_close(&file);
        }
    }
}

/// Codigo de diagnostico de la corrida (los 8 primeros caracteres del `run`); vacio si `init` no se
/// llamo. Para el dialogo tras un panico del hilo principal.
pub fn code() -> String {
    initialized().map_or_else(String::new, |st| st.run[..8].to_string())
}

/// Sonda `dxgi_adapters` (sincrona; DXGI cargada solo desde System32). No-op en el servicio.
pub fn probe_dxgi() {
    let Some(st) = active() else { return };
    if st.product == Product::Service {
        return;
    }
    record(st, "probe", "dxgi_adapters", probe::dxgi().data());
}

/// Sonda `exe_hash`: SHA-256 del ejecutable, calculado en otro hilo; el evento llega cuando termina.
pub fn probe_exe_hash() {
    let Some(st) = active() else { return };
    let Some(exe) = st.exe.clone() else { return };
    let _ = std::thread::Builder::new()
        .name("awawa-diag-hash".into())
        .spawn(move || {
            if let Some(hash) = probe::sha256_hex(&exe)
                && let Some(st) = active()
            {
                record(st, "probe", "exe_hash", vec![("sha256", Value::Str(hash))]);
            }
        });
}

/// Vuelve a capturar la tabla de modulos del filtro de excepciones (base, tamano y nombre) y la
/// publica con intercambio atomico. El instalador la llama tras `GuiInit`.
pub fn recapture_modules() {
    let Some(st) = active() else { return };
    crash::publish_modules(crash::capture_modules(&st.scrubber));
}

/// Dialogo nativo de error (`MessageBoxW` de user32 cargada dinamicamente) con el texto y, si no es
/// vacio, la linea `Codigo de diagnostico: <codigo>`. El crate nunca lo muestra por su cuenta; solo
/// tiene efecto en el instalador, el host y el operador.
pub fn show_fatal_dialog(text: &str, code: &str) {
    type MessageBoxW = unsafe extern "system" fn(sys::Handle, *const u16, *const u16, u32) -> i32;
    const MB_ICONERROR: u32 = 0x10;
    const MB_SETFOREGROUND: u32 = 0x0001_0000;
    let Some(st) = initialized() else { return };
    if !matches!(
        st.product,
        Product::Installer | Product::Host | Product::Operator
    ) {
        return;
    }
    let Some(user32) = sys::system_library("user32.dll") else {
        return;
    };
    // SAFETY: firma de MessageBoxW.
    let Some(message_box) = (unsafe { sys::symbol::<MessageBoxW>(user32, c"MessageBoxW") }) else {
        return;
    };
    let message = if code.is_empty() {
        text.to_string()
    } else {
        format!("{text}\n\nCodigo de diagnostico: {code}")
    };
    let message = sys::wide(message.as_ref());
    let caption = sys::wide("Awawa".as_ref());
    // SAFETY: sin ventana duena; cadenas anchas terminadas en NUL vivas durante la llamada.
    unsafe {
        message_box(
            core::ptr::null_mut(),
            message.as_ptr(),
            caption.as_ptr(),
            MB_ICONERROR | MB_SETFOREGROUND,
        )
    };
}

/// Solo pruebas (`test-support`): llamar antes de [`init`].
#[cfg(feature = "test-support")]
pub mod test_support {
    use std::sync::Mutex;

    /// Clave de ejemplo del contrato.
    pub const KEY: &str = "EXAMPLE-KEY-NOT-REAL-0000";
    static LOCAL_PORT: Mutex<Option<u16>> = Mutex::new(None);
    static IDENTITY: Mutex<Option<(String, String)>> = Mutex::new(None);

    /// Envia a `http://127.0.0.1:<port>/v1/events` (sin TLS) con la clave de ejemplo.
    pub fn use_local_collector(port: u16) {
        *LOCAL_PORT.lock().unwrap_or_else(|e| e.into_inner()) = Some(port);
    }

    /// Usuario y equipo para la depuracion, en lugar de `USERNAME` y `COMPUTERNAME`.
    pub fn set_identity(user: &str, host: &str) {
        *IDENTITY.lock().unwrap_or_else(|e| e.into_inner()) = Some((user.into(), host.into()));
    }

    pub(crate) fn local_port() -> Option<u16> {
        *LOCAL_PORT.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn identity() -> Option<(String, String)> {
        IDENTITY.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::tests::contract_dir;
    use crate::endpoint::{parse_endpoint, valid_key};

    #[test]
    fn listas_cerradas_en_el_orden_del_contrato() {
        for (i, s) in STAGES.iter().enumerate() {
            assert_eq!(*s as usize, i);
        }
        assert_eq!(Stage::ServiceRun.as_str(), "service_run");
        assert_eq!(
            PlanAction::WriteConnectionFile.as_str(),
            "WriteConnectionFile"
        );
        assert_eq!(PlanAction::Run.as_str(), "Run");
        for p in [
            Product::Installer,
            Product::Host,
            Product::Operator,
            Product::SessionAgent,
            Product::Service,
        ] {
            assert!(contract::PRODUCTS.contains(&p.as_str()));
        }
    }

    #[test]
    fn panico_con_formato_no_se_registra() {
        let secret = String::from("secreto 42");
        let formatted: Box<dyn std::any::Any + Send> = Box::new(secret);
        assert_eq!(panic_message(formatted.as_ref()), FORMATTED_PANIC);
        let fixed: Box<dyn std::any::Any + Send> = Box::new("mensaje fijo");
        assert_eq!(panic_message(fixed.as_ref()), "mensaje fijo");
    }

    #[test]
    fn sin_init_todo_es_no_op() {
        // En el proceso de pruebas unitarias nunca se llama a `init`.
        stage(Stage::GuiInit);
        assert_eq!(fatal(Stage::GuiInit, "x"), "");
        assert_eq!(fatal_plan_run(PlanAction::Run, 0, Some("x"), "x"), "");
        assert_eq!(code(), "");
        probe_dxgi();
        probe_exe_hash();
        recapture_modules();
        show_fatal_dialog("x", "y");
        finish();
        assert!(initialized().is_none());
    }

    /// Muestras construidas con los constructores de eventos del crate (no reanalizando la muestra).
    #[test]
    fn eventos_propios_igual_a_las_muestras() {
        let sc = Scrubber::client("alice", "DESKTOP-EXAMPLE");
        let ev = |seq, t, kind, name, data| {
            contract::canon_event(&contract::event(seq, t, kind, name, data), &sc)
                .unwrap()
                .json
        };
        let request = |file: &str, run: &str, product: &str, events: &[String]| {
            let expected =
                std::fs::read(contract_dir().join("samples/requests/valid").join(file)).unwrap();
            let prefix = contract::envelope_prefix(test_key(), run, product, "0.1.0");
            assert_eq!(
                contract::body(&prefix, events).as_bytes(),
                &expected[..],
                "{file}"
            );
        };
        let workstation = snapshot::StartInfo {
            os_major: 10,
            os_minor: 0,
            os_build: 26100,
            product_type: "workstation",
            installation_type: "Client".into(),
            edition: "Professional".into(),
            arch: "x64",
            elevated: true,
            rdp: false,
            utc: "2026-12-05T14:03:09Z".into(),
            zone_id: Some(3),
            exe_size: 44_040_192,
            missing_dlls: Vec::new(),
        };
        let server_core = snapshot::StartInfo {
            os_build: 20348,
            product_type: "server",
            installation_type: "Server Core".into(),
            edition: "ServerStandardCore".into(),
            rdp: true,
            utc: "2026-12-05T09:41:55Z".into(),
            zone_id: None,
            missing_dlls: vec!["dxgi.dll", "uiautomationcore.dll"],
            ..workstation
        };
        let start = ev(0, 0, "start", "start", workstation.data());
        request(
            "start-installer-workstation.json",
            "a1b2c3d4e5f60718293a4b5c6d7e0001",
            "installer",
            std::slice::from_ref(&start),
        );
        request(
            "start-installer-server-core.json",
            "a1b2c3d4e5f60718293a4b5c6d7e0002",
            "installer",
            &[ev(0, 0, "start", "start", server_core.data())],
        );
        let times = [4, 9, 215, 640, 9000, 41000, 41001];
        let mut all = vec![start.clone()];
        for (i, s) in STAGES.iter().enumerate() {
            all.push(ev(i as u32 + 1, times[i], "stage", s.as_str(), Vec::new()));
        }
        all.push(ev(8, 41010, "end", "end", Vec::new()));
        request(
            "stages-all-and-end.json",
            "a1b2c3d4e5f60718293a4b5c6d7e0003",
            "installer",
            &all,
        );
        request(
            "fatal-gui-init.json",
            "a1b2c3d4e5f60718293a4b5c6d7e000f",
            "installer",
            &[ev(
                0,
                230,
                "fatal",
                "gui_init",
                fatal_data(
                    "No se pudo crear la ventana: NoAvailableAdapter",
                    "crates\\awawa-installer\\src\\main.rs:412:13",
                    true,
                ),
            )],
        );
        let mut plan = fatal_data(
            "Fallo la extraccion de awawa-host.exe: acceso denegado (os error 5)",
            "",
            false,
        );
        plan.push(("action", Value::str(PlanAction::Extract.as_str())));
        plan.push(("step", Value::Int(12)));
        request(
            "fatal-plan-run-without-label.json",
            "a1b2c3d4e5f60718293a4b5c6d7e0010",
            "installer",
            &[ev(0, 12000, "fatal", "plan_run", plan)],
        );
        let mut plan = fatal_data("El comando termino con codigo 1", "", false);
        plan.push(("action", Value::str(PlanAction::Run.as_str())));
        plan.push(("step", Value::Int(20)));
        plan.push((
            "label",
            Value::str("Registrar tarea del relay (inicio del sistema, LOCAL SERVICE)"),
        ));
        request(
            "fatal-plan-run-with-label.json",
            "a1b2c3d4e5f60718293a4b5c6d7e0011",
            "installer",
            &[ev(0, 15000, "fatal", "plan_run", plan)],
        );
        request(
            "probe-exe-hash.json",
            "a1b2c3d4e5f60718293a4b5c6d7e0006",
            "installer",
            &[ev(
                0,
                210,
                "probe",
                "exe_hash",
                vec![(
                    "sha256",
                    Value::str("8e3ff548554b2c5bb9856e1110d0fd8c1730abb40eb904914e8be9f2d153a625"),
                )],
            )],
        );
        // Rastro en disco byte a byte: cabecera + los mismos eventos del rastro 0065.
        let trail = std::fs::read(
            contract_dir().join("samples/trails/Awawa-Diag-a1b2c3d4e5f60718293a4b5c6d7e0065.jsonl"),
        )
        .unwrap();
        let header = Header {
            run: "a1b2c3d4e5f60718293a4b5c6d7e0065".into(),
            product: "installer".into(),
            version: "0.1.0".into(),
            mode: "full".into(),
        };
        let dxgi = probe::Dxgi::Adapters(vec![
            probe::Adapter {
                desc: "NVIDIA GeForce RTX 4060".into(),
                vendor: 4318,
                device: 10080,
                vram_mb: 8188,
                software: false,
            },
            probe::Adapter {
                desc: "Microsoft Basic Render Driver".into(),
                vendor: 5140,
                device: 140,
                vram_mb: 0,
                software: true,
            },
        ]);
        let lines = [
            header.line(),
            start,
            ev(1, 5, "stage", "cli_parsed", Vec::new()),
            ev(2, 9, "stage", "probe_dxgi", Vec::new()),
            ev(3, 31, "probe", "dxgi_adapters", dxgi.data()),
            ev(
                4,
                210,
                "probe",
                "exe_hash",
                vec![(
                    "sha256",
                    Value::str("8e3ff548554b2c5bb9856e1110d0fd8c1730abb40eb904914e8be9f2d153a625"),
                )],
            ),
            ev(5, 215, "stage", "gui_init", Vec::new()),
            ev(6, 640, "stage", "ui_ready", Vec::new()),
            ev(7, 9000, "stage", "plan_start", Vec::new()),
            ev(8, 41000, "stage", "plan_done", Vec::new()),
            ev(9, 41010, "end", "end", Vec::new()),
        ];
        let produced: String = lines.iter().map(|l| format!("{l}\n")).collect();
        assert_eq!(produced.as_bytes(), &trail[..]);
    }

    fn test_key() -> &'static str {
        "EXAMPLE-KEY-NOT-REAL-0000"
    }

    #[test]
    fn casos_de_endpoint_del_contrato() {
        let text =
            std::fs::read_to_string(contract_dir().join("samples/endpoint-cases.json")).unwrap();
        let Some(Value::Arr(cases)) = json::parse(&text) else {
            panic!("endpoint-cases.json")
        };
        let field = |c: &Value, k: &str| -> Value {
            let Value::Obj(m) = c else { panic!() };
            m.iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        let mut checked = 0;
        for case in &cases {
            let Value::Str(name) = field(case, "name") else {
                panic!()
            };
            let Value::Str(content) = field(case, "content") else {
                panic!()
            };
            let value_of = |k: &str| {
                content
                    .lines()
                    .find_map(|l| l.trim().strip_prefix(&format!("{k}=")).map(str::to_string))
            };
            if field(case, "active") == Value::Bool(true) {
                let Value::Str(url) = field(case, "endpoint") else {
                    panic!()
                };
                let Value::Str(key) = field(case, "key") else {
                    panic!()
                };
                assert!(parse_endpoint(&url).is_some(), "{name}");
                assert!(valid_key(&key), "{name}");
                checked += 1;
            } else if let Some(case_name) = name.strip_prefix("disabled_") {
                match case_name {
                    "http_not_https" | "wrong_path" | "query_string" | "userinfo" => {
                        assert!(
                            parse_endpoint(&value_of("endpoint").unwrap()).is_none(),
                            "{name}"
                        );
                        checked += 1;
                    }
                    "key_too_short" | "key_too_long" | "key_bad_char" => {
                        assert!(!valid_key(&value_of("key").unwrap()), "{name}");
                        checked += 1;
                    }
                    "empty_values" => {
                        assert!(parse_endpoint("").is_none() && !valid_key(""), "{name}");
                        checked += 1;
                    }
                    // El resto son reglas del formato de endpoint.txt (package.ps1), no de los valores.
                    _ => {}
                }
            }
        }
        assert_eq!(checked, 17);
        assert_eq!(
            parse_endpoint("https://diag-example.invalid:8443/pre-fix/v1/events"),
            Some(endpoint::ParsedEndpoint {
                host: "diag-example.invalid".into(),
                port: 8443,
                path: "/pre-fix/v1/events".into(),
            })
        );
        assert!(parse_endpoint("https://diag-example.invalid:0/v1/events").is_none());
        assert!(parse_endpoint("https://diag-example.invalid:70000/v1/events").is_none());
        assert!(parse_endpoint("https://-x.invalid/v1/events").is_none());
        assert!(parse_endpoint("https://x.invalid/v1/events#f").is_none());
    }
}
