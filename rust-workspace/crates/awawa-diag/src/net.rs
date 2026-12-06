//! Envio (plan, seccion 4.3): WinHTTP cargada solo desde System32, HTTPS con validacion de
//! certificado del sistema (nunca desactivada), TLS 1.2 o superior exigido, sin redirecciones, sin
//! autenticacion automatica, sin cookies, agente de usuario generico y tiempos de espera explicitos.
//! La respuesta no se lee mas alla del codigo de estado: entrega confirmada = 204.
//!
//! El hilo de envio sube primero los pendientes de corridas anteriores y despues los eventos de la
//! corrida actual. Quien espera (etapa de riesgo, `fatal`, `finish`) nunca espera mas que su
//! presupuesto: el hilo puede seguir intentando por detras.
//!
//! Reintentos: tras cada envio fallido consecutivo la espera se duplica (30 s, 60 s, 120 s, 240 s) y
//! al quinto fallo el hilo deja de reintentar por su cuenta durante el resto del proceso; los
//! eventos siguen en el rastro en disco y los sube una corrida posterior como pendientes. Un 204
//! reinicia la cuenta. `fatal` y `finish` conservan su intento forzado (uno por llamada, acotado por
//! el presupuesto), que no reactiva los reintentos periodicos.

use core::ffi::c_void;
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs::File;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use crate::contract::{batch_len, body};
use crate::sys::{self, Handle, symbol, system_library, wide};

/// Endpoint fijado en compilacion por `build.rs`.
pub(crate) struct BuildEndpoint {
    pub host: &'static str,
    pub port: u16,
    pub path: &'static str,
    pub key: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/diag_config.rs"));

/// Destino efectivo de esta corrida.
#[derive(Clone)]
pub(crate) struct Endpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub key: String,
    /// `false` solo con `test-support` (colector local en 127.0.0.1, sin TLS).
    pub secure: bool,
}

impl Endpoint {
    pub(crate) fn from_build() -> Option<Self> {
        BUILD_ENDPOINT.as_ref().map(|b| Endpoint {
            host: b.host.to_string(),
            port: b.port,
            path: b.path.to_string(),
            key: b.key.to_string(),
            secure: true,
        })
    }
}

/// Espera tras el primer envio fallido; cada fallo consecutivo la duplica (30 s, 60 s, 120 s, ...).
/// Los eventos propios no se reintentan antes, salvo que un `fatal` o `finish` pida vaciar.
const BACKOFF_BASE: Duration = Duration::from_secs(30);
/// Fallos consecutivos tras los cuales el hilo deja de reintentar por su cuenta durante el resto del
/// proceso (el rastro sigue en disco y lo sube una corrida posterior). Un 204 reinicia la cuenta.
const MAX_FAILURES: u32 = 5;

type OpenFn = unsafe extern "system" fn(*const u16, u32, *const u16, *const u16, u32) -> Handle;
type SetTimeoutsFn = unsafe extern "system" fn(Handle, i32, i32, i32, i32) -> i32;
type SetOptionFn = unsafe extern "system" fn(Handle, u32, *const c_void, u32) -> i32;
type ConnectFn = unsafe extern "system" fn(Handle, *const u16, u16, u32) -> Handle;
type OpenRequestFn = unsafe extern "system" fn(
    Handle,
    *const u16,
    *const u16,
    *const u16,
    *const u16,
    *const *const u16,
    u32,
) -> Handle;
type SendRequestFn =
    unsafe extern "system" fn(Handle, *const u16, u32, *const c_void, u32, u32, usize) -> i32;
type ReceiveResponseFn = unsafe extern "system" fn(Handle, *mut c_void) -> i32;
type QueryHeadersFn =
    unsafe extern "system" fn(Handle, u32, *const u16, *mut c_void, *mut u32, *mut u32) -> i32;
type CloseHandleFn = unsafe extern "system" fn(Handle) -> i32;

struct WinHttp {
    open: OpenFn,
    set_timeouts: SetTimeoutsFn,
    set_option: SetOptionFn,
    connect: ConnectFn,
    open_request: OpenRequestFn,
    send_request: SendRequestFn,
    receive_response: ReceiveResponseFn,
    query_headers: QueryHeadersFn,
    close: CloseHandleFn,
}

fn winhttp() -> Option<&'static WinHttp> {
    static API: OnceLock<Option<WinHttp>> = OnceLock::new();
    API.get_or_init(|| {
        let m = system_library("winhttp.dll")?;
        // SAFETY: firmas de winhttp.h para cada exportacion.
        unsafe {
            Some(WinHttp {
                open: symbol(m, c"WinHttpOpen")?,
                set_timeouts: symbol(m, c"WinHttpSetTimeouts")?,
                set_option: symbol(m, c"WinHttpSetOption")?,
                connect: symbol(m, c"WinHttpConnect")?,
                open_request: symbol(m, c"WinHttpOpenRequest")?,
                send_request: symbol(m, c"WinHttpSendRequest")?,
                receive_response: symbol(m, c"WinHttpReceiveResponse")?,
                query_headers: symbol(m, c"WinHttpQueryHeaders")?,
                close: symbol(m, c"WinHttpCloseHandle")?,
            })
        }
    })
    .as_ref()
}

const ACCESS_TYPE_DEFAULT_PROXY: u32 = 0;
const ACCESS_TYPE_NO_PROXY: u32 = 1;
const ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
const OPTION_DISABLE_FEATURE: u32 = 63;
const OPTION_AUTOLOGON_POLICY: u32 = 77;
const OPTION_SECURE_PROTOCOLS: u32 = 84;
const OPTION_REDIRECT_POLICY: u32 = 88;
const DISABLE_COOKIES: u32 = 0x1;
const DISABLE_REDIRECTS: u32 = 0x2;
const DISABLE_AUTHENTICATION: u32 = 0x4;
const DISABLE_KEEP_ALIVE: u32 = 0x8;
const AUTOLOGON_SECURITY_LEVEL_HIGH: u32 = 2;
const REDIRECT_POLICY_NEVER: u32 = 0;
const PROTOCOL_TLS1_2: u32 = 0x0800;
const PROTOCOL_TLS1_3: u32 = 0x2000;
const FLAG_SECURE: u32 = 0x0080_0000;
const QUERY_STATUS_CODE: u32 = 19;
const QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

/// Manejador de WinHTTP que se cierra al soltarse.
struct Internet<'a>(&'a WinHttp, Handle);

impl Drop for Internet<'_> {
    fn drop(&mut self) {
        // SAFETY: manejador valido de WinHTTP; se cierra una vez.
        unsafe { (self.0.close)(self.1) };
    }
}

fn option_u32(api: &WinHttp, handle: Handle, option: u32, value: u32) -> bool {
    // SAFETY: manejador valido; la opcion toma un DWORD.
    unsafe { (api.set_option)(handle, option, (&raw const value).cast(), 4) != 0 }
}

/// Exige TLS 1.2 o 1.3; si el sistema no conoce 1.3, solo 1.2. Nunca menos.
fn require_modern_tls(api: &WinHttp, session: Handle) -> bool {
    option_u32(
        api,
        session,
        OPTION_SECURE_PROTOCOLS,
        PROTOCOL_TLS1_2 | PROTOCOL_TLS1_3,
    ) || option_u32(api, session, OPTION_SECURE_PROTOCOLS, PROTOCOL_TLS1_2)
}

/// Un `POST` del cuerpo. `true` solo si el colector respondio 204.
pub(crate) fn post(endpoint: &Endpoint, payload: &str, timeout: Duration) -> bool {
    let Some(api) = winhttp() else { return false };
    let timeout_ms = i32::try_from(timeout.as_millis())
        .unwrap_or(i32::MAX)
        .max(1);
    let agent = wide(OsStr::new("Mozilla/5.0"));
    let open = |access: u32| {
        // SAFETY: agente ancho terminado en NUL; sin proxy explicito; modo sincrono.
        let h = unsafe {
            (api.open)(
                agent.as_ptr(),
                access,
                core::ptr::null(),
                core::ptr::null(),
                0,
            )
        };
        (!h.is_null()).then_some(Internet(api, h))
    };
    let session = if endpoint.secure {
        open(ACCESS_TYPE_AUTOMATIC_PROXY).or_else(|| open(ACCESS_TYPE_DEFAULT_PROXY))
    } else {
        open(ACCESS_TYPE_NO_PROXY)
    };
    let Some(session) = session else { return false };
    // SAFETY: sesion valida; tiempos en milisegundos (resolucion, conexion, envio, recepcion).
    let timeouts_ok =
        unsafe { (api.set_timeouts)(session.1, timeout_ms, timeout_ms, timeout_ms, timeout_ms) }
            != 0;
    if !timeouts_ok
        || !require_modern_tls(api, session.1)
        || !option_u32(
            api,
            session.1,
            OPTION_REDIRECT_POLICY,
            REDIRECT_POLICY_NEVER,
        )
    {
        return false;
    }
    let host = wide(OsStr::new(&endpoint.host));
    // SAFETY: sesion valida; host ancho terminado en NUL.
    let connection = unsafe { (api.connect)(session.1, host.as_ptr(), endpoint.port, 0) };
    if connection.is_null() {
        return false;
    }
    let connection = Internet(api, connection);
    let verb = wide(OsStr::new("POST"));
    let path = wide(OsStr::new(&endpoint.path));
    let flags = if endpoint.secure { FLAG_SECURE } else { 0 };
    // SAFETY: conexion valida; cadenas anchas terminadas en NUL; HTTP/1.1, sin referer ni tipos
    // aceptados.
    let request = unsafe {
        (api.open_request)(
            connection.1,
            verb.as_ptr(),
            path.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
            flags,
        )
    };
    if request.is_null() {
        return false;
    }
    let request = Internet(api, request);
    if !option_u32(
        api,
        request.1,
        OPTION_DISABLE_FEATURE,
        DISABLE_COOKIES | DISABLE_REDIRECTS | DISABLE_AUTHENTICATION | DISABLE_KEEP_ALIVE,
    ) || !option_u32(
        api,
        request.1,
        OPTION_AUTOLOGON_POLICY,
        AUTOLOGON_SECURITY_LEVEL_HIGH,
    ) {
        return false;
    }
    let headers = wide(OsStr::new("Content-Type: application/json\r\n"));
    let len = payload.len() as u32;
    // SAFETY: solicitud valida; cabecera terminada en NUL (longitud -1); cuerpo de `len` bytes vivo
    // durante la llamada sincrona.
    let sent = unsafe {
        (api.send_request)(
            request.1,
            headers.as_ptr(),
            u32::MAX,
            payload.as_ptr().cast(),
            len,
            len,
            0,
        ) != 0
            && (api.receive_response)(request.1, core::ptr::null_mut()) != 0
    };
    if !sent {
        return false;
    }
    let mut status = 0u32;
    let mut size = 4u32;
    // SAFETY: solicitud con respuesta recibida; destino de un DWORD.
    let ok = unsafe {
        (api.query_headers)(
            request.1,
            QUERY_STATUS_CODE | QUERY_FLAG_NUMBER,
            core::ptr::null(),
            (&raw mut status).cast(),
            &mut size,
            core::ptr::null_mut(),
        )
    } != 0;
    ok && status == 204
}

/// Rastro pendiente listo para subir: se borra (por su manejador) cuando todas sus peticiones
/// tienen 204; si alguna falla, se cierra sin borrar y queda para la proxima corrida.
pub(crate) struct PendingJob {
    pub bodies: Vec<String>,
    pub file: File,
    pub next: usize,
}

struct Queue {
    pending: VecDeque<PendingJob>,
    own: VecDeque<String>,
    started: bool,
    busy: bool,
    /// Pedido de vaciado (`fatal`, `finish`): se intenta ya, aun dentro del plazo de espera.
    urgent: bool,
    retry_after: Option<Instant>,
    /// Envios fallidos seguidos; con `MAX_FAILURES` el hilo ya no reintenta por su cuenta.
    failures: u32,
}

impl Queue {
    /// Registra un envio fallido: la espera se duplica y, al llegar al tope, se deja de reintentar.
    fn failed(&mut self, base: Duration) {
        self.failures = self.failures.saturating_add(1);
        self.retry_after = (self.failures < MAX_FAILURES)
            .then(|| Instant::now() + base * (1 << (self.failures - 1)));
    }

    fn succeeded(&mut self) {
        self.failures = 0;
        self.retry_after = None;
    }

    fn gave_up(&self) -> bool {
        self.failures >= MAX_FAILURES
    }
}

struct Shared {
    queue: Mutex<Queue>,
    signal: Condvar,
    endpoint: Endpoint,
    timeout: Duration,
    prefix: String,
    /// Espera tras el primer fallo (`BACKOFF_BASE`; las pruebas la acortan).
    backoff_base: Duration,
}

/// Hilo de envio de la corrida, que arranca con el primer trabajo.
#[derive(Clone)]
pub(crate) struct Sender {
    shared: Arc<Shared>,
}

fn lock(m: &Mutex<Queue>) -> MutexGuard<'_, Queue> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Sender {
    /// `prefix` es el inicio de las peticiones de la corrida actual (`envelope_prefix`).
    pub(crate) fn new(endpoint: Endpoint, timeout: Duration, prefix: String) -> Self {
        Self::with_backoff(endpoint, timeout, prefix, BACKOFF_BASE)
    }

    fn with_backoff(
        endpoint: Endpoint,
        timeout: Duration,
        prefix: String,
        backoff_base: Duration,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                queue: Mutex::new(Queue {
                    pending: VecDeque::new(),
                    own: VecDeque::new(),
                    started: false,
                    busy: false,
                    urgent: false,
                    retry_after: None,
                    failures: 0,
                }),
                signal: Condvar::new(),
                endpoint,
                timeout,
                prefix,
                backoff_base,
            }),
        }
    }

    pub(crate) fn key(&self) -> &str {
        &self.shared.endpoint.key
    }

    fn wake(&self, mut q: MutexGuard<'_, Queue>) {
        if !q.started {
            let shared = Arc::clone(&self.shared);
            q.started = std::thread::Builder::new()
                .name("awawa-diag".into())
                .spawn(move || worker(&shared))
                .is_ok();
        }
        drop(q);
        self.shared.signal.notify_all();
    }

    pub(crate) fn push_pending(&self, job: PendingJob) {
        let mut q = lock(&self.shared.queue);
        q.pending.push_back(job);
        self.wake(q);
    }

    pub(crate) fn push_own(&self, events: impl IntoIterator<Item = String>) {
        let mut q = lock(&self.shared.queue);
        q.own.extend(events);
        self.wake(q);
    }

    /// Espera, como mucho `budget`, a que no queden pendientes por subir. `true` si se subieron.
    pub(crate) fn wait_pending(&self, budget: Duration) -> bool {
        let deadline = Instant::now() + budget;
        let mut q = lock(&self.shared.queue);
        while !q.pending.is_empty() {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            q = self
                .shared
                .signal
                .wait_timeout(q, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
    }

    /// Pide vaciar los eventos propios ya y espera, como mucho `budget`. `true` si todos tienen 204.
    pub(crate) fn flush(&self, budget: Duration) -> bool {
        let deadline = Instant::now() + budget;
        let mut q = lock(&self.shared.queue);
        if q.own.is_empty() {
            return true;
        }
        q.urgent = true;
        self.wake(q);
        let mut q = lock(&self.shared.queue);
        loop {
            if q.own.is_empty() {
                return true;
            }
            // El intento pedido ya fallo: no tiene sentido agotar el presupuesto.
            if !q.urgent && !q.busy {
                return false;
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            q = self
                .shared
                .signal
                .wait_timeout(q, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

enum Work {
    Pending(String),
    Own(String, usize),
}

fn worker(shared: &Shared) {
    let mut q = lock(&shared.queue);
    loop {
        let now = Instant::now();
        let own_ready = !q.own.is_empty()
            && (q.urgent || (!q.gave_up() && q.retry_after.is_none_or(|t| now >= t)));
        let work = if let Some(job) = q.pending.front() {
            Work::Pending(job.bodies[job.next].clone())
        } else if own_ready {
            let (n, payload) = {
                let events: Vec<&str> = q.own.iter().map(String::as_str).collect();
                let n = batch_len(shared.prefix.len(), &events);
                (n, (n > 0).then(|| body(&shared.prefix, &events[..n])))
            };
            let Some(payload) = payload else {
                // Un evento que solo no cabe en una peticion se omite (contrato, seccion 5.2).
                q.own.pop_front();
                continue;
            };
            Work::Own(payload, n)
        } else {
            let wait = match (q.own.is_empty(), q.retry_after) {
                (false, Some(t)) => t
                    .saturating_duration_since(now)
                    .max(Duration::from_millis(10)),
                _ => Duration::from_secs(3600),
            };
            q = shared
                .signal
                .wait_timeout(q, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            continue;
        };
        q.busy = true;
        drop(q);
        let payload = match &work {
            Work::Pending(p) | Work::Own(p, _) => p,
        };
        let ok = post(&shared.endpoint, payload, shared.timeout);
        q = lock(&shared.queue);
        q.busy = false;
        match work {
            Work::Pending(_) => {
                if ok {
                    q.succeeded();
                    let done = q.pending.front_mut().is_some_and(|job| {
                        job.next += 1;
                        job.next == job.bodies.len()
                    });
                    if done && let Some(job) = q.pending.pop_front() {
                        sys::delete_on_close(&job.file);
                    }
                } else {
                    // Sin red o colector caido: los pendientes quedan en disco para otra corrida.
                    q.pending.clear();
                    q.failed(shared.backoff_base);
                }
            }
            Work::Own(_, n) => {
                if ok {
                    q.own.drain(..n);
                    q.succeeded();
                    if q.own.is_empty() {
                        q.urgent = false;
                    }
                } else {
                    q.urgent = false;
                    q.failed(shared.backoff_base);
                }
            }
        }
        shared.signal.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testsrv::{Behavior, TestServer, closed_port};

    fn local(port: u16) -> Endpoint {
        Endpoint {
            host: "127.0.0.1".into(),
            port,
            path: "/v1/events".into(),
            key: "EXAMPLE-KEY-NOT-REAL-0000".into(),
            secure: false,
        }
    }

    #[test]
    fn sin_variables_de_compilacion_el_envio_esta_desactivado() {
        assert!(
            BUILD_ENDPOINT.is_none(),
            "las pruebas se compilan sin AWAWA_DIAG_ENDPOINT ni AWAWA_DIAG_KEY"
        );
        assert!(Endpoint::from_build().is_none());
    }

    #[test]
    fn envio_con_exito() {
        let server = TestServer::start(Behavior::NoContent);
        assert!(post(
            &local(server.port),
            "{\"x\":1}",
            Duration::from_secs(3)
        ));
        let got = server.wait_for(1, Duration::from_secs(3));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].body, "{\"x\":1}");
        assert_eq!(got[0].path, "/v1/events");
        assert_eq!(got[0].method, "POST");
        assert!(
            got[0]
                .headers
                .to_ascii_lowercase()
                .contains("content-type: application/json")
        );
        assert!(!got[0].headers.to_ascii_lowercase().contains("cookie"));
        assert!(
            !got[0]
                .headers
                .to_ascii_lowercase()
                .contains("authorization")
        );
    }

    #[test]
    fn otro_estado_no_es_entrega() {
        let server = TestServer::start(Behavior::Status(200));
        assert!(!post(&local(server.port), "{}", Duration::from_secs(3)));
    }

    #[test]
    fn espera_agotada_acotada() {
        // WinHTTP sincrono revisa sus plazos en pasos de unos 4 s (medido: 0,1-3 s => ~4 s; 5-7 s
        // => ~8 s), asi que el `POST` en el hilo de envio puede pasar del plazo; quien espera es el
        // llamador (`flush`, `wait_pending`), que se acota con su propio presupuesto.
        let server = TestServer::start(Behavior::Hang(Duration::from_secs(15)));
        let start = Instant::now();
        assert!(!post(&local(server.port), "{}", Duration::from_millis(500)));
        assert!(
            start.elapsed() < Duration::from_secs(6),
            "{:?}",
            start.elapsed()
        );

        let server = TestServer::start(Behavior::Hang(Duration::from_secs(15)));
        let sender = Sender::new(
            local(server.port),
            Duration::from_secs(1),
            String::from("{"),
        );
        sender.push_own(["{}".to_string()]);
        let start = Instant::now();
        assert!(!sender.flush(Duration::from_secs(1)));
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(900) && elapsed < Duration::from_millis(1500),
            "{elapsed:?}"
        );
    }

    #[test]
    fn la_espera_se_duplica_y_tras_cinco_fallos_se_deja_de_reintentar() {
        let base = Duration::from_secs(1);
        let mut q = Queue {
            pending: VecDeque::new(),
            own: VecDeque::new(),
            started: false,
            busy: false,
            urgent: false,
            retry_after: None,
            failures: 0,
        };
        for expected in [1u32, 2, 4, 8] {
            let before = Instant::now();
            q.failed(base);
            let at = q.retry_after.expect("todavia reintenta");
            assert!(at >= before + base * expected, "espera {expected}");
            assert!(at < before + base * expected + Duration::from_millis(500));
            assert!(!q.gave_up());
        }
        q.failed(base);
        assert!(q.gave_up());
        assert_eq!(q.retry_after, None);
        // Un fallo mas (por ejemplo, un intento forzado) no reactiva los reintentos.
        q.failed(base);
        assert!(q.gave_up() && q.retry_after.is_none());
        // Un 204 reinicia la cuenta: la espera vuelve a la base.
        q.succeeded();
        assert!(!q.gave_up() && q.retry_after.is_none());
        let before = Instant::now();
        q.failed(base);
        let at = q.retry_after.expect("reintenta");
        assert!(at >= before + base && at < before + base * 2);
    }

    #[test]
    fn colector_que_rechaza_se_reintenta_con_tope_y_los_intentos_forzados_no_lo_reactivan() {
        let server = TestServer::start(Behavior::Status(503));
        // Base de 50 ms: esperas de 50, 100, 200 y 400 ms entre los cinco intentos.
        let sender = Sender::with_backoff(
            local(server.port),
            Duration::from_secs(1),
            String::from("{"),
            Duration::from_millis(50),
        );
        let start = Instant::now();
        sender.push_own(["{}".to_string()]);
        let got = server.wait_for(5, Duration::from_secs(10));
        assert_eq!(got.len(), 5);
        // Con una espera fija de 50 ms los cinco intentos llegarian en unos 200 ms.
        assert!(
            start.elapsed() >= Duration::from_millis(750),
            "{:?}",
            start.elapsed()
        );
        // Ni siquiera con otro evento nuevo se reanudan los reintentos periodicos.
        sender.push_own(["{}".to_string()]);
        assert_eq!(server.wait_for(6, Duration::from_secs(1)).len(), 5);
        // `fatal` y `finish` si fuerzan un intento (uno por llamada) y no reactivan los periodicos.
        assert!(!sender.flush(Duration::from_secs(3)));
        assert_eq!(server.wait_for(6, Duration::from_secs(3)).len(), 6);
        assert_eq!(server.wait_for(7, Duration::from_secs(1)).len(), 6);
    }

    #[test]
    fn servidor_caido() {
        let start = Instant::now();
        assert!(!post(&local(closed_port()), "{}", Duration::from_secs(1)));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn redireccion_ignorada() {
        let target = TestServer::start(Behavior::NoContent);
        let server = TestServer::start(Behavior::Redirect(target.port));
        assert!(!post(&local(server.port), "{}", Duration::from_secs(2)));
        assert_eq!(server.wait_for(1, Duration::from_secs(2)).len(), 1);
        assert!(target.wait_for(1, Duration::from_millis(500)).is_empty());
    }

    #[test]
    fn hilo_de_envio_vacia_y_respeta_el_presupuesto() {
        let server = TestServer::start(Behavior::NoContent);
        let sender = Sender::new(
            local(server.port),
            Duration::from_secs(3),
            crate::contract::envelope_prefix(
                "EXAMPLE-KEY-NOT-REAL-0000",
                &"a".repeat(32),
                "host",
                "0.1.0",
            ),
        );
        sender.push_own(["{\"seq\":0}".to_string(), "{\"seq\":1}".to_string()]);
        assert!(sender.flush(Duration::from_secs(3)));
        let got = server.wait_for(1, Duration::from_secs(1));
        assert!(
            got[0]
                .body
                .ends_with("\"events\":[{\"seq\":0},{\"seq\":1}]}")
        );

        let dead = Sender::new(
            local(closed_port()),
            Duration::from_millis(500),
            String::from("{"),
        );
        dead.push_own(["{}".to_string()]);
        let start = Instant::now();
        assert!(!dead.flush(Duration::from_secs(2)));
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}
