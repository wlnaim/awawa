//! Capa C: filtro de excepciones no controladas (`SetUnhandledExceptionFilter`).
//!
//! El filtro escribe UNA linea `crash` canonica en el manejador del rastro ya abierto y encadena al
//! filtro anterior. Dentro del filtro: sin reservas de memoria, sin bloqueos, sin red, sin el
//! bloqueo del cargador y con guardia de reentrada. Todo lo que necesita (manejador, tabla de
//! modulos, usuario y equipo, reloj, contadores) se prepara antes y se lee con atomicos.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use std::sync::OnceLock;
use std::sync::atomic::{
    AtomicBool, AtomicI64, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

use crate::contract::MAX_TRAIL_BYTES;
use crate::json::{self, MAX_SAFE};
use crate::scrub::{
    ASCII_INPUT, AsciiIdent, AsciiWork, Scrubber, is_safe_name_byte, scrub_ascii_name, truncate,
};
use crate::sys::{self, ExceptionPointers, Handle};

/// Fallo de carga diferida: modulo no encontrado / procedimiento no encontrado.
pub(crate) const DELAY_LOAD_MOD_NOT_FOUND: u32 = 0xC06D_007E;
pub(crate) const DELAY_LOAD_PROC_NOT_FOUND: u32 = 0xC06D_007F;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;

// ---- Estado compartido con el resto del crate ----

/// Siguiente `seq` de la corrida: lo comparten los eventos normales y el `crash`.
pub(crate) static SEQ: AtomicU32 = AtomicU32::new(0);
/// Bytes ya reservados en el rastro (tope de 65536, contrato seccion 5).
static TRAIL_LEN: AtomicU64 = AtomicU64::new(0);
static QPC_START: AtomicI64 = AtomicI64::new(0);
static QPC_FREQ: AtomicI64 = AtomicI64::new(0);
/// Manejador del rastro (solo `FILE_APPEND_DATA`: cada escritura se agrega entera al final).
static TRAIL: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
/// Escritores sin bloqueo (el filtro) que estan usando `TRAIL` en este momento.
static TRAIL_USERS: AtomicU32 = AtomicU32::new(0);
static MODULES: AtomicPtr<ModuleTable> = AtomicPtr::new(core::ptr::null_mut());
static IDENT: OnceLock<AsciiIdent> = OnceLock::new();
static PREVIOUS: AtomicUsize = AtomicUsize::new(0);
static ENTERED: AtomicBool = AtomicBool::new(false);

/// Fija el inicio del reloj monotono de la corrida (`t_ms`).
pub(crate) fn start_clock() {
    let (mut now, mut freq) = (0i64, 0i64);
    // SAFETY: destinos validos; las dos funciones no fallan desde Windows XP.
    unsafe {
        sys::QueryPerformanceFrequency(&mut freq);
        sys::QueryPerformanceCounter(&mut now);
    }
    QPC_FREQ.store(freq.max(1), Ordering::Relaxed);
    QPC_START.store(now, Ordering::Relaxed);
}

/// Milisegundos desde `start_clock`. Sin reservas ni bloqueos: lo usa el filtro.
pub(crate) fn elapsed_ms() -> u64 {
    let mut now = 0i64;
    // SAFETY: destino valido.
    unsafe { sys::QueryPerformanceCounter(&mut now) };
    let delta = now.saturating_sub(QPC_START.load(Ordering::Relaxed)).max(0) as u64;
    let freq = QPC_FREQ.load(Ordering::Relaxed).max(1) as u64;
    ((delta / freq) * 1000 + (delta % freq) * 1000 / freq).min(MAX_SAFE)
}

/// Reserva `len` bytes del tope del rastro; `false` si no caben.
pub(crate) fn reserve(len: usize) -> bool {
    let len = len as u64;
    TRAIL_LEN
        .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            (cur + len <= MAX_TRAIL_BYTES as u64).then_some(cur + len)
        })
        .is_ok()
}

/// Publica el manejador del rastro para el filtro.
pub(crate) fn attach_trail(handle: Handle) {
    TRAIL.store(handle, Ordering::Release);
}

/// Retira el manejador del rastro antes de cerrarlo y espera (acotado) a que el filtro, si esta
/// escribiendo en ese momento, termine.
pub(crate) fn detach_trail() {
    TRAIL.store(core::ptr::null_mut(), Ordering::Release);
    for _ in 0..200 {
        if TRAIL_USERS.load(Ordering::Acquire) == 0 {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

// ---- Tabla de modulos ----

struct ModuleEntry {
    base: usize,
    size: usize,
    /// Nombre de archivo depurado, truncado a 64 y ya escapado para JSON (sin comillas).
    name: Box<str>,
}

pub(crate) struct ModuleTable {
    entries: Box<[ModuleEntry]>,
}

impl ModuleTable {
    fn find(&self, addr: usize) -> Option<&ModuleEntry> {
        self.entries
            .iter()
            .find(|m| addr >= m.base && addr - m.base < m.size)
    }

    /// Si `[addr, addr + len)` cae dentro de un modulo cargado; devuelve los bytes disponibles.
    fn readable(&self, addr: usize) -> Option<usize> {
        self.find(addr).map(|m| m.base + m.size - addr)
    }
}

/// Captura los modulos cargados (base, tamano, nombre ya depurado y escapado). Fuera del filtro.
pub(crate) fn capture_modules(scrubber: &Scrubber) -> ModuleTable {
    let mut handles: Vec<Handle> = vec![core::ptr::null_mut(); 1024];
    let mut needed = 0u32;
    // SAFETY: pseudo-manejador del proceso; destino de `handles.len()` punteros.
    let process = unsafe { sys::GetCurrentProcess() };
    let size = (handles.len() * size_of::<Handle>()) as u32;
    // SAFETY: destino valido de `size` bytes.
    let ok =
        unsafe { sys::K32EnumProcessModules(process, handles.as_mut_ptr(), size, &mut needed) }
            != 0;
    let count = if ok {
        (needed as usize / size_of::<Handle>()).min(handles.len())
    } else {
        0
    };
    let mut entries = Vec::with_capacity(count);
    for &module in &handles[..count] {
        let mut info = sys::ModuleInfo {
            base: core::ptr::null_mut(),
            size: 0,
            entry: core::ptr::null_mut(),
        };
        // SAFETY: modulo listado por la API; destino del tamano de MODULEINFO.
        if unsafe {
            sys::K32GetModuleInformation(
                process,
                module,
                &mut info,
                size_of::<sys::ModuleInfo>() as u32,
            )
        } == 0
        {
            continue;
        }
        let mut name = [0u16; 260];
        // SAFETY: destino de 260 unidades.
        let len = unsafe {
            sys::K32GetModuleBaseNameW(process, module, name.as_mut_ptr(), name.len() as u32)
        };
        let raw = String::from_utf16_lossy(&name[..(len as usize).min(name.len())]);
        let mut escaped = String::new();
        json::encode_str(&truncate(&scrubber.scrub(&raw, true), 64), &mut escaped);
        entries.push(ModuleEntry {
            base: info.base as usize,
            size: info.size as usize,
            name: escaped[1..escaped.len() - 1].into(),
        });
    }
    ModuleTable {
        entries: entries.into_boxed_slice(),
    }
}

/// Publica una tabla con intercambio atomico. La anterior se filtra a proposito: el filtro puede
/// estar leyendola y no hay forma barata de saber cuando deja de hacerlo (son pocos KB por captura).
pub(crate) fn publish_modules(table: ModuleTable) {
    MODULES.store(Box::into_raw(Box::new(table)), Ordering::Release);
}

// ---- Filtro ----

/// Instala el filtro (una vez) y guarda el anterior para encadenarlo.
pub(crate) fn install_filter(user: &str, host: &str) {
    let _ = IDENT.set(AsciiIdent::new(user, host));
    // SAFETY: `filter` cumple la firma de LPTOP_LEVEL_EXCEPTION_FILTER y vive todo el proceso.
    let previous = unsafe { sys::SetUnhandledExceptionFilter(Some(filter)) };
    PREVIOUS.store(previous.map_or(0, |f| f as usize), Ordering::Release);
}

struct Scratch {
    line: [u8; 1024],
    work: AsciiWork,
}

struct ScratchCell(UnsafeCell<Scratch>);
// SAFETY: solo lo usa el filtro, y la guardia `ENTERED` deja entrar a un unico hilo una unica vez.
unsafe impl Sync for ScratchCell {}

static SCRATCH: ScratchCell = ScratchCell(UnsafeCell::new(Scratch {
    line: [0; 1024],
    work: AsciiWork::new(),
}));

unsafe extern "system" fn filter(pointers: *const ExceptionPointers) -> i32 {
    if !ENTERED.swap(true, Ordering::AcqRel) {
        TRAIL_USERS.fetch_add(1, Ordering::AcqRel);
        let handle = TRAIL.load(Ordering::Acquire);
        if !handle.is_null() && !pointers.is_null() {
            // SAFETY: guardia de entrada unica: nadie mas toca SCRATCH; punteros del sistema.
            unsafe { write_crash(handle, pointers, &mut *SCRATCH.0.get()) };
        }
        TRAIL_USERS.fetch_sub(1, Ordering::AcqRel);
    }
    let previous = PREVIOUS.load(Ordering::Acquire);
    if previous == 0 {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    // SAFETY: valor devuelto por SetUnhandledExceptionFilter: un filtro valido del proceso.
    let previous = unsafe { core::mem::transmute::<usize, sys::TopLevelFilter>(previous) };
    // SAFETY: se le pasan los mismos punteros que recibio este filtro.
    unsafe { previous(pointers) }
}

/// Datos del registro `crash`, ya depurados.
pub(crate) struct CrashFields<'a> {
    pub seq: u32,
    pub t_ms: u64,
    pub code: u32,
    pub offset: u64,
    /// Ya escapado para JSON.
    pub module: &'a [u8],
    /// `dll` y `proc` (ASCII seguro, sin escapes), solo en fallos de carga diferida.
    pub delay: Option<(&'a [u8], &'a [u8])>,
}

/// Escribe la linea canonica en `out` sin reservar memoria; `None` si no cabe.
pub(crate) fn format_crash(f: &CrashFields<'_>, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer { buf: out, len: 0 };
    w.bytes(b"{\"seq\":")?;
    w.number(u64::from(f.seq))?;
    w.bytes(b",\"t_ms\":")?;
    w.number(f.t_ms)?;
    w.bytes(b",\"kind\":\"crash\",\"name\":\"crash\",\"data\":{\"code\":")?;
    w.number(u64::from(f.code))?;
    w.bytes(b",\"offset\":")?;
    w.number(f.offset.min(MAX_SAFE))?;
    w.bytes(b",\"module\":\"")?;
    w.bytes(f.module)?;
    w.bytes(b"\"")?;
    if let Some((dll, proc_name)) = f.delay {
        w.bytes(b",\"dll\":\"")?;
        w.bytes(dll)?;
        w.bytes(b"\",\"proc\":\"")?;
        w.bytes(proc_name)?;
        w.bytes(b"\"")?;
    }
    w.bytes(b"}}\n")?;
    Some(w.len)
}

struct Writer<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Writer<'_> {
    fn bytes(&mut self, b: &[u8]) -> Option<()> {
        let end = self.len.checked_add(b.len())?;
        self.buf.get_mut(self.len..end)?.copy_from_slice(b);
        self.len = end;
        Some(())
    }

    fn number(&mut self, mut n: u64) -> Option<()> {
        let mut digits = [0u8; 20];
        let mut i = digits.len();
        loop {
            i -= 1;
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        self.bytes(&digits[i..])
    }
}

/// `DelayLoadInfo` de `delayimp.h` (x64 y x86 con la disposicion natural de C).
#[repr(C)]
struct DelayLoadInfo {
    cb: u32,
    pidd: *const c_void,
    ppfn: *const c_void,
    dll: *const u8,
    import_by_name: i32,
    proc_name: *const u8,
    module: *const c_void,
    function: *const c_void,
    last_error: u32,
}

/// Copia un nombre ANSI terminado en NUL que esta dentro de un modulo cargado, hasta
/// `ASCII_INPUT` bytes y sin salir del modulo, dejando solo caracteres seguros.
///
/// # Safety
/// `table` debe describir modulos cargados (su memoria es legible mientras sigan cargados).
unsafe fn copy_name(table: &ModuleTable, ptr: *const u8, out: &mut [u8; ASCII_INPUT]) -> usize {
    let Some(available) = table.readable(ptr as usize) else {
        return 0;
    };
    let mut n = 0;
    for i in 0..available.min(4096) {
        // SAFETY: `ptr + i` sigue dentro de la imagen del modulo.
        let c = unsafe { *ptr.add(i) };
        if c == 0 {
            break;
        }
        if is_safe_name_byte(c) && n < out.len() {
            out[n] = c;
            n += 1;
        }
    }
    n
}

/// # Safety
/// `pointers` viene del sistema; `handle` es el rastro abierto; `scratch` es de uso exclusivo.
unsafe fn write_crash(handle: Handle, pointers: *const ExceptionPointers, scratch: &mut Scratch) {
    // SAFETY: estructuras que el sistema entrega validas al filtro.
    let record = unsafe { (*pointers).record };
    if record.is_null() {
        return;
    }
    // SAFETY: registro de excepcion valido.
    let record = unsafe { &*record };
    let table = MODULES.load(Ordering::Acquire);
    // SAFETY: las tablas publicadas nunca se liberan.
    let table = (!table.is_null()).then(|| unsafe { &*table });
    let addr = record.address as usize;
    let (module, offset): (&[u8], u64) = match table.and_then(|t| t.find(addr)) {
        Some(m) => (m.name.as_bytes(), (addr - m.base) as u64),
        None => (b"unknown", addr as u64),
    };

    let mut dll = [0u8; 64];
    let mut proc_name = [0u8; 64];
    let mut delay = None;
    if record.code == DELAY_LOAD_MOD_NOT_FOUND || record.code == DELAY_LOAD_PROC_NOT_FOUND {
        let (mut dll_len, mut proc_len) = (0, 0);
        if let (Some(table), Some(ident)) = (table, IDENT.get())
            && record.parameters >= 1
            && let Some(info) = delay_info(record.information[0])
        {
            let mut raw = [0u8; ASCII_INPUT];
            // SAFETY: tabla de modulos cargados.
            let n = unsafe { copy_name(table, info.dll, &mut raw) };
            dll_len = scrub_ascii_name(&raw[..n], ident, &mut scratch.work, &mut dll);
            if info.import_by_name != 0 {
                // SAFETY: tabla de modulos cargados.
                let n = unsafe { copy_name(table, info.proc_name, &mut raw) };
                proc_len = scrub_ascii_name(&raw[..n], ident, &mut scratch.work, &mut proc_name);
            }
        }
        delay = Some((dll_len, proc_len));
    }

    let fields = CrashFields {
        seq: SEQ.fetch_add(1, Ordering::AcqRel),
        t_ms: elapsed_ms(),
        code: record.code,
        offset,
        module,
        delay: delay.map(|(d, p)| (&dll[..d], &proc_name[..p])),
    };
    let Some(len) = format_crash(&fields, &mut scratch.line) else {
        return;
    };
    if !reserve(len) {
        return;
    }
    let mut written = 0u32;
    // SAFETY: manejador abierto con FILE_APPEND_DATA; buffer de `len` bytes.
    unsafe {
        sys::WriteFile(
            handle,
            scratch.line.as_ptr(),
            len as u32,
            &mut written,
            core::ptr::null_mut(),
        );
        sys::FlushFileBuffers(handle);
    }
}

/// Lee `DelayLoadInfo` solo si el puntero cae en la pila del hilo actual (donde lo deja el
/// ayudante de carga diferida) y su tamano declarado es el esperado.
fn delay_info(ptr: usize) -> Option<DelayLoadInfo> {
    let (mut low, mut high) = (0usize, 0usize);
    // SAFETY: destinos validos; no toma bloqueos.
    unsafe { sys::GetCurrentThreadStackLimits(&mut low, &mut high) };
    let size = size_of::<DelayLoadInfo>();
    if ptr < low
        || ptr.checked_add(size)? > high
        || !ptr.is_multiple_of(align_of::<DelayLoadInfo>())
    {
        return None;
    }
    // SAFETY: rango dentro de la pila comprometida del hilo y alineado.
    let info = unsafe { core::ptr::read(ptr as *const DelayLoadInfo) };
    (info.cb as usize == size).then_some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(f: &CrashFields<'_>) -> String {
        let mut buf = [0u8; 1024];
        let n = format_crash(f, &mut buf).unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    fn sample_event(file: &str) -> String {
        let path = crate::contract::tests::contract_dir()
            .join("samples/requests/valid")
            .join(file);
        let text = std::fs::read_to_string(path).unwrap();
        let start = text.find("\"events\":[").unwrap() + "\"events\":[".len();
        format!("{}\n", &text[start..text.len() - 2])
    }

    /// Las tres muestras `crash` del contrato, producidas por el formateador sin reservas.
    #[test]
    fn linea_crash_igual_a_las_muestras() {
        assert_eq!(
            line(&CrashFields {
                seq: 0,
                t_ms: 3000,
                code: 0xC000_0005,
                offset: 1_234_567,
                module: b"nvoglv64.dll",
                delay: None,
            }),
            sample_event("crash-access-violation.json")
        );
        assert_eq!(
            line(&CrashFields {
                seq: 0,
                t_ms: 225,
                code: DELAY_LOAD_MOD_NOT_FOUND,
                offset: 512_345,
                module: b"KERNELBASE.dll",
                delay: Some((b"dxgi.dll", b"")),
            }),
            sample_event("crash-delay-load-module-not-found.json")
        );
        assert_eq!(
            line(&CrashFields {
                seq: 0,
                t_ms: 225,
                code: DELAY_LOAD_PROC_NOT_FOUND,
                offset: 512_345,
                module: b"KERNELBASE.dll",
                delay: Some((b"user32.dll", b"CreateWindowExW")),
            }),
            sample_event("crash-delay-load-proc-not-found.json")
        );
    }

    #[test]
    fn linea_crash_es_un_evento_valido() {
        let module = "C:\\Users\\alice\\x\\ma\"l.dll";
        let mut escaped = String::new();
        json::encode_str(
            &Scrubber::client("alice", "PC").scrub(module, true),
            &mut escaped,
        );
        let text = line(&CrashFields {
            seq: u32::MAX,
            t_ms: MAX_SAFE,
            code: u32::MAX,
            offset: u64::MAX,
            module: &escaped.as_bytes()[1..escaped.len() - 1],
            delay: Some((b"<user>.dll", b"")),
        });
        let v = json::parse(text.trim_end()).unwrap();
        let canon = crate::contract::canon_event(&v, &Scrubber::common()).unwrap();
        assert_eq!(format!("{}\n", canon.json), text);
        assert!(text.contains("\"offset\":9007199254740991"));
    }

    #[test]
    fn linea_que_no_cabe_no_se_escribe() {
        let mut small = [0u8; 40];
        let f = CrashFields {
            seq: 1,
            t_ms: 1,
            code: 1,
            offset: 1,
            module: b"x.dll",
            delay: None,
        };
        assert!(format_crash(&f, &mut small).is_none());
    }

    #[test]
    fn tabla_de_modulos_incluye_el_propio_ejecutable() {
        let table = capture_modules(&Scrubber::common());
        assert!(table.entries.len() > 3);
        let here = tabla_de_modulos_incluye_el_propio_ejecutable as *const () as usize;
        let m = table
            .find(here)
            .expect("el codigo de la prueba esta en un modulo");
        assert!(m.name.ends_with(".exe"), "{}", m.name);
        assert!(table.find(1).is_none());
    }
}
