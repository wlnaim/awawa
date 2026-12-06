//! FFI manual. Importaciones estaticas solo de `kernel32`, `ntdll` y `bcryptprimitives`, las mismas
//! con las que arranca el Setup (plan, H8); todo lo demas (`advapi32`, `user32`, `winhttp`, `dxgi`)
//! se carga con `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` y `GetProcAddress`.

use core::ffi::c_void;
use std::ffi::{CStr, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;

pub(crate) type Handle = *mut c_void;

pub(crate) const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const FILE_DISPOSITION_INFO_CLASS: i32 = 4;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct FileTime {
    pub low: u32,
    pub high: u32,
}

impl FileTime {
    /// Intervalos de 100 ns desde 1601-01-01 UTC.
    pub(crate) fn ticks(self) -> u64 {
        (u64::from(self.high) << 32) | u64::from(self.low)
    }
}

#[repr(C)]
#[derive(Default)]
pub(crate) struct ByHandleFileInformation {
    pub attributes: u32,
    pub creation: FileTime,
    pub last_access: FileTime,
    pub last_write: FileTime,
    pub volume_serial: u32,
    pub size_high: u32,
    pub size_low: u32,
    pub links: u32,
    pub index_high: u32,
    pub index_low: u32,
}

#[repr(C)]
pub(crate) struct ModuleInfo {
    pub base: *mut c_void,
    pub size: u32,
    pub entry: *mut c_void,
}

#[repr(C)]
pub(crate) struct SystemInfo {
    pub processor_architecture: u16,
    pub reserved: u16,
    pub page_size: u32,
    pub min_address: *mut c_void,
    pub max_address: *mut c_void,
    pub active_mask: usize,
    pub processors: u32,
    pub processor_type: u32,
    pub granularity: u32,
    pub level: u16,
    pub revision: u16,
}

#[repr(C)]
pub(crate) struct OsVersionInfoExW {
    pub size: u32,
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub platform: u32,
    pub csd_version: [u16; 128],
    pub sp_major: u16,
    pub sp_minor: u16,
    pub suite_mask: u16,
    pub product_type: u8,
    pub reserved: u8,
}

#[repr(C)]
pub(crate) struct ExceptionRecord {
    pub code: u32,
    pub flags: u32,
    pub record: *mut ExceptionRecord,
    pub address: *mut c_void,
    pub parameters: u32,
    pub information: [usize; 15],
}

#[repr(C)]
pub(crate) struct ExceptionPointers {
    pub record: *mut ExceptionRecord,
    pub context: *mut c_void,
}

pub(crate) type TopLevelFilter = unsafe extern "system" fn(*const ExceptionPointers) -> i32;

#[link(name = "kernel32")]
unsafe extern "system" {
    pub(crate) fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    pub(crate) fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
    pub(crate) fn GetModuleHandleW(name: *const u16) -> Handle;
    pub(crate) fn GetCurrentProcess() -> Handle;
    pub(crate) fn GetCurrentThreadId() -> u32;
    pub(crate) fn GetCurrentThreadStackLimits(low: *mut usize, high: *mut usize);
    pub(crate) fn CloseHandle(handle: Handle) -> i32;
    pub(crate) fn LocalFree(mem: *mut c_void) -> *mut c_void;
    pub(crate) fn QueryPerformanceCounter(count: *mut i64) -> i32;
    pub(crate) fn QueryPerformanceFrequency(freq: *mut i64) -> i32;
    pub(crate) fn WriteFile(
        file: Handle,
        buffer: *const u8,
        len: u32,
        written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    pub(crate) fn FlushFileBuffers(file: Handle) -> i32;
    pub(crate) fn SetUnhandledExceptionFilter(
        filter: Option<TopLevelFilter>,
    ) -> Option<TopLevelFilter>;
    pub(crate) fn GetFileInformationByHandle(
        file: Handle,
        info: *mut ByHandleFileInformation,
    ) -> i32;
    pub(crate) fn SetFileInformationByHandle(
        file: Handle,
        class: i32,
        info: *const c_void,
        size: u32,
    ) -> i32;
    pub(crate) fn K32EnumProcessModules(
        process: Handle,
        modules: *mut Handle,
        size: u32,
        needed: *mut u32,
    ) -> i32;
    pub(crate) fn K32GetModuleInformation(
        process: Handle,
        module: Handle,
        info: *mut ModuleInfo,
        size: u32,
    ) -> i32;
    pub(crate) fn K32GetModuleBaseNameW(
        process: Handle,
        module: Handle,
        name: *mut u16,
        size: u32,
    ) -> u32;
    pub(crate) fn GetNativeSystemInfo(info: *mut SystemInfo);
    pub(crate) fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    pub(crate) fn RtlGetVersion(info: *mut OsVersionInfoExW) -> i32;
}

#[link(name = "bcryptprimitives", kind = "raw-dylib")]
unsafe extern "system" {
    pub(crate) fn ProcessPrng(data: *mut u8, len: usize) -> i32;
}

pub(crate) fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

/// Carga una DLL solo desde System32 (nunca junto al ejecutable ni del directorio actual). No se
/// libera: vive hasta el fin del proceso.
pub(crate) fn system_library(name: &str) -> Option<Handle> {
    let name = wide(OsStr::new(name));
    // SAFETY: nombre ancho terminado en NUL; sin archivo; bandera documentada.
    let module = unsafe {
        LoadLibraryExW(
            name.as_ptr(),
            core::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    (!module.is_null()).then_some(module)
}

/// Direccion de una funcion exportada, convertida al tipo de puntero a funcion `F`.
///
/// # Safety
/// `F` debe ser un `unsafe extern "system" fn` con la firma exacta de la exportacion `name`.
pub(crate) unsafe fn symbol<F: Copy>(module: Handle, name: &CStr) -> Option<F> {
    const { assert!(size_of::<F>() == size_of::<*const c_void>()) };
    // SAFETY: modulo cargado; nombre ANSI terminado en NUL.
    let p = unsafe { GetProcAddress(module, name.as_ptr().cast()) };
    // SAFETY: el llamador garantiza que `F` es la firma de la exportacion; mismo tamano (afirmado).
    (!p.is_null()).then(|| unsafe { core::mem::transmute_copy::<*const c_void, F>(&p) })
}

/// Marca el archivo para borrarse al cerrar su manejador (borrado por manejador, nunca por ruta).
/// El manejador debe tener acceso `DELETE`. Devuelve si se pudo marcar.
pub(crate) fn delete_on_close(file: &std::fs::File) -> bool {
    let delete: u8 = 1;
    // SAFETY: manejador valido abierto con DELETE; FILE_DISPOSITION_INFO es un BOOLEAN de 1 byte.
    unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FILE_DISPOSITION_INFO_CLASS,
            (&raw const delete).cast(),
            1,
        ) != 0
    }
}

/// Informacion del archivo leida sobre su manejador.
pub(crate) fn file_info(file: &std::fs::File) -> Option<ByHandleFileInformation> {
    let mut info = ByHandleFileInformation::default();
    // SAFETY: manejador valido; destino valido del tamano de la estructura documentada.
    (unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } != 0).then_some(info)
}

/// Bytes aleatorios del generador del sistema (`ProcessPrng`, que no falla).
pub(crate) fn random(buf: &mut [u8]) {
    // SAFETY: destino valido de `buf.len()` bytes.
    unsafe { ProcessPrng(buf.as_mut_ptr(), buf.len()) };
}

// ---- advapi32, cargada dinamicamente ----

type OpenProcessTokenFn = unsafe extern "system" fn(Handle, u32, *mut Handle) -> i32;
type GetTokenInformationFn =
    unsafe extern "system" fn(Handle, i32, *mut c_void, u32, *mut u32) -> i32;
type GetSecurityInfoFn = unsafe extern "system" fn(
    Handle,
    i32,
    u32,
    *mut *mut c_void,
    *mut *mut c_void,
    *mut *mut c_void,
    *mut *mut c_void,
    *mut *mut c_void,
) -> u32;
type RegGetValueWFn = unsafe extern "system" fn(
    Handle,
    *const u16,
    *const u16,
    u32,
    *mut u32,
    *mut c_void,
    *mut u32,
) -> i32;

struct Advapi {
    open_process_token: OpenProcessTokenFn,
    get_token_information: GetTokenInformationFn,
    get_security_info: GetSecurityInfoFn,
    reg_get_value: RegGetValueWFn,
}

fn advapi() -> Option<&'static Advapi> {
    static ADVAPI: std::sync::OnceLock<Option<Advapi>> = std::sync::OnceLock::new();
    ADVAPI
        .get_or_init(|| {
            let m = system_library("advapi32.dll")?;
            // SAFETY: firmas de los SDK de Windows para cada exportacion.
            unsafe {
                Some(Advapi {
                    open_process_token: symbol(m, c"OpenProcessToken")?,
                    get_token_information: symbol(m, c"GetTokenInformation")?,
                    get_security_info: symbol(m, c"GetSecurityInfo")?,
                    reg_get_value: symbol(m, c"RegGetValueW")?,
                })
            }
        })
        .as_ref()
}

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_OWNER_CLASS: i32 = 4;
const TOKEN_ELEVATION_CLASS: i32 = 20;
const SE_FILE_OBJECT: i32 = 1;
const OWNER_SECURITY_INFORMATION: u32 = 0x1;

/// Ejecuta `f` con el token del proceso abierto para consulta.
fn with_process_token<T>(a: &Advapi, f: impl FnOnce(Handle) -> Option<T>) -> Option<T> {
    let mut token: Handle = core::ptr::null_mut();
    // SAFETY: pseudo-manejador del proceso; acceso de consulta; destino valido.
    if unsafe { (a.open_process_token)(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let result = f(token);
    // SAFETY: manejador abierto arriba, se cierra una vez.
    unsafe { CloseHandle(token) };
    result
}

/// Bytes de un SID a partir de su puntero (8 + 4 por subautoridad).
///
/// # Safety
/// `sid` debe apuntar a un SID valido.
unsafe fn sid_bytes(sid: *const u8) -> Vec<u8> {
    // SAFETY: el llamador garantiza un SID valido; su longitud sale de SubAuthorityCount.
    unsafe {
        let count = usize::from(*sid.add(1));
        std::slice::from_raw_parts(sid, 8 + 4 * count).to_vec()
    }
}

/// SID del dueno por defecto del token del proceso (`TokenOwner`).
pub(crate) fn token_owner() -> Option<Vec<u8>> {
    let a = advapi()?;
    with_process_token(a, |token| {
        let mut buf = [0usize; 128];
        let mut len = 0u32;
        // SAFETY: token valido; destino alineado de 1 KB; TOKEN_OWNER empieza por el puntero al SID.
        let ok = unsafe {
            (a.get_token_information)(
                token,
                TOKEN_OWNER_CLASS,
                buf.as_mut_ptr().cast(),
                size_of_val(&buf) as u32,
                &mut len,
            )
        };
        // SAFETY: con exito, buf[0] apunta a un SID dentro de `buf`.
        (ok != 0 && buf[0] != 0).then(|| unsafe { sid_bytes(buf[0] as *const u8) })
    })
}

/// Si el token del proceso esta elevado.
pub(crate) fn token_elevated() -> bool {
    let Some(a) = advapi() else { return false };
    with_process_token(a, |token| {
        let mut elevated = 0u32;
        let mut len = 0u32;
        // SAFETY: token valido; TOKEN_ELEVATION es un DWORD.
        let ok = unsafe {
            (a.get_token_information)(
                token,
                TOKEN_ELEVATION_CLASS,
                (&raw mut elevated).cast(),
                4,
                &mut len,
            )
        };
        (ok != 0).then_some(elevated != 0)
    })
    .unwrap_or(false)
}

/// SID del dueno del archivo, leido sobre su manejador.
pub(crate) fn file_owner(file: &std::fs::File) -> Option<Vec<u8>> {
    let a = advapi()?;
    let mut owner: *mut c_void = core::ptr::null_mut();
    let mut sd: *mut c_void = core::ptr::null_mut();
    let null = core::ptr::null_mut();
    // SAFETY: manejador valido con READ_CONTROL; solo se pide el dueno; `sd` se libera con LocalFree.
    let rc = unsafe {
        (a.get_security_info)(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null,
            null,
            null,
            &mut sd,
        )
    };
    // SAFETY: con exito, `owner` apunta dentro de `sd`, que sigue vivo hasta LocalFree.
    let result = (rc == 0 && !owner.is_null()).then(|| unsafe { sid_bytes(owner as *const u8) });
    if !sd.is_null() {
        // SAFETY: descriptor asignado por la API; se libera una vez.
        unsafe { LocalFree(sd) };
    }
    result
}

/// Valor de texto de `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`.
pub(crate) fn current_version_text(value: &str) -> Option<String> {
    const RRF_RT_REG_SZ: u32 = 0x2;
    // HKEY_LOCAL_MACHINE: (HKEY)(ULONG_PTR)(LONG)0x80000002, con extension de signo.
    let hklm = (0x8000_0002u32 as i32) as isize as Handle;
    let a = advapi()?;
    let key = wide(OsStr::new(
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
    ));
    let name = wide(OsStr::new(value));
    let mut buf = [0u16; 256];
    let mut size = size_of_val(&buf) as u32;
    // SAFETY: clave predefinida; cadenas anchas terminadas en NUL; destino de `size` bytes.
    let rc = unsafe {
        (a.reg_get_value)(
            hklm,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            core::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if rc != 0 {
        return None;
    }
    let units = (size as usize / 2).min(buf.len());
    let text = &buf[..units];
    let end = text.iter().position(|c| *c == 0).unwrap_or(text.len());
    Some(String::from_utf16_lossy(&text[..end]))
}
