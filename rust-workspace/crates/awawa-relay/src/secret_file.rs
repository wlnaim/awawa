//! Archivo de secreto del relay para terminales en Windows (`relay.secret` / `host-relay.secret`).
//!
//! Cifra la contraseña del relay con DPAPI en ámbito de máquina (`CRYPTPROTECT_LOCAL_MACHINE`),
//! siguiendo el mismo patrón de llamadas que `awawa-service\src\dpapi_store.rs`. Vive en
//! `awawa-relay` para que `awawa-host` pueda leer `host-relay.secret` sin depender de
//! `awawa-service`.

#![cfg(windows)]

use std::ffi::c_void;
use std::fmt;
use std::fs::File;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use zeroize::Zeroize;

use crate::auth::{AUTH_DACL_SDDL, RelayCredential};

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
const CRYPTPROTECT_LOCAL_MACHINE: u32 = 0x4;

const SDDL_REVISION_1: u32 = 1;
const GENERIC_WRITE: u32 = 0x4000_0000;
const CREATE_NEW: u32 = 1;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const INVALID_HANDLE_VALUE: isize = -1;

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[link(name = "crypt32")]
unsafe extern "system" {
    fn CryptProtectData(
        p_data_in: *const DataBlob,
        sz_data_descr: *const u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *mut c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;
    fn CryptUnprotectData(
        p_data_in: *const DataBlob,
        ppsz_data_descr: *mut *mut u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *mut c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_security_descriptor: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *const SecurityAttributes,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: *mut c_void,
    ) -> isize;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretFileError {
    Io(String),
    Dpapi { op: &'static str, code: u32 },
    InvalidContent,
}

impl fmt::Display for SecretFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "error de archivo de secreto del relay: {msg}"),
            Self::Dpapi { op, code } => {
                write!(f, "fallo de DPAPI en {op} (Win32={code})")
            }
            Self::InvalidContent => {
                f.write_str("el archivo de secreto del relay contiene datos invalidos")
            }
        }
    }
}

impl std::error::Error for SecretFileError {}

fn last_error() -> u32 {
    // SAFETY: consulta el codigo de error del hilo actual.
    unsafe { GetLastError() }
}

fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` es una referencia mutable valida.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Cifra `data` con DPAPI en ámbito de máquina (`LOCAL_MACHINE`), sin UI.
pub fn protect_bytes(data: &[u8]) -> Result<Vec<u8>, SecretFileError> {
    let input = DataBlob {
        cb_data: u32::try_from(data.len())
            .map_err(|_| SecretFileError::Io("blob demasiado grande".into()))?,
        pb_data: data.as_ptr().cast_mut(),
    };
    let mut output = DataBlob {
        cb_data: 0,
        pb_data: null_mut(),
    };
    // SAFETY: `input` describe `data` (solo lectura, vida >= llamada); `output` se libera con LocalFree.
    let ok = unsafe {
        CryptProtectData(
            &input,
            null(),
            null(),
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(SecretFileError::Dpapi {
            op: "CryptProtectData",
            code: last_error(),
        });
    }
    // SAFETY: `pb_data` apunta a `cb_data` bytes validos asignados por DPAPI.
    let blob =
        unsafe { core::slice::from_raw_parts(output.pb_data, output.cb_data as usize) }.to_vec();
    // SAFETY: `pb_data` fue asignado con LocalAlloc.
    unsafe { LocalFree(output.pb_data.cast()) };
    Ok(blob)
}

/// Descifra un blob DPAPI en ámbito de máquina. Falla si fue alterado o es de otra máquina.
pub fn unprotect_bytes(blob: &[u8]) -> Result<Vec<u8>, SecretFileError> {
    let input = DataBlob {
        cb_data: u32::try_from(blob.len())
            .map_err(|_| SecretFileError::Io("blob demasiado grande".into()))?,
        pb_data: blob.as_ptr().cast_mut(),
    };
    let mut output = DataBlob {
        cb_data: 0,
        pb_data: null_mut(),
    };
    // SAFETY: `input` describe `blob`; `output` se borra y libera abajo.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            null_mut(),
            null(),
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(SecretFileError::Dpapi {
            op: "CryptUnprotectData",
            code: last_error(),
        });
    }
    // SAFETY: `pb_data` apunta a `cb_data` bytes mutables validos.
    let plain = unsafe { core::slice::from_raw_parts_mut(output.pb_data, output.cb_data as usize) };
    let result = plain.to_vec();
    wipe(plain);
    // SAFETY: `pb_data` fue asignado con LocalAlloc.
    unsafe { LocalFree(output.pb_data.cast()) };
    Ok(result)
}

/// Escribe la contraseña del relay cifrada con DPAPI de forma atómica con los permisos heredados
/// de la carpeta (para `C:\Program Files\Awawa\conexion\{host-relay.secret,relay.secret}`).
pub fn write_secret_file(path: &Path, password: &str) -> Result<(), SecretFileError> {
    let blob = protect_bytes(password.as_bytes())?;
    write_via_temp(path, &blob, |tmp| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(tmp)
    })
}

/// Escribe la contraseña del relay cifrada con DPAPI de forma atómica con DACL protegida (solo
/// dueño, SYSTEM y Administradores; para `C:\ProgramData\Awawa\relay.secret`).
pub fn write_secret_file_restricted(path: &Path, password: &str) -> Result<(), SecretFileError> {
    let blob = protect_bytes(password.as_bytes())?;
    write_via_temp(path, &blob, |tmp| create_with_sddl(tmp, AUTH_DACL_SDDL))
}

/// Lee y descifra un archivo de secreto del relay.
pub fn read_secret_file(path: &Path) -> Result<RelayCredential, SecretFileError> {
    let blob =
        std::fs::read(path).map_err(|e| SecretFileError::Io(format!("{}: {e}", path.display())))?;
    let mut plain = unprotect_bytes(&blob)?;
    let text = match String::from_utf8(plain.clone()) {
        Ok(s) if !s.is_empty() => s,
        _ => {
            plain.zeroize();
            return Err(SecretFileError::InvalidContent);
        }
    };
    plain.zeroize();
    Ok(RelayCredential::new(text))
}

fn write_via_temp(
    path: &Path,
    bytes: &[u8],
    create: impl FnOnce(&Path) -> std::io::Result<File>,
) -> Result<(), SecretFileError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| SecretFileError::Io(format!("{}: {e}", parent.display())))?;
    }
    let mut name = path
        .file_name()
        .ok_or_else(|| SecretFileError::Io("ruta sin nombre de archivo".into()))?
        .to_owned();
    name.push(format!(".{}.tmp", std::process::id()));
    let tmp: PathBuf = path.with_file_name(name);
    let _ = std::fs::remove_file(&tmp);
    let res = (|| {
        let mut f =
            create(&tmp).map_err(|e| SecretFileError::Io(format!("{}: {e}", tmp.display())))?;
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .map_err(|e| SecretFileError::Io(format!("{}: {e}", tmp.display())))?;
        drop(f);
        std::fs::rename(&tmp, path)
            .map_err(|e| SecretFileError::Io(format!("{}: {e}", path.display())))
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

fn create_with_sddl(path: &Path, sddl_str: &str) -> std::io::Result<File> {
    let sddl: Vec<u16> = sddl_str.encode_utf16().chain(Some(0)).collect();
    let mut descriptor: *mut c_void = null_mut();
    // SAFETY: cadena ancha terminada en NUL; `descriptor` se libera con LocalFree.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let attrs = SecurityAttributes {
        n_length: size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: descriptor,
        b_inherit_handle: 0,
    };
    let w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: ruta ancha terminada en NUL y descriptor vivo durante la llamada.
    let handle = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_WRITE,
            0,
            &attrs,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    let error = std::io::Error::last_os_error();
    // SAFETY: `descriptor` asignado con LocalAlloc.
    unsafe { LocalFree(descriptor) };
    if handle == INVALID_HANDLE_VALUE {
        return Err(error);
    }
    // SAFETY: manejador valido exclusivo de `File`.
    Ok(unsafe { File::from_raw_handle(handle as *mut c_void) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_file_roundtrips_without_plaintext_on_disk_and_rejects_corruption() {
        let dir = std::env::temp_dir().join(format!("relay-secret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let pw = "Clave-Secreta-Del-Relay-2026!";
        let file = dir.join("relay.secret");
        write_secret_file(&file, pw).unwrap();

        let on_disk = std::fs::read(&file).unwrap();
        assert!(
            !on_disk.windows(pw.len()).any(|w| w == pw.as_bytes()),
            "la contrasena en claro nunca debe aparecer en el disco"
        );

        let cred = read_secret_file(&file).unwrap();
        assert_eq!(cred.password_bytes(), pw.as_bytes());

        // Corromper un byte hace fallar DPAPI.
        let mut corrupt = on_disk.clone();
        *corrupt.last_mut().unwrap() ^= 0xFF;
        std::fs::write(&file, &corrupt).unwrap();
        assert!(read_secret_file(&file).is_err());

        // Versión restringida también funciona ida y vuelta.
        let restricted = dir.join("service-relay.secret");
        write_secret_file_restricted(&restricted, pw).unwrap();
        assert_eq!(
            read_secret_file(&restricted).unwrap().password_bytes(),
            pw.as_bytes()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
