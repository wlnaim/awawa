//! Verificador de contraseña del relay (`relay-auth.bin`), derivación Argon2id portable (Windows y
//! Linux), credencial de cliente y comprobación estricta de permisos de archivo.
//!
//! Formato binario de `relay-auth.bin` (68 bytes, enteros little-endian):
//! `magic "AWRV" (4) | version = 1 (1) | algoritmo = 2 (Argon2id) (1) | argon2_ver = 0x13 (1) |
//!  reservado = 0 (1) | m_cost_kib u32 (4) | t_cost u32 (4) | p_cost u32 (4) | salt (16) | dk (32)`.

use std::fmt;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Block, ParamsBuilder, Version};
#[cfg(any(test, feature = "test-support"))]
use awawa_protocol::RELAY_TEST_KDF;
use awawa_protocol::{
    RELAY_PRODUCTION_KDF, WireKdfParams, generate_salt, validate_password_policy,
};
use zeroize::{Zeroize, Zeroizing};

/// Nombre por defecto del archivo verificador del relay dentro de `--dir`.
pub const AUTH_FILE_NAME: &str = "relay-auth.bin";

const VERIFIER_MAGIC: [u8; 4] = *b"AWRV";
const VERIFIER_VERSION: u8 = 1;
const ALGO_ARGON2ID: u8 = 2;
const ARGON2_VER_0X13: u8 = 0x13;
/// Longitud exacta del archivo verificador `relay-auth.bin`.
pub const RELAY_VERIFIER_LEN: usize = 68;

/// Error al crear, leer o validar el verificador del relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayVerifierError {
    PasswordPolicy(String),
    Rng(String),
    Kdf(String),
    InvalidFormat(&'static str),
    UnsupportedKdfProfile,
}

impl fmt::Display for RelayVerifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PasswordPolicy(msg) => write!(f, "{msg}"),
            Self::Rng(msg) => write!(f, "fallo del CSPRNG: {msg}"),
            Self::Kdf(msg) => write!(f, "fallo de Argon2id: {msg}"),
            Self::InvalidFormat(why) => write!(f, "verificador del relay invalido: {why}"),
            Self::UnsupportedKdfProfile => {
                f.write_str("perfil KDF del verificador del relay no permitido")
            }
        }
    }
}

impl std::error::Error for RelayVerifierError {}

/// Deriva 32 bytes con Argon2id v0x13 usando reserva falible y borrado explícito de la memoria de
/// trabajo antes de liberarla.
pub fn derive_relay_dk(
    password: &[u8],
    salt: &[u8; 16],
    kdf: WireKdfParams,
) -> Result<Zeroizing<[u8; 32]>, RelayVerifierError> {
    let WireKdfParams::Argon2id {
        m_cost_kib,
        t_cost,
        p_cost,
    } = kdf
    else {
        return Err(RelayVerifierError::UnsupportedKdfProfile);
    };

    let mut builder = ParamsBuilder::new();
    builder
        .m_cost(m_cost_kib)
        .t_cost(t_cost)
        .p_cost(p_cost)
        .output_len(32);
    let params = builder
        .build()
        .map_err(|_| RelayVerifierError::Kdf("parametros Argon2id invalidos".into()))?;
    let blocks_len = params.block_count();
    let context = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut blocks: Vec<Block> = Vec::new();
    blocks
        .try_reserve_exact(blocks_len)
        .map_err(|_| RelayVerifierError::Kdf("memoria insuficiente para Argon2id".into()))?;
    blocks.resize(blocks_len, Block::new());

    let mut out = Zeroizing::new([0u8; 32]);
    let res = context
        .hash_password_into_with_memory(password, salt, out.as_mut(), &mut blocks[..])
        .map_err(|_| RelayVerifierError::Kdf("error al ejecutar Argon2id".into()));
    blocks.zeroize();
    res?;
    Ok(out)
}

/// Verificador persistido del relay: nunca contiene la contraseña en claro.
#[derive(Clone)]
pub struct RelayAuthVerifier {
    kdf: WireKdfParams,
    salt: [u8; 16],
    dk: Zeroizing<[u8; 32]>,
}

impl RelayAuthVerifier {
    /// Crea un verificador nuevo con el perfil de producción (`RELAY_PRODUCTION_KDF`) aplicando la
    /// política de longitud (12 a 128 caracteres).
    pub fn from_password(password: &str) -> Result<Self, RelayVerifierError> {
        Self::from_password_inner(password, RELAY_PRODUCTION_KDF)
    }

    /// Solo pruebas / `test-support`: crea un verificador con el perfil KDF reducido
    /// (`RELAY_TEST_KDF`).
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_password_for_tests(password: &str) -> Result<Self, RelayVerifierError> {
        Self::from_password_inner(password, RELAY_TEST_KDF)
    }

    fn from_password_inner(password: &str, kdf: WireKdfParams) -> Result<Self, RelayVerifierError> {
        validate_password_policy(password)
            .map_err(|e| RelayVerifierError::PasswordPolicy(e.to_string()))?;
        let salt = generate_salt().map_err(|e| RelayVerifierError::Rng(e.to_string()))?;
        let dk = derive_relay_dk(password.as_bytes(), &salt, kdf)?;
        Ok(Self { kdf, salt, dk })
    }

    pub fn kdf(&self) -> WireKdfParams {
        self.kdf
    }

    pub fn salt(&self) -> &[u8; 16] {
        &self.salt
    }

    pub fn dk(&self) -> &[u8; 32] {
        &self.dk
    }

    /// Serializa el verificador al formato binario de 68 bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let WireKdfParams::Argon2id {
            m_cost_kib,
            t_cost,
            p_cost,
        } = self.kdf
        else {
            unreachable!("RelayAuthVerifier siempre usa Argon2id");
        };
        let mut out = Vec::with_capacity(RELAY_VERIFIER_LEN);
        out.extend_from_slice(&VERIFIER_MAGIC);
        out.extend_from_slice(&[VERIFIER_VERSION, ALGO_ARGON2ID, ARGON2_VER_0X13, 0]);
        out.extend_from_slice(&m_cost_kib.to_le_bytes());
        out.extend_from_slice(&t_cost.to_le_bytes());
        out.extend_from_slice(&p_cost.to_le_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(self.dk.as_slice());
        out
    }

    /// Decodifica y valida estrictamente un verificador `relay-auth.bin` de producción.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RelayVerifierError> {
        Self::from_bytes_inner(bytes, false)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_bytes_allow_test_kdf(bytes: &[u8]) -> Result<Self, RelayVerifierError> {
        Self::from_bytes_inner(bytes, true)
    }

    fn from_bytes_inner(bytes: &[u8], allow_test_kdf: bool) -> Result<Self, RelayVerifierError> {
        let _ = allow_test_kdf;
        if bytes.len() != RELAY_VERIFIER_LEN {
            return Err(RelayVerifierError::InvalidFormat("longitud inesperada"));
        }
        if bytes[0..4] != VERIFIER_MAGIC {
            return Err(RelayVerifierError::InvalidFormat("firma desconocida"));
        }
        if bytes[4] != VERIFIER_VERSION {
            return Err(RelayVerifierError::InvalidFormat("version no soportada"));
        }
        if bytes[5] != ALGO_ARGON2ID {
            return Err(RelayVerifierError::InvalidFormat("algoritmo no soportado"));
        }
        if bytes[6] != ARGON2_VER_0X13 {
            return Err(RelayVerifierError::InvalidFormat(
                "version de Argon2 no soportada",
            ));
        }
        if bytes[7] != 0 {
            return Err(RelayVerifierError::InvalidFormat(
                "byte reservado distinto de cero",
            ));
        }
        let u32_at = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let kdf = WireKdfParams::Argon2id {
            m_cost_kib: u32_at(8),
            t_cost: u32_at(12),
            p_cost: u32_at(16),
        };
        let kdf_ok = kdf == RELAY_PRODUCTION_KDF || {
            #[cfg(any(test, feature = "test-support"))]
            {
                allow_test_kdf && kdf == RELAY_TEST_KDF
            }
            #[cfg(not(any(test, feature = "test-support")))]
            {
                false
            }
        };
        if !kdf_ok {
            return Err(RelayVerifierError::UnsupportedKdfProfile);
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&bytes[20..36]);
        let mut dk = Zeroizing::new([0u8; 32]);
        dk.copy_from_slice(&bytes[36..68]);
        Ok(Self { kdf, salt, dk })
    }
}

impl Drop for RelayAuthVerifier {
    fn drop(&mut self) {
        self.salt.zeroize();
    }
}

impl fmt::Debug for RelayAuthVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayAuthVerifier")
            .field("kdf", &self.kdf)
            .field("salt", &"[REDACTED]")
            .field("dk", &"[REDACTED]")
            .finish()
    }
}

/// Credencial que usa una terminal (`RelayClient`) para autenticarse ante el relay.
#[derive(Clone)]
pub struct RelayCredential {
    password: Zeroizing<String>,
    expected_kdf: WireKdfParams,
}

impl RelayCredential {
    /// Crea una credencial con el perfil KDF de producción (`RELAY_PRODUCTION_KDF`).
    pub fn new(password: impl Into<String>) -> Self {
        Self {
            password: Zeroizing::new(password.into()),
            expected_kdf: RELAY_PRODUCTION_KDF,
        }
    }

    /// Solo pruebas / `test-support`: credencial configurada para el perfil KDF reducido.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests(password: impl Into<String>) -> Self {
        Self {
            password: Zeroizing::new(password.into()),
            expected_kdf: RELAY_TEST_KDF,
        }
    }

    pub(crate) fn password_bytes(&self) -> &[u8] {
        self.password.as_bytes()
    }

    pub(crate) fn expected_kdf(&self) -> WireKdfParams {
        self.expected_kdf
    }
}

impl fmt::Debug for RelayCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayCredential")
            .field("password", &"[REDACTED]")
            .field("expected_kdf", &self.expected_kdf)
            .finish()
    }
}

// ---------------------------------------------------------------------------------------------
// Persistencia segura de `relay-auth.bin` (Windows y Unix)
// ---------------------------------------------------------------------------------------------

/// DACL protegida estándar para `relay-auth.bin`: dueño (`OW`), SYSTEM (`SY`), Administradores (`BA`).
#[cfg(windows)]
pub const AUTH_DACL_SDDL: &str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)";

/// DACL protegida para `relay-auth.bin` del relay local en Windows: añade solo lectura para
/// LOCAL SERVICE (`LS`), que es la cuenta del servicio local del relay.
#[cfg(windows)]
pub const AUTH_LOCAL_SERVICE_DACL_SDDL: &str =
    "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;LS)";

/// Escribe `verifier` en `path` de forma atómica con permisos restringidos desde la creación del
/// archivo temporal (nunca escribe con permisos amplios para restringirlos después).
/// En Windows, `allow_local_service_read` concede lectura únicamente a LOCAL SERVICE además de
/// dueño, SYSTEM y Administradores.
pub fn write_auth_file_atomic(
    path: &Path,
    verifier: &RelayAuthVerifier,
    allow_local_service_read: bool,
) -> Result<(), String> {
    let bytes = verifier.to_bytes();
    let _ = allow_local_service_read;
    #[cfg(windows)]
    {
        let sddl = if allow_local_service_read {
            AUTH_LOCAL_SERVICE_DACL_SDDL
        } else {
            AUTH_DACL_SDDL
        };
        write_via_temp(path, &bytes, |tmp| win::create_with_sddl(tmp, sddl))
    }
    #[cfg(unix)]
    {
        write_via_temp(path, &bytes, unix::create_private)
    }
    #[cfg(not(any(windows, unix)))]
    {
        write_via_temp(path, &bytes, |tmp| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(tmp)
        })
    }
}

/// Comprueba que `path` exista, sea un archivo regular (sin symlink en Unix) y tenga permisos
/// restringidos.
pub fn check_auth_file_acl(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let sddl = win::dacl_sddl(path)?;
        if win::auth_dacl_is_restricted(&sddl) {
            return Ok(());
        }
        Err(format!(
            "{} tiene permisos inseguros (DACL {sddl}): el verificador solo puede dar control \
             total al dueno, SYSTEM y Administradores (y lectura opcional a LOCAL SERVICE)",
            path.display()
        ))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let meta =
            std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "{} no es un archivo regular (enlace simbolico u otro tipo): el relay no arranca \
                 con un verificador asi",
                path.display()
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        // Sin ningún bit de "otros" (0o007) ni escritura/ejecución de grupo (0o030).
        // Acepta 0600, 0400 y 0440 (credencial de systemd).
        if mode & 0o037 == 0 {
            return Ok(());
        }
        Err(format!(
            "{} tiene permisos inseguros (modo {mode:03o}): el verificador no admite escritura \
             de grupo ni ningun bit de otros (use `chmod 600 '{}'`)",
            path.display(),
            path.display()
        ))
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Valida permisos y carga `relay-auth.bin` fallando cerrado si falta, tiene permisos amplios o
/// está corrupto.
pub fn load_auth_file(path: &Path) -> Result<RelayAuthVerifier, String> {
    check_auth_file_acl(path)?;
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    RelayAuthVerifier::from_bytes(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn write_via_temp(
    path: &Path,
    bytes: &[u8],
    create: impl FnOnce(&Path) -> std::io::Result<File>,
) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let mut name = path
        .file_name()
        .ok_or("ruta sin nombre de archivo")?
        .to_owned();
    name.push(format!(".{}.tmp", std::process::id()));
    let tmp: PathBuf = path.with_file_name(name);
    let _ = std::fs::remove_file(&tmp);
    let result = (|| {
        let mut file = create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        drop(file);
        std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(unix)]
mod unix {
    use std::fs::File;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;

    pub fn create_private(path: &Path) -> std::io::Result<File> {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::path::Path;
    use std::ptr::null_mut;

    const SDDL_REVISION_1: u32 = 1;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const INVALID_HANDLE_VALUE: isize = -1;
    const SE_FILE_OBJECT: i32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x4;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            security_descriptor: *mut c_void,
            requested_string_sd_revision: u32,
            security_information: u32,
            string_security_descriptor: *mut *mut u16,
            string_security_descriptor_len: *mut u32,
        ) -> i32;
        fn GetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: i32,
            security_info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            security_descriptor: *mut *mut c_void,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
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

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    pub fn create_with_sddl(path: &Path, sddl_str: &str) -> std::io::Result<File> {
        let sddl: Vec<u16> = sddl_str.encode_utf16().chain(Some(0)).collect();
        let mut descriptor: *mut c_void = null_mut();
        // SAFETY: `sddl` es una cadena ancha terminada en NUL; `descriptor` se libera con LocalFree.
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
        let w = wide(path);
        // SAFETY: ruta ancha terminada en NUL; `attrs` referencia un descriptor vivo.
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
        // SAFETY: `descriptor` lo asigno advapi32 con LocalAlloc.
        unsafe { LocalFree(descriptor) };
        if handle == INVALID_HANDLE_VALUE {
            return Err(error);
        }
        // SAFETY: manejador valido de propiedad exclusiva de `File`.
        Ok(unsafe { File::from_raw_handle(handle as *mut c_void) })
    }

    pub fn dacl_sddl(path: &Path) -> Result<String, String> {
        let w = wide(path);
        let mut descriptor: *mut c_void = null_mut();
        // SAFETY: ruta ancha terminada en NUL; `descriptor` se libera abajo.
        let rc = unsafe {
            GetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        if rc != 0 {
            return Err(format!(
                "{}: GetNamedSecurityInfoW fallo (Win32={rc})",
                path.display()
            ));
        }
        let mut text: *mut u16 = null_mut();
        // SAFETY: `descriptor` es valido hasta LocalFree.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                null_mut(),
            )
        };
        let error = std::io::Error::last_os_error();
        let result = if ok == 0 {
            Err(format!(
                "{}: conversion a SDDL fallo: {error}",
                path.display()
            ))
        } else {
            // SAFETY: `text` es una cadena ancha terminada en NUL.
            let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
            // SAFETY: `text` apunta a `len` u16 validos hasta LocalFree.
            let units = unsafe { std::slice::from_raw_parts(text, len) };
            Ok(String::from_utf16_lossy(units))
        };
        // SAFETY: ambos punteros los asigno Windows con LocalAlloc.
        unsafe {
            if !text.is_null() {
                LocalFree(text.cast());
            }
            LocalFree(descriptor);
        }
        result
    }

    /// `true` si la DACL es protegida (`P`) y solo contiene ACE de permiso para `OW`/`SY`/`BA`
    /// o lectura (`FR`/`GR`/`0x120089`) para `LS` (LOCAL SERVICE).
    pub fn auth_dacl_is_restricted(sddl: &str) -> bool {
        let Some(rest) = sddl.strip_prefix("D:") else {
            return false;
        };
        let (flags, aces) = rest.split_at(rest.find('(').unwrap_or(rest.len()));
        if !flags
            .strip_prefix('P')
            .is_some_and(|extra| matches!(extra, "" | "AI" | "AR" | "AIAR"))
        {
            return false;
        }
        let mut any = false;
        for ace in aces.split(')').filter(|a| !a.is_empty()) {
            any = true;
            let fields: Vec<&str> = ace.trim_start_matches('(').split(';').collect();
            if fields.len() != 6 || fields[0] != "A" {
                return false;
            }
            let rights = fields[2];
            let trustee = fields[5];
            let allowed = match trustee {
                "OW" | "SY" | "BA" => true,
                "LS" => matches!(rights, "FR" | "GR" | "0x120089" | "0x1200a9"),
                _ => false,
            };
            if !allowed {
                return false;
            }
        }
        any
    }

    #[cfg(test)]
    pub(crate) fn test_auth_dacl_is_restricted(sddl: &str) -> bool {
        auth_dacl_is_restricted(sddl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "Clave-Relay-Segura-2026!";

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("relay-auth-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn verifier_enforces_password_policy_and_roundtrips() {
        assert!(RelayAuthVerifier::from_password_for_tests("corta").is_err());
        assert!(RelayAuthVerifier::from_password_for_tests(&"a".repeat(129)).is_err());

        let v = RelayAuthVerifier::from_password_for_tests(PW).unwrap();
        let bytes = v.to_bytes();
        assert_eq!(bytes.len(), RELAY_VERIFIER_LEN);
        assert!(!bytes.windows(PW.len()).any(|w| w == PW.as_bytes()));

        // `from_bytes` en modo producción rechaza el perfil de pruebas.
        assert_eq!(
            RelayAuthVerifier::from_bytes(&bytes).unwrap_err(),
            RelayVerifierError::UnsupportedKdfProfile
        );
        let decoded = RelayAuthVerifier::from_bytes_allow_test_kdf(&bytes).unwrap();
        assert_eq!(decoded.kdf(), v.kdf());
        assert_eq!(decoded.salt(), v.salt());
        assert_eq!(decoded.dk(), v.dk());

        let dbg = format!("{v:?}");
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains(PW));
    }

    #[test]
    fn production_verifier_roundtrips() {
        let v = RelayAuthVerifier::from_password(PW).unwrap();
        let bytes = v.to_bytes();
        let decoded = RelayAuthVerifier::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.kdf(), RELAY_PRODUCTION_KDF);
        assert_eq!(decoded.salt(), v.salt());
        assert_eq!(decoded.dk(), v.dk());
    }

    #[cfg(windows)]
    #[test]
    fn windows_auth_file_accepts_owner_and_local_service_read_only() {
        let dir = scratch("win-acl");
        let v = RelayAuthVerifier::from_password_for_tests(PW).unwrap();

        let p1 = dir.join("relay-auth-std.bin");
        write_auth_file_atomic(&p1, &v, false).unwrap();
        assert!(check_auth_file_acl(&p1).is_ok());

        let p2 = dir.join("relay-auth-ls.bin");
        write_auth_file_atomic(&p2, &v, true).unwrap();
        assert!(check_auth_file_acl(&p2).is_ok());

        // Archivo con DACL heredada (insegura) falla cerrado.
        let p3 = dir.join("relay-auth-wide.bin");
        std::fs::write(&p3, v.to_bytes()).unwrap();
        assert!(check_auth_file_acl(&p3).is_err());

        // SDDL con LS en escritura (FA) se rechaza.
        assert!(win::test_auth_dacl_is_restricted(
            AUTH_LOCAL_SERVICE_DACL_SDDL
        ));
        assert!(!win::test_auth_dacl_is_restricted(
            "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;LS)"
        ));
        assert!(!win::test_auth_dacl_is_restricted(
            "D:P(A;;FA;;;SY)(A;;FR;;;BU)"
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_auth_file_accepts_0600_0400_0440_and_rejects_wider_or_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let dir = scratch("unix-acl");
        let v = RelayAuthVerifier::from_password_for_tests(PW).unwrap();
        let path = dir.join(AUTH_FILE_NAME);
        write_auth_file_atomic(&path, &v, false).unwrap();

        for ok_mode in [0o600, 0o400, 0o440] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(ok_mode)).unwrap();
            assert!(check_auth_file_acl(&path).is_ok(), "modo {ok_mode:o}");
        }
        for bad_mode in [0o644, 0o660, 0o604, 0o666, 0o777, 0o450] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(check_auth_file_acl(&path).is_err(), "modo {bad_mode:o}");
        }

        // Symlink rechazado incluso si apunta a un archivo 0600 válido.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("link.bin");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(check_auth_file_acl(&link).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
