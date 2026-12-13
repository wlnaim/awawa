//! Configuracion protegida del relay del servicio.
//!
//! `awawa-service install --relay <host:puerto> --relay-secret <archivo>` copia el secreto DPAPI
//! del relay a `%ProgramData%\Awawa\relay.secret` y escribe la direccion (una linea `host:puerto`
//! en UTF-8) en `relay.addr`, ambos con la DACL SY/BA. Al arrancar, el servicio los lee con la
//! misma validacion de ubicacion que el verificador ([`crate::trust`]): un archivo plantado o con
//! DACL laxa deja el servicio sin red (falla cerrado). Sin configuracion el servicio no se
//! registra en ningun relay.

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

use awawa_relay::{RelayCredential, protect_bytes, read_secret_file, unprotect_bytes};
use zeroize::Zeroize;

use crate::dpapi_store::{FILE_DACL_SDDL, FileMode, StoreError, create_protected_file};
use crate::trust::{TrustPolicy, validate_location};

pub const ADDR_FILE: &str = "relay.addr";
pub const SECRET_FILE: &str = "relay.secret";
/// Tope del blob DPAPI del secreto del relay (una contrasena de <= 128 chars cifrada ocupa < 1 KiB).
pub const MAX_SECRET_LEN: usize = 16 * 1024;

/// Direccion y blob DPAPI del secreto del relay.
#[derive(Clone, PartialEq, Eq)]
pub struct RelaySettings {
    pub addr: String,
    pub secret_blob: Vec<u8>,
}

impl RelaySettings {
    /// Construye `RelaySettings` cifrando `password` con DPAPI en ambito de maquina.
    pub fn from_password(addr: String, password: &str) -> Result<Self, StoreError> {
        validate_addr(&addr).map_err(StoreError::Io)?;
        if password.is_empty() {
            return Err(StoreError::Io("contrasena del relay vacia".into()));
        }
        let secret_blob = protect_bytes(password.as_bytes())
            .map_err(|e| StoreError::Io(format!("no se pudo cifrar el secreto del relay: {e}")))?;
        Ok(Self { addr, secret_blob })
    }

    /// Construye `RelaySettings` leyendo un archivo `.secret` existente y comprobando que se
    /// descifra correctamente en esta maquina.
    pub fn from_secret_file(addr: String, path: &Path) -> Result<Self, StoreError> {
        validate_addr(&addr).map_err(StoreError::Io)?;
        // Validar que el archivo es un blob DPAPI descifrable y no vacio.
        let _ = read_secret_file(path)
            .map_err(|e| StoreError::Io(format!("secreto del relay invalido: {e}")))?;
        let secret_blob = std::fs::read(path)?;
        if secret_blob.is_empty() || secret_blob.len() > MAX_SECRET_LEN {
            return Err(StoreError::Io(
                "secreto del relay vacio o demasiado grande".into(),
            ));
        }
        Ok(Self { addr, secret_blob })
    }

    /// Descifra el blob DPAPI y devuelve la credencial lista para `RelayClient::new`.
    pub fn into_credential(self) -> Result<RelayCredential, StoreError> {
        let mut plain = unprotect_bytes(&self.secret_blob)
            .map_err(|e| StoreError::Io(format!("no se pudo descifrar relay.secret: {e}")))?;
        let text = match String::from_utf8(plain.clone()) {
            Ok(s) if !s.is_empty() => s,
            _ => {
                plain.zeroize();
                return Err(StoreError::Io(
                    "relay.secret contiene datos invalidos".into(),
                ));
            }
        };
        plain.zeroize();
        Ok(RelayCredential::new(text))
    }
}

impl fmt::Debug for RelaySettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySettings")
            .field("addr", &self.addr)
            .field("secret_blob_len", &self.secret_blob.len())
            .finish()
    }
}

/// Comprueba la forma `host:puerto` (puerto 1..=65535) sin resolver nombres.
pub fn validate_addr(addr: &str) -> Result<(), String> {
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| format!("direccion del relay sin puerto: {addr}"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| format!("puerto del relay invalido: {addr}"))?;
    if host.is_empty() || port == 0 || addr.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("direccion del relay invalida: {addr}"));
    }
    Ok(())
}

/// Archivos de configuracion del relay en un directorio de confianza.
#[derive(Debug, Clone)]
pub struct RelayConfigStore {
    dir: PathBuf,
    dacl: String,
    policy: TrustPolicy,
}

impl RelayConfigStore {
    /// Produccion: DACL SY/BA y politica SYSTEM/Administradores.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self::with_policy(dir, FILE_DACL_SDDL, TrustPolicy::production())
    }

    pub fn with_policy(dir: impl Into<PathBuf>, sddl: &str, policy: TrustPolicy) -> Self {
        Self {
            dir: dir.into(),
            dacl: sddl.to_owned(),
            policy,
        }
    }

    /// Escribe la configuracion (sustituye la anterior). Solo `install` (administrador).
    pub fn save(&self, settings: &RelaySettings) -> Result<(), StoreError> {
        validate_addr(&settings.addr).map_err(StoreError::Io)?;
        if settings.secret_blob.is_empty() || settings.secret_blob.len() > MAX_SECRET_LEN {
            return Err(StoreError::Io(
                "secreto del relay vacio o demasiado grande".into(),
            ));
        }
        // Verificar que el blob se descifra antes de persistirlo.
        let mut plain = unprotect_bytes(&settings.secret_blob)
            .map_err(|e| StoreError::Io(format!("secreto del relay invalido: {e}")))?;
        let valid_utf8 = std::str::from_utf8(&plain).is_ok_and(|s| !s.is_empty());
        plain.zeroize();
        if !valid_utf8 {
            return Err(StoreError::Io("secreto del relay invalido".into()));
        }

        validate_location(&self.dir, &self.policy)?;
        self.write(SECRET_FILE, &settings.secret_blob)?;
        self.write(ADDR_FILE, settings.addr.as_bytes())
    }

    fn write(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        let target = self.dir.join(name);
        let temp = self.dir.join(format!("{name}.{}.tmp", std::process::id()));
        let _ = std::fs::remove_file(&temp);
        let written = (|| -> Result<(), StoreError> {
            let mut file = create_protected_file(&temp, &self.dacl, FileMode::CreateNew)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            validate_location(&temp, &self.policy)?;
            std::fs::rename(&temp, &target)?;
            Ok(())
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        written
    }

    /// Lee la configuracion. `Ok(None)` si no hay ninguno de los dos archivos; error si falta uno,
    /// la ubicacion no es de confianza o el contenido no es valido.
    pub fn load(&self) -> Result<Option<RelaySettings>, StoreError> {
        let addr_path = self.dir.join(ADDR_FILE);
        let secret_path = self.dir.join(SECRET_FILE);
        let exists = |p: &Path| std::fs::symlink_metadata(p).is_ok();
        match (exists(&addr_path), exists(&secret_path)) {
            (false, false) => return Ok(None),
            (true, true) => {}
            _ => return Err(StoreError::Io("configuracion del relay incompleta".into())),
        }
        validate_location(&self.dir, &self.policy)?;
        validate_location(&addr_path, &self.policy)?;
        validate_location(&secret_path, &self.policy)?;
        let addr = String::from_utf8(std::fs::read(&addr_path)?)
            .map_err(|_| StoreError::Io("relay.addr no es UTF-8".into()))?
            .trim()
            .to_string();
        validate_addr(&addr).map_err(StoreError::Io)?;
        let secret_blob = std::fs::read(&secret_path)?;
        if secret_blob.is_empty() || secret_blob.len() > MAX_SECRET_LEN {
            return Err(StoreError::Io(
                "relay.secret vacio o demasiado grande".into(),
            ));
        }
        // Comprobar integridad DPAPI al cargar (falla cerrado ante corrupcion).
        let mut plain = unprotect_bytes(&secret_blob)
            .map_err(|e| StoreError::Io(format!("relay.secret corrupto: {e}")))?;
        let ok = std::str::from_utf8(&plain).is_ok_and(|s| !s.is_empty());
        plain.zeroize();
        if !ok {
            return Err(StoreError::Io("relay.secret invalido".into()));
        }
        Ok(Some(RelaySettings { addr, secret_blob }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{TempDir, safe_dir, test_file_dacl, test_policy};

    #[test]
    fn guarda_y_lee_con_validacion_sin_claro_en_disco() {
        let tmp = TempDir::new("relaycfg");
        let dir = safe_dir(&tmp);
        let store = RelayConfigStore::with_policy(&dir, &test_file_dacl(), test_policy());
        assert_eq!(store.load().unwrap(), None);

        let pw = "Clave-Relay-Servicio-2026!";
        let settings = RelaySettings::from_password("relay.example:4433".into(), pw).unwrap();
        store.save(&settings).unwrap();
        let on_disk = std::fs::read(dir.join(SECRET_FILE)).unwrap();
        assert!(!on_disk.windows(pw.len()).any(|w| w == pw.as_bytes()));

        let loaded = store.load().unwrap().unwrap();
        assert_eq!(loaded, settings);
        assert!(loaded.into_credential().is_ok());

        // Reinstalar sustituye la configuracion.
        let other = RelaySettings::from_password("127.0.0.1:5000".into(), "Otra-Clave-Relay-2026!")
            .unwrap();
        store.save(&other).unwrap();
        assert_eq!(store.load().unwrap(), Some(other));
    }

    #[test]
    fn rechaza_direcciones_invalidas_corrupcion_y_acl_insegura() {
        for bad in ["sin-puerto", "host:0", ":4433", "host:99999", "ho st:1"] {
            assert!(validate_addr(bad).is_err(), "{bad}");
        }
        assert!(validate_addr("[::1]:4433").is_ok());
        let tmp = TempDir::new("relaycfg-bad");
        let dir = safe_dir(&tmp);
        let store = RelayConfigStore::with_policy(&dir, &test_file_dacl(), test_policy());
        create_protected_file(&dir.join(ADDR_FILE), &test_file_dacl(), FileMode::CreateNew)
            .unwrap();
        assert!(store.load().is_err());

        // Blob DPAPI corrupto falla cerrado.
        let mut f = create_protected_file(
            &dir.join(SECRET_FILE),
            &test_file_dacl(),
            FileMode::CreateNew,
        )
        .unwrap();
        f.write_all(b"no-es-dpapi").unwrap();
        drop(f);
        assert!(store.load().is_err());

        // Carpeta con ACL laxa rechazada.
        let lax_dir = tmp.path().join("lax");
        let sid = crate::testutil::current_sid();
        let lax = format!("D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FW;;;WD)");
        crate::dpapi_store::create_dir_with_sddl(&lax_dir, &lax).unwrap();
        let lax_store = RelayConfigStore::with_policy(&lax_dir, &test_file_dacl(), test_policy());
        let s = RelaySettings::from_password("127.0.0.1:4433".into(), "Clave-Relay-2026!").unwrap();
        assert!(lax_store.save(&s).is_err());
    }
}
