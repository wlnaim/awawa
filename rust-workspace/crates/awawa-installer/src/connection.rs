//! Archivo de conexion `.rrs` (opcional) que el Host genera y el Agente de soporte importa.
//!
//! Formato version 2 (`Awawa-Conexion 2`), texto ASCII por lineas (`\n` o `\r\n`), sin pin y nunca
//! con contrasenas:
//!
//! ```text
//! Awawa-Conexion 2
//! # comentario opcional
//! relay=192.168.1.20:4433
//! host-id=123456789            (opcional, solo con acceso desatendido; exige host-key)
//! host-key=9f1c...             (opcional, 32 bytes Ed25519 en hexadecimal)
//! ```
//!
//! El lector acepta tambien `Awawa-Conexion 1` ignorando su `relay-pin`.

use std::path::Path;

use awawa_protocol::unattended_channel::VerifyingKey;

use crate::cmdline::check_relay_addr;

pub const HEADER: &str = "Awawa-Conexion 2";
pub const HEADER_V1: &str = "Awawa-Conexion 1";
/// Nombre por defecto del archivo exportado.
pub const DEFAULT_FILE_NAME: &str = "Awawa-conexion.rrs";
/// Tope del archivo: suficiente para v1 heredado (con pin hex) y v2.
pub const MAX_FILE_LEN: usize = 136 * 1024;
pub const HOST_KEY_LEN: usize = 32;

/// Identidad publica del servicio desatendido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostIdentity {
    /// ID persistente (9 digitos); `None` si la clave se importo a mano sin el archivo.
    pub id: Option<u32>,
    pub key: [u8; HOST_KEY_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub relay_addr: String,
    pub host: Option<HostIdentity>,
}

impl ConnectionInfo {
    /// Valida todos los campos (lo mismo que exige `parse`).
    pub fn validate(&self) -> Result<(), String> {
        check_relay_addr(&self.relay_addr)?;
        if let Some(host) = &self.host {
            if let Some(id) = host.id {
                validate_host_id(id)?;
            }
            validate_host_key(&host.key)?;
        }
        Ok(())
    }

    pub fn to_text(&self) -> String {
        let mut text = format!(
            "{HEADER}\n# Archivo de conexion de Awawa. No contiene contrasenas.\nrelay={}\n",
            self.relay_addr
        );
        if let Some(host) = &self.host {
            if let Some(id) = host.id {
                text.push_str(&format!("host-id={id}\n"));
            }
            text.push_str(&format!("host-key={}\n", hex(&host.key)));
        }
        text
    }

    /// Lee `Awawa-Conexion 2` y tambien `Awawa-Conexion 1` (ignorando su `relay-pin`).
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_FILE_LEN {
            return Err("archivo de conexion demasiado grande".into());
        }
        let text = std::str::from_utf8(bytes)
            .ok()
            .filter(|t| t.is_ascii())
            .ok_or("el archivo de conexion no es texto ASCII")?;
        let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
        let is_v1 = match lines.next() {
            Some(HEADER) => false,
            Some(HEADER_V1) => true,
            _ => {
                return Err(format!(
                    "cabecera invalida: se esperaba \"{HEADER}\" o \"{HEADER_V1}\""
                ));
            }
        };
        let (mut relay, mut id, mut key) = (None, None, None);
        let mut seen_pin = false;
        for line in lines {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (name, value) = line
                .split_once('=')
                .ok_or_else(|| format!("linea sin '=': {}", truncate(line)))?;
            match name {
                "relay" => {
                    if relay.replace(value).is_some() {
                        return Err("clave repetida: relay".into());
                    }
                }
                "relay-pin" if is_v1 => {
                    if seen_pin {
                        return Err("clave repetida: relay-pin".into());
                    }
                    seen_pin = true;
                }
                "host-id" => {
                    if id.replace(value).is_some() {
                        return Err("clave repetida: host-id".into());
                    }
                }
                "host-key" => {
                    if key.replace(value).is_some() {
                        return Err("clave repetida: host-key".into());
                    }
                }
                other => return Err(format!("clave desconocida: {}", truncate(other))),
            }
        }
        let relay_addr = relay.ok_or("falta relay=")?.to_owned();
        let host = match (id, key) {
            (None, None) => None,
            (Some(_), None) => return Err("host-id requiere host-key".into()),
            (id, Some(key)) => {
                let id = id.map(parse_host_id).transpose()?;
                let key = unhex(key).ok_or("host-key no es hexadecimal")?;
                Some(HostIdentity {
                    id,
                    key: validate_host_key(&key)?,
                })
            }
        };
        let info = Self { relay_addr, host };
        info.validate()?;
        Ok(info)
    }
}

/// Lee un archivo con tope de tamano (sin cargar archivos enormes en memoria).
fn read_capped(path: &Path, max: usize, what: &str) -> Result<Vec<u8>, String> {
    let len = std::fs::metadata(path)
        .map_err(|e| format!("{what} {}: {e}", path.display()))?
        .len();
    if len > max as u64 {
        return Err(format!("{what} {}: demasiado grande", path.display()));
    }
    std::fs::read(path).map_err(|e| format!("{what} {}: {e}", path.display()))
}

/// Importa un archivo `.rrs` (version 2 o version 1 heredada).
pub fn load_file(path: &Path) -> Result<ConnectionInfo, String> {
    ConnectionInfo::parse(&read_capped(path, MAX_FILE_LEN, "archivo de conexion")?)
}

/// Importacion manual: direccion del relay y, opcional, la clave del host (32 bytes crudos).
pub fn from_files(relay: &str, host_key: Option<&Path>) -> Result<ConnectionInfo, String> {
    let host = match host_key {
        Some(path) => Some(HostIdentity {
            id: None,
            key: validate_host_key(&read_capped(path, HOST_KEY_LEN, "clave del host")?)?,
        }),
        None => None,
    };
    let info = ConnectionInfo {
        relay_addr: relay.trim().to_owned(),
        host,
    };
    info.validate()?;
    Ok(info)
}

fn truncate(text: &str) -> String {
    text.chars().take(40).collect()
}

/// 32 bytes que sean una clave publica Ed25519 valida.
pub fn validate_host_key(bytes: &[u8]) -> Result<[u8; HOST_KEY_LEN], String> {
    let key: [u8; HOST_KEY_LEN] = bytes.try_into().map_err(|_| {
        format!(
            "la clave del host debe tener {HOST_KEY_LEN} bytes (tiene {})",
            bytes.len()
        )
    })?;
    VerifyingKey::from_bytes(&key)
        .map_err(|_| "la clave del host no es una clave Ed25519 valida")?;
    Ok(key)
}

/// ID persistente del servicio: 9 digitos (100000000..=999999999).
pub fn validate_host_id(id: u32) -> Result<(), String> {
    if (100_000_000..=999_999_999).contains(&id) {
        Ok(())
    } else {
        Err(format!("ID del equipo invalido: {id}"))
    }
}

/// Formatea un ID de 9 digitos como `XXX-XXX-XXX`.
pub fn format_host_id(id: u32) -> String {
    let a = id / 1_000_000;
    let b = (id / 1_000) % 1_000;
    let c = id % 1_000;
    format!("{a:03}-{b:03}-{c:03}")
}

fn parse_host_id(text: &str) -> Result<u32, String> {
    if text.len() != 9 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err("host-id debe tener 9 digitos".into());
    }
    let id = text.parse().map_err(|_| "host-id invalido")?;
    validate_host_id(id)?;
    Ok(id)
}

/// Huella de la clave del host con el mismo formato que `awawa-admin status` y el operador.
pub fn host_key_fingerprint(key: &[u8; HOST_KEY_LEN]) -> String {
    match VerifyingKey::from_bytes(key) {
        Ok(key) => awawa_service::service_identity::key_fingerprint(&key),
        Err(_) => "clave invalida".into(),
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Clave publica Ed25519 valida (punto base).
    pub(crate) fn sample_key() -> [u8; 32] {
        let mut key = [0x66u8; 32];
        key[0] = 0x58;
        key
    }

    fn sample(host: bool) -> ConnectionInfo {
        ConnectionInfo {
            relay_addr: "192.168.1.20:4433".into(),
            host: host.then(|| HostIdentity {
                id: Some(123_456_789),
                key: sample_key(),
            }),
        }
    }

    #[test]
    fn ida_y_vuelta_v2_con_y_sin_host() {
        for host in [false, true] {
            let info = sample(host);
            let text = info.to_text();
            assert!(text.starts_with(HEADER));
            assert!(!text.contains("relay-pin"));
            assert_eq!(ConnectionInfo::parse(text.as_bytes()).unwrap(), info);
            let crlf = text.replace('\n', "\r\n");
            assert_eq!(ConnectionInfo::parse(crlf.as_bytes()).unwrap(), info);
        }
    }

    #[test]
    fn lector_acepta_v1_ignorando_el_pin() {
        let v1 = format!(
            "{HEADER_V1}\n# legado\nrelay=192.168.1.20:4433\nrelay-pin=3001aa\nhost-id=123456789\nhost-key={}\n",
            hex(&sample_key())
        );
        let parsed = ConnectionInfo::parse(v1.as_bytes()).unwrap();
        assert_eq!(parsed, sample(true));

        // En v2 `relay-pin` no es una clave valida.
        let bad_v2 = format!("{HEADER}\nrelay=192.168.1.20:4433\nrelay-pin=3001aa\n");
        assert!(ConnectionInfo::parse(bad_v2.as_bytes()).is_err());
    }

    #[test]
    fn rechaza_archivos_malformados() {
        let good = sample(true).to_text();
        let cases: Vec<(String, &str)> = vec![
            (good.replace(HEADER, "Otro 1"), "cabecera"),
            (format!("{good}relay=1.2.3.4:4433\n"), "repetida"),
            (format!("{good}extra=1\n"), "desconocida"),
            (format!("{good}sin igual\n"), "sin '='"),
            (
                good.replace(&format!("host-key={}\n", hex(&sample_key())), ""),
                "requiere host-key",
            ),
            (
                good.replace("host-id=123456789", "host-id=12345"),
                "9 digitos",
            ),
            (
                good.replace("host-id=123456789", "host-id=012345678"),
                "invalido",
            ),
            (
                good.replace("relay=192.168.1.20:4433", "relay=1.2.3.4"),
                "puerto",
            ),
        ];
        for (text, expected) in cases {
            let err = ConnectionInfo::parse(text.as_bytes()).unwrap_err();
            assert!(err.contains(expected), "{expected}: {err}");
        }
        assert!(ConnectionInfo::parse(&vec![b'a'; MAX_FILE_LEN + 1]).is_err());
        assert!(ConnectionInfo::parse(b"Awawa-Conexion 2\n\xff").is_err());
        assert!(ConnectionInfo::parse(b"").is_err());
    }

    #[test]
    fn importacion_manual_y_formato_id() {
        assert_eq!(format_host_id(123_456_789), "123-456-789");
        let dir = std::env::temp_dir().join(format!("installer-conn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("host-key.bin");
        std::fs::write(&key, sample_key()).unwrap();

        let info = from_files(" 10.0.0.5:4433 ", Some(&key)).unwrap();
        assert_eq!(info.relay_addr, "10.0.0.5:4433");
        assert_eq!(info.host.as_ref().unwrap().id, None);
        assert!(from_files("10.0.0.5:4433", None).unwrap().host.is_none());

        let rrs = dir.join("c.rrs");
        std::fs::write(&rrs, sample(true).to_text()).unwrap();
        assert_eq!(load_file(&rrs).unwrap(), sample(true));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
