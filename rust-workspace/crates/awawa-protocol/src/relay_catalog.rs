//! Catalogo de relays publicos activos de Awawa.
//!
//! Formato ASCII por lineas (`\n` o `\r\n`), sin secretos:
//!
//! ```text
//! Awawa-Relays 1
//! # comentario opcional
//! revision=1
//!
//! [relay]
//! id=A1
//! name=Awawa Publico
//! region=us-east1
//! addr=35.211.161.155:4433
//! pin=3082...          (DER en hexadecimal; puede repetirse para rotacion con solape)
//! pin-sha256=...       (SHA-256 en hex del primer pin, verificado al cargar)
//! active=1
//! default=1
//! ```
//!
//! Tambien define [`parse_routed_session_id`], que acepta tanto IDs clasicos (`123-456-789`) como
//! IDs prefijados por relay (`A1/123-456-789`), manteniendo el protocolo interno en 9 digitos.

use std::collections::HashSet;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use crate::credentials::SessionId;

/// Cabecera exacta del formato v1.
pub const CATALOG_HEADER: &str = "Awawa-Relays 1";
/// Tope de tamano del archivo de catalogo.
pub const MAX_CATALOG_LEN: usize = 256 * 1024;
/// Tope de tamano de cada certificado DER fijado.
pub const MAX_PIN_LEN: usize = 64 * 1024;
/// Longitud maxima del identificador corto de relay (`id`).
pub const MAX_RELAY_ID_LEN: usize = 16;

/// Texto del catalogo semilla embebido en tiempo de compilacion.
pub const EMBEDDED_CATALOG_TEXT: &str = include_str!("../../../../relays/catalog.txt");

/// Entrada de un relay en el catalogo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEntry {
    pub id: String,
    pub name: String,
    pub region: Option<String>,
    pub addr: String,
    pub pins_der: Vec<Vec<u8>>,
    pub active: bool,
    pub is_default: bool,
}

impl RelayEntry {
    /// Certificado DER principal (el primero listado).
    pub fn primary_pin(&self) -> &[u8] {
        &self.pins_der[0]
    }

    /// Etiqueta legible para mostrar en la interfaz (por ejemplo `Awawa Publico (us-east1)`).
    pub fn display_label(&self) -> String {
        match &self.region {
            Some(region) if !region.is_empty() => format!("{} ({region})", self.name),
            _ => self.name.clone(),
        }
    }

    /// Huella SHA-256 del pin principal agrupada de 4 en 4 caracteres hex.
    pub fn pin_fingerprint(&self) -> String {
        format_sha256_grouped(self.primary_pin())
    }
}

/// Catalogo validado de relays publicos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayCatalog {
    pub revision: u64,
    pub relays: Vec<RelayEntry>,
}

impl RelayCatalog {
    /// Parsea y valida estrictamente un catalogo ASCII `Awawa-Relays 1`.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > MAX_CATALOG_LEN {
            return Err("catalogo de relays demasiado grande".into());
        }
        if !text.is_ascii() {
            return Err("el catalogo de relays debe ser texto ASCII".into());
        }
        let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
        if lines.next() != Some(CATALOG_HEADER) {
            return Err(format!(
                "cabecera invalida: se esperaba \"{CATALOG_HEADER}\""
            ));
        }

        let mut revision: Option<u64> = None;
        let mut relays: Vec<RelayEntry> = Vec::new();
        let mut current: Option<RawRelay> = None;
        let mut seen_ids: HashSet<String> = HashSet::new();

        for (idx, raw_line) in lines.enumerate() {
            let line_no = idx + 2;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "[relay]" {
                if let Some(raw) = current.take() {
                    let entry = raw.finish()?;
                    let key = entry.id.to_ascii_uppercase();
                    if !seen_ids.insert(key) {
                        return Err(format!("id de relay duplicado: {}", entry.id));
                    }
                    relays.push(entry);
                }
                current = Some(RawRelay::default());
                continue;
            }
            let (name, value) = line
                .split_once('=')
                .ok_or_else(|| format!("linea {line_no}: falta '='"))?;
            let name = name.trim();
            let value = value.trim();

            if let Some(raw) = current.as_mut() {
                match name {
                    "id" => set_once(&mut raw.id, value, "id", line_no)?,
                    "name" => set_once(&mut raw.name, value, "name", line_no)?,
                    "region" => set_once(&mut raw.region, value, "region", line_no)?,
                    "addr" => set_once(&mut raw.addr, value, "addr", line_no)?,
                    "pin" => raw.pins_hex.push(value.to_owned()),
                    "pin-sha256" => set_once(&mut raw.pin_sha256, value, "pin-sha256", line_no)?,
                    "active" => set_once(&mut raw.active, value, "active", line_no)?,
                    "default" => set_once(&mut raw.is_default, value, "default", line_no)?,
                    other => {
                        return Err(format!(
                            "linea {line_no}: clave desconocida en [relay]: {other}"
                        ));
                    }
                }
            } else {
                match name {
                    "revision" => {
                        if revision.is_some() {
                            return Err(format!("linea {line_no}: revision repetida"));
                        }
                        let parsed: u64 = value
                            .parse()
                            .map_err(|_| format!("linea {line_no}: revision invalida"))?;
                        if parsed == 0 {
                            return Err(format!("linea {line_no}: revision debe ser >= 1"));
                        }
                        revision = Some(parsed);
                    }
                    other => {
                        return Err(format!(
                            "linea {line_no}: clave global desconocida: {other}"
                        ));
                    }
                }
            }
        }

        if let Some(raw) = current.take() {
            let entry = raw.finish()?;
            let key = entry.id.to_ascii_uppercase();
            if !seen_ids.insert(key) {
                return Err(format!("id de relay duplicado: {}", entry.id));
            }
            relays.push(entry);
        }

        let revision = revision.ok_or("falta revision= en el catalogo")?;
        if relays.is_empty() {
            return Err("el catalogo no contiene ningun bloque [relay]".into());
        }
        let active_count = relays.iter().filter(|r| r.active).count();
        if active_count == 0 {
            return Err("el catalogo debe tener al menos un relay activo".into());
        }
        let default_count = relays.iter().filter(|r| r.is_default).count();
        if default_count != 1 {
            return Err(format!(
                "el catalogo debe tener exactamente un relay con default=1 (hay {default_count})"
            ));
        }
        if !relays.iter().any(|r| r.is_default && r.active) {
            return Err("el relay marcado con default=1 debe tener active=1".into());
        }

        Ok(Self { revision, relays })
    }

    /// Relays actualmente activos (`active=1`).
    pub fn active_relays(&self) -> Vec<&RelayEntry> {
        self.relays.iter().filter(|r| r.active).collect()
    }

    /// Relay por defecto (garantizado activo por [`RelayCatalog::parse`]).
    pub fn default_relay(&self) -> &RelayEntry {
        self.relays
            .iter()
            .find(|r| r.is_default)
            .expect("catalogo validado siempre tiene default=1")
    }

    /// Busca un relay por su identificador (sin distinguir mayusculas/minusculas).
    pub fn find(&self, id: &str) -> Option<&RelayEntry> {
        let needle = id.trim();
        self.relays
            .iter()
            .find(|r| r.id.eq_ignore_ascii_case(needle))
    }
}

/// Devuelve el catalogo semilla embebido en el binario (validado una sola vez).
pub fn embedded_catalog() -> &'static RelayCatalog {
    static INSTANCE: OnceLock<RelayCatalog> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        RelayCatalog::parse(EMBEDDED_CATALOG_TEXT)
            .expect("relays/catalog.txt embebido debe ser valido")
    })
}

/// Resultado de parsear un ID escrito por el operador (`123-456-789` o `A1/123-456-789`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedSessionId {
    /// Prefijo de relay normalizado a mayusculas si se incluyo (`A1`), o `None` si es un ID clasico.
    pub relay_id: Option<String>,
    /// Identificador numerico de 9 digitos que viaja en el protocolo.
    pub session_id: SessionId,
}

/// Acepta tanto `123-456-789` como `A1/123-456-789` (con espacios o guiones en los digitos).
pub fn parse_routed_session_id(raw: &str) -> Result<RoutedSessionId, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("ID de sesion vacio".into());
    }
    let (relay_id, digits_part) = match trimmed.split_once('/') {
        Some((prefix, rest)) => {
            let prefix = prefix.trim();
            validate_relay_id(prefix)?;
            (Some(prefix.to_ascii_uppercase()), rest.trim())
        }
        None => (None, trimmed),
    };
    if digits_part.is_empty()
        || !digits_part
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c.is_ascii_whitespace())
    {
        return Err("el ID debe tener 9 digitos (XXX-XXX-XXX o ID/XXX-XXX-XXX)".into());
    }
    let session_id = SessionId::parse(digits_part)
        .map_err(|_| "el ID debe tener 9 digitos (XXX-XXX-XXX o ID/XXX-XXX-XXX)".to_string())?;
    Ok(RoutedSessionId {
        relay_id,
        session_id,
    })
}

#[derive(Default)]
struct RawRelay {
    id: Option<String>,
    name: Option<String>,
    region: Option<String>,
    addr: Option<String>,
    pins_hex: Vec<String>,
    pin_sha256: Option<String>,
    active: Option<String>,
    is_default: Option<String>,
}

impl RawRelay {
    fn finish(self) -> Result<RelayEntry, String> {
        let id = self.id.ok_or("bloque [relay] sin id=")?;
        validate_relay_id(&id)?;
        let name = self
            .name
            .filter(|n| !n.is_empty())
            .ok_or_else(|| format!("relay {id}: falta name="))?;
        let region = self.region.filter(|r| !r.is_empty());
        let addr = self
            .addr
            .ok_or_else(|| format!("relay {id}: falta addr="))?;
        validate_relay_addr(&addr)?;
        if self.pins_hex.is_empty() {
            return Err(format!("relay {id}: falta al menos un pin="));
        }
        let mut pins_der = Vec::with_capacity(self.pins_hex.len());
        for hex in &self.pins_hex {
            let der = unhex(hex).ok_or_else(|| format!("relay {id}: pin no es hexadecimal"))?;
            validate_der_cert(&der).map_err(|e| format!("relay {id}: {e}"))?;
            pins_der.push(der);
        }
        let expected_sha = self
            .pin_sha256
            .ok_or_else(|| format!("relay {id}: falta pin-sha256="))?;
        let actual_sha = sha256_hex(&pins_der[0]);
        if !expected_sha.eq_ignore_ascii_case(&actual_sha) {
            return Err(format!(
                "relay {id}: pin-sha256 ({expected_sha}) no coincide con el pin ({actual_sha})"
            ));
        }
        let active = parse_bool_flag(self.active.as_deref().unwrap_or("1"), "active", &id)?;
        let is_default =
            parse_bool_flag(self.is_default.as_deref().unwrap_or("0"), "default", &id)?;
        Ok(RelayEntry {
            id,
            name,
            region,
            addr,
            pins_der,
            active,
            is_default,
        })
    }
}

fn set_once(
    slot: &mut Option<String>,
    value: &str,
    field: &str,
    line_no: usize,
) -> Result<(), String> {
    if slot.replace(value.to_owned()).is_some() {
        return Err(format!("linea {line_no}: clave repetida: {field}"));
    }
    Ok(())
}

fn parse_bool_flag(raw: &str, field: &str, relay_id: &str) -> Result<bool, String> {
    match raw {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        other => Err(format!(
            "relay {relay_id}: valor invalido para {field}: {other} (use 0 o 1)"
        )),
    }
}

/// Comprueba que el identificador de relay sea corto y seguro (`[A-Za-z0-9_-]`, 1..=16).
pub fn validate_relay_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_RELAY_ID_LEN {
        return Err(format!("id de relay invalido: {id}"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("id de relay con caracteres no permitidos: {id}"));
    }
    Ok(())
}

/// Valida forma `host:puerto` (puerto 1..=65535, sin espacios ni control).
fn validate_relay_addr(addr: &str) -> Result<(), String> {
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

/// Valida que los bytes tengan cabecera ASN.1 DER SEQUENCE coherente con su longitud total.
fn validate_der_cert(bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() || bytes.len() > MAX_PIN_LEN {
        return Err("pin vacio o demasiado grande".into());
    }
    if bytes.len() < 4 || bytes[0] != 0x30 {
        return Err("el pin no tiene cabecera DER SEQUENCE (0x30)".into());
    }
    let (header_len, body_len) = match bytes[1] {
        len if len < 0x80 => (2usize, len as usize),
        0x81 if bytes.len() >= 3 => (3usize, bytes[2] as usize),
        0x82 if bytes.len() >= 4 => (4usize, u16::from_be_bytes([bytes[2], bytes[3]]) as usize),
        _ => return Err("longitud DER del pin invalida".into()),
    };
    if header_len.checked_add(body_len) != Some(bytes.len()) {
        return Err("el tamano del pin DER no coincide con su cabecera".into());
    }
    Ok(())
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let (chunks, rem) = s.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for [hi, lo] in chunks {
        let hi = hex_nibble(*hi)?;
        let lo = hex_nibble(*lo)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn format_sha256_grouped(bytes: &[u8]) -> String {
    let hex = sha256_hex(bytes);
    let mut out = String::with_capacity(hex.len() + 15);
    for (i, ch) in hex.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_der() -> Vec<u8> {
        vec![0x30, 0x04, 0x01, 0x02, 0x03, 0x04]
    }

    fn hex_of(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn catalogo_embebido_es_valido_y_contiene_a1() {
        let cat = embedded_catalog();
        assert!(cat.revision >= 1);
        let a1 = cat.default_relay();
        assert_eq!(a1.id, "A1");
        assert_eq!(a1.addr, "35.211.161.155:4433");
        assert_eq!(a1.region.as_deref(), Some("us-east1"));
        assert!(a1.active);
        assert_eq!(
            sha256_hex(a1.primary_pin()),
            "1fbd3158d93734f3fa5b612c433ca014c7a602f77ae972971dee9ffe64344a09"
        );
        assert_eq!(cat.find("a1"), Some(a1));
        assert_eq!(cat.active_relays().len(), 1);
    }

    #[test]
    fn soporta_multiples_pines_y_varios_relays() {
        let der1 = sample_der();
        let der2 = vec![0x30, 0x03, 0xaa, 0xbb, 0xcc];
        let text = format!(
            "Awawa-Relays 1\nrevision=2\n\n[relay]\nid=A1\nname=Primario\nregion=us-east1\naddr=1.2.3.4:4433\npin={}\npin={}\npin-sha256={}\nactive=1\ndefault=1\n\n[relay]\nid=A2\nname=Respaldo\naddr=5.6.7.8:4433\npin={}\npin-sha256={}\nactive=0\ndefault=0\n",
            hex_of(&der1),
            hex_of(&der2),
            sha256_hex(&der1),
            hex_of(&der2),
            sha256_hex(&der2)
        );
        let cat = RelayCatalog::parse(&text).unwrap();
        assert_eq!(cat.revision, 2);
        assert_eq!(cat.relays.len(), 2);
        assert_eq!(cat.active_relays().len(), 1);
        assert_eq!(cat.default_relay().pins_der.len(), 2);
        assert_eq!(cat.default_relay().display_label(), "Primario (us-east1)");
        assert_eq!(cat.find("A2").unwrap().display_label(), "Respaldo");
    }

    #[test]
    fn rechaza_sha256_incorrecto_o_sin_default_activo() {
        let der = sample_der();
        let bad_sha = format!(
            "Awawa-Relays 1\nrevision=1\n[relay]\nid=A1\nname=X\naddr=1.2.3.4:4433\npin={}\npin-sha256=0000000000000000000000000000000000000000000000000000000000000000\nactive=1\ndefault=1\n",
            hex_of(&der)
        );
        assert!(
            RelayCatalog::parse(&bad_sha)
                .unwrap_err()
                .contains("pin-sha256")
        );

        let inactive_default = format!(
            "Awawa-Relays 1\nrevision=1\n[relay]\nid=A1\nname=X\naddr=1.2.3.4:4433\npin={}\npin-sha256={}\nactive=0\ndefault=1\n",
            hex_of(&der),
            sha256_hex(&der)
        );
        assert!(RelayCatalog::parse(&inactive_default).is_err());
    }

    #[test]
    fn parsea_id_con_y_sin_prefijo_de_relay() {
        let plain = parse_routed_session_id("123-456-789").unwrap();
        assert_eq!(plain.relay_id, None);
        assert_eq!(plain.session_id.formatted(), "123-456-789");

        let routed = parse_routed_session_id("a1 / 987 654 321").unwrap();
        assert_eq!(routed.relay_id.as_deref(), Some("A1"));
        assert_eq!(routed.session_id.formatted(), "987-654-321");

        assert!(parse_routed_session_id("").is_err());
        assert!(parse_routed_session_id("/123-456-789").is_err());
        assert!(parse_routed_session_id("A1/12345").is_err());
        assert!(parse_routed_session_id("A1/123/456-789").is_err());
    }
}
