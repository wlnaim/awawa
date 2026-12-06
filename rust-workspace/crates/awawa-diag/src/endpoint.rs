//! Formato de `endpoint` y `key` (contrato, seccion 9). Lo comparten `build.rs` (que rechaza en
//! compilacion valores invalidos) y las pruebas del crate.

/// Destino del `POST` ya desarmado para WinHTTP.
#[derive(Debug, PartialEq, Eq)]
pub struct ParsedEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// `https://` + host + `:puerto` opcional + segmentos opcionales + `/v1/events`; hasta 256
/// caracteres; sin usuario, consulta ni fragmento. El puerto, si esta, va de 1 a 65535.
pub fn parse_endpoint(url: &str) -> Option<ParsedEndpoint> {
    if url.len() > 256 || !url.is_ascii() {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    let host_end = rest.find([':', '/']).unwrap_or(rest.len());
    let host = &rest[..host_end];
    let hb = host.as_bytes();
    if hb.is_empty()
        || !hb[0].is_ascii_alphanumeric()
        || !hb[hb.len() - 1].is_ascii_alphanumeric()
        || !hb
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'-')
    {
        return None;
    }
    let mut rest = &rest[host_end..];
    let mut port = 443u16;
    if let Some(after) = rest.strip_prefix(':') {
        let digits = after.find('/').unwrap_or(after.len());
        let text = &after[..digits];
        if text.is_empty() || text.len() > 5 || !text.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        port = text.parse().ok().filter(|p| *p != 0)?;
        rest = &after[digits..];
    }
    let prefix = rest.strip_suffix("/v1/events")?;
    if !prefix.is_empty() {
        let segments = prefix.strip_prefix('/')?;
        for segment in segments.split('/') {
            if segment.is_empty()
                || !segment
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'~' | b'-'))
            {
                return None;
            }
        }
    }
    Some(ParsedEndpoint {
        host: host.to_string(),
        port,
        path: rest.to_string(),
    })
}

/// Clave de ingesta: de 16 a 64 caracteres de `[A-Za-z0-9_-]`.
pub fn valid_key(key: &str) -> bool {
    (16..=64).contains(&key.len())
        && key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}
