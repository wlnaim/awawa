//! Depuracion de privacidad (contrato, seccion 7) y truncado por puntos de codigo (seccion 4.8).
//!
//! `Scrubber::client` aplica los pasos 0 a 8 con el usuario y el equipo actuales; `Scrubber::common`
//! aplica solo los pasos comunes (0 y 2 a 8), los mismos que repite el Worker. `scrub_ascii_name` es
//! la variante sin reservas de memoria que usa el filtro de excepciones para `dll` y `proc`.

/// Marcadores literales (seccion 7.3).
const USER: &str = "<user>";
const HOST: &str = "<host>";
const UNC: &str = "<unc>";
const ACCOUNT: &str = "<account>";
const SID: &str = "<sid>";
const IP: &str = "<ip>";

#[derive(Clone, Default)]
pub(crate) struct Scrubber {
    user: Vec<char>,
    host: Vec<char>,
}

impl Scrubber {
    /// Pasos comunes: sin las reglas de usuario y equipo actuales.
    pub(crate) fn common() -> Self {
        Self::default()
    }

    /// Todos los pasos; un valor vacio desactiva su regla (seccion 7.4). Un usuario `SYSTEM` (ASCII,
    /// sin distinguir mayusculas) tambien la desactiva: no es un dato personal y romperia `System32`.
    pub(crate) fn client(user: &str, host: &str) -> Self {
        let user = if is_system_user(user) { "" } else { user };
        Self {
            user: user.chars().collect(),
            host: host.chars().collect(),
        }
    }

    /// Pasos 0 (si `filename`) a 8. El truncado (paso 9) lo hace quien conoce el limite del campo.
    pub(crate) fn scrub(&self, text: &str, filename: bool) -> String {
        let text = if filename { file_name(text) } else { text };
        let mut v: Vec<char> = text.chars().collect();
        if !self.user.is_empty() || !self.host.is_empty() {
            v = self.identity(&v);
        }
        let v = unc(&v);
        let v = profile(&v);
        let (v, protected) = drive_paths(&v);
        let v = account(&v, &protected);
        let v = sid(&v);
        let v = ipv6(&v);
        ipv4(&v).into_iter().collect()
    }

    /// Paso 1: una sola pasada; si coinciden los dos gana el mas largo y, si empatan, `<host>`.
    fn identity(&self, v: &[char]) -> Vec<char> {
        let mut out = Vec::with_capacity(v.len());
        let mut i = 0;
        while i < v.len() {
            let h = !self.host.is_empty() && starts_ci(v, i, &self.host);
            let u = !self.user.is_empty() && starts_ci(v, i, &self.user);
            let hit = match (h, u) {
                (true, true) if self.user.len() > self.host.len() => Some((USER, self.user.len())),
                (true, _) => Some((HOST, self.host.len())),
                (false, true) => Some((USER, self.user.len())),
                (false, false) => None,
            };
            match hit {
                Some((marker, len)) => {
                    out.extend(marker.chars());
                    i += len;
                }
                None => {
                    out.push(v[i]);
                    i += 1;
                }
            }
        }
        out
    }
}

/// El servicio corre como `SYSTEM`: la regla de usuario del paso 1 no se aplica (seccion 7.4).
fn is_system_user(user: &str) -> bool {
    user.eq_ignore_ascii_case("system")
}

/// Corta a `limit` puntos de codigo (un `char` de Rust nunca parte un par sustituto).
pub(crate) fn truncate(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

/// Paso 0: lo que sigue a la ultima `\` o `/`.
fn file_name(text: &str) -> &str {
    match text.rfind(['\\', '/']) {
        Some(i) => &text[i + 1..],
        None => text,
    }
}

fn eq_ci(a: char, b: char) -> bool {
    a == b || (a.is_ascii() && b.is_ascii() && a.eq_ignore_ascii_case(&b))
}

fn starts_ci(v: &[char], at: usize, pat: &[char]) -> bool {
    v.len() >= at + pat.len()
        && v[at..at + pat.len()]
            .iter()
            .zip(pat)
            .all(|(a, b)| eq_ci(*a, *b))
}

fn starts_with_str(v: &[char], at: usize, pat: &str) -> bool {
    let pat: Vec<char> = pat.chars().collect();
    starts_ci(v, at, &pat)
}

fn is_ws(c: char) -> bool {
    (c as u32) <= 0x20
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Paso 2: rutas UNC.
fn unc(v: &[char]) -> Vec<char> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if v[i] == '\\'
            && v.get(i + 1) == Some(&'\\')
            && (i == 0 || v[i - 1] != '\\')
            && let Some(&first) = v.get(i + 2)
            && !matches!(first, '\\' | '?' | '.' | '"' | '\'' | '|')
            && !is_ws(first)
        {
            let mut end = i + 2;
            while end < v.len() && !(is_ws(v[end]) || matches!(v[end], '"' | '\'' | '|')) {
                end += 1;
            }
            while end > i + 2 && matches!(v[end - 1], '.' | ',' | ';' | ':' | ')' | ']' | '}') {
                end -= 1;
            }
            if end > i + 2 {
                out.extend(UNC.chars());
                i = end;
                continue;
            }
        }
        out.push(v[i]);
        i += 1;
    }
    out
}

fn is_profile_stop(c: char) -> bool {
    matches!(c, '\\' | '/' | '"' | '\'' | '|' | '*' | '?') || (c as u32) < 0x20
}

/// Paso 3: `\Users\<nombre>\` de cualquier perfil.
fn profile(v: &[char]) -> Vec<char> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if starts_with_str(v, i, "\\Users\\") {
            let name = i + 7;
            let mut end = name;
            while end < v.len() && !is_profile_stop(v[end]) {
                end += 1;
            }
            if end > name && v.get(end) == Some(&'\\') {
                out.extend_from_slice(&v[i..name]);
                out.extend(USER.chars());
                // La `\` final queda para el siguiente examen (puede abrir otro `\Users\`).
                i = end;
                continue;
            }
        }
        out.push(v[i]);
        i += 1;
    }
    out
}

const KNOWN_FOLDERS: [&str; 4] = [
    "Program Files (x86)\\",
    "Program Files\\",
    "ProgramData\\",
    "Windows\\",
];

fn is_path_start(v: &[char], i: usize) -> bool {
    v[i].is_ascii_alphabetic()
        && v.get(i + 1) == Some(&':')
        && v.get(i + 2) == Some(&'\\')
        && (i == 0 || !v[i - 1].is_ascii_alphanumeric())
}

fn is_path_stop(c: char) -> bool {
    is_ws(c) || matches!(c, '"' | '\'' | '|' | '*' | '?')
}

/// Paso 4: una ruta conocida se conserva (y queda protegida del paso 5); cualquier otra se reduce
/// al nombre de archivo.
fn drive_paths(v: &[char]) -> (Vec<char>, Vec<bool>) {
    let mut out = Vec::with_capacity(v.len());
    let mut protected = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if is_path_start(v, i) {
            let known = KNOWN_FOLDERS
                .iter()
                .find(|k| starts_with_str(v, i + 3, k))
                .map(|k| k.chars().count());
            let mut end = i + 3 + known.unwrap_or(0);
            while end < v.len() && !is_path_stop(v[end]) && !is_path_start(v, end) {
                end += 1;
            }
            if known.is_some() {
                out.extend_from_slice(&v[i..end]);
                protected.resize(out.len(), true);
            } else {
                let last = (i..end).rev().find(|&k| v[k] == '\\').unwrap_or(i + 2);
                out.extend_from_slice(&v[last + 1..end]);
                protected.resize(out.len(), false);
            }
            i = end;
            continue;
        }
        out.push(v[i]);
        protected.push(false);
        i += 1;
    }
    (out, protected)
}

fn is_account_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '$' | '-')
}

fn marker_at(v: &[char], at: usize) -> bool {
    [HOST, USER].iter().any(|m| {
        let m: Vec<char> = m.chars().collect();
        v.len() >= at + m.len() && v[at..at + m.len()] == m[..]
    })
}

/// Paso 5: `DOMINIO\usuario`.
fn account(v: &[char], protected: &[bool]) -> Vec<char> {
    let mut out = Vec::with_capacity(v.len());
    let mut copied = 0;
    let mut k = 0;
    while k < v.len() {
        if v[k] == '\\'
            && !protected[k]
            && (k == 0 || v[k - 1] != '\\')
            && v.get(k + 1) != Some(&'\\')
            && let Some(left) = left_operand(v, k)
            && let Some(right) = right_operand(v, k)
            && left >= copied
            && (left == 0 || v[left - 1] != '\\')
            && v.get(right) != Some(&'\\')
            && !protected[left..right].iter().any(|p| *p)
        {
            out.extend_from_slice(&v[copied..left]);
            out.extend(ACCOUNT.chars());
            copied = right;
            k = right;
            continue;
        }
        k += 1;
    }
    out.extend_from_slice(&v[copied..]);
    out
}

fn left_operand(v: &[char], bar: usize) -> Option<usize> {
    if bar >= 6 && marker_at(v, bar - 6) {
        return Some(bar - 6);
    }
    let mut s = bar;
    while s > 0 && is_account_char(v[s - 1]) {
        s -= 1;
    }
    (s < bar && v[s..bar].iter().any(|c| c.is_ascii_alphanumeric())).then_some(s)
}

fn right_operand(v: &[char], bar: usize) -> Option<usize> {
    let start = bar + 1;
    if marker_at(v, start) {
        return Some(start + 6);
    }
    let mut e = start;
    while e < v.len() && is_account_char(v[e]) {
        e += 1;
    }
    while e > start && v[e - 1] == '.' {
        e -= 1;
    }
    (e > start && v[start..e].iter().any(|c| c.is_ascii_alphanumeric())).then_some(e)
}

/// Paso 6: SID. Sin retroceso: si tras el tramo mas largo sigue un alfanumerico o `_`, no hay SID.
fn sid(v: &[char]) -> Vec<char> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if let Some(end) = sid_at(v, i) {
            out.extend(SID.chars());
            i = end;
            continue;
        }
        out.push(v[i]);
        i += 1;
    }
    out
}

fn sid_at(v: &[char], i: usize) -> Option<usize> {
    if !(matches!(v[i], 'S' | 's')
        && v.get(i + 1) == Some(&'-')
        && v.get(i + 2) == Some(&'1')
        && v.get(i + 3) == Some(&'-')
        && (i == 0 || !is_word(v[i - 1])))
    {
        return None;
    }
    let mut j = i + 4;
    let mut groups = 0;
    loop {
        let start = j;
        while j < v.len() && v[j].is_ascii_digit() {
            j += 1;
        }
        if j == start {
            break;
        }
        groups += 1;
        if v.get(j) != Some(&'-') || !v.get(j + 1).is_some_and(char::is_ascii_digit) {
            break;
        }
        j += 1;
    }
    (groups > 0 && !v.get(j).is_some_and(|c| is_word(*c))).then_some(j)
}

fn is_v6_char(c: char) -> bool {
    c.is_ascii_hexdigit() || c == ':' || c == '.'
}

/// Paso 7: IPv6 (con zona opcional).
fn ipv6(v: &[char]) -> Vec<char> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if !is_v6_char(v[i]) {
            out.push(v[i]);
            i += 1;
            continue;
        }
        let run_end = (i..v.len()).find(|&k| !is_v6_char(v[k])).unwrap_or(v.len());
        let mut s = i;
        while s < run_end && v[s] == '.' {
            s += 1;
        }
        let mut e = run_end;
        while e > s && v[e - 1] == '.' {
            e -= 1;
        }
        let mut replaced = false;
        if let Some((a, b)) = ipv6_candidate(v, s, e) {
            let before_ok = a == 0 || !is_word(v[a - 1]);
            let after_ok = !v.get(b).is_some_and(|c| is_word(*c));
            if before_ok && after_ok {
                let mut zone_end = b;
                if v.get(b) == Some(&'%') {
                    let mut k = b + 1;
                    while k < v.len() && (is_word(v[k]) || v[k] == '-') {
                        k += 1;
                    }
                    if k > b + 1 {
                        zone_end = k;
                    }
                }
                out.extend_from_slice(&v[i..a]);
                out.extend(IP.chars());
                if zone_end > b {
                    i = zone_end;
                } else {
                    out.extend_from_slice(&v[b..run_end]);
                    i = run_end;
                }
                replaced = true;
            }
        }
        if !replaced {
            out.extend_from_slice(&v[i..run_end]);
            i = run_end;
        }
    }
    out
}

/// Primera variante valida del tramo: tal cual, sin `:` inicial solitario, sin `:` final
/// solitario, sin ambos.
fn ipv6_candidate(v: &[char], s: usize, e: usize) -> Option<(usize, usize)> {
    if e <= s {
        return None;
    }
    let lead = v[s] == ':' && v.get(s + 1) != Some(&':');
    let trail = v[e - 1] == ':' && (e < s + 2 || v[e - 2] != ':');
    let mut options = vec![(s, e)];
    if lead {
        options.push((s + 1, e));
    }
    if trail {
        options.push((s, e - 1));
    }
    if lead && trail {
        options.push((s + 1, e - 1));
    }
    options
        .into_iter()
        .find(|&(a, b)| a < b && valid_ipv6(&v[a..b].iter().collect::<String>()))
}

fn valid_ipv6(s: &str) -> bool {
    if !s.bytes().any(|c| c.is_ascii_hexdigit()) || s.contains(":::") {
        return false;
    }
    let parts: Vec<&str> = s.split("::").collect();
    match parts.as_slice() {
        [all] => ipv6_groups(all, true) == Some(8),
        [left, right] => {
            let l = if left.is_empty() {
                Some(0)
            } else {
                ipv6_groups(left, false)
            };
            let r = if right.is_empty() {
                Some(0)
            } else {
                ipv6_groups(right, true)
            };
            matches!((l, r), (Some(l), Some(r)) if l + r <= 7)
        }
        _ => false,
    }
}

/// Grupos explicitos (una IPv4 final cuenta 2), o `None` si alguno no es valido.
fn ipv6_groups(p: &str, ipv4_last: bool) -> Option<usize> {
    let groups: Vec<&str> = p.split(':').collect();
    let mut n = 0;
    for (idx, g) in groups.iter().enumerate() {
        if g.contains('.') {
            if ipv4_last && idx == groups.len() - 1 && is_ipv4(g) {
                n += 2;
            } else {
                return None;
            }
        } else if (1..=4).contains(&g.len()) && g.bytes().all(|c| c.is_ascii_hexdigit()) {
            n += 1;
        } else {
            return None;
        }
    }
    Some(n)
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            (1..=3).contains(&p.len())
                && p.bytes().all(|c| c.is_ascii_digit())
                && p.parse::<u32>().is_ok_and(|n| n <= 255)
        })
}

/// Paso 8: series `d(.d)*` de exactamente cuatro partes de 1 a 3 digitos y valor hasta 255.
fn ipv4(v: &[char]) -> Vec<char> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if !v[i].is_ascii_digit() {
            out.push(v[i]);
            i += 1;
            continue;
        }
        let start = i;
        let mut parts = 1;
        let mut ok = true;
        let mut part_start = i;
        loop {
            while i < v.len() && v[i].is_ascii_digit() {
                i += 1;
            }
            ok &= octet(&v[part_start..i]);
            if v.get(i) == Some(&'.') && v.get(i + 1).is_some_and(char::is_ascii_digit) {
                i += 1;
                part_start = i;
                parts += 1;
            } else {
                break;
            }
        }
        if ok && parts == 4 {
            out.extend(IP.chars());
        } else {
            out.extend_from_slice(&v[start..i]);
        }
    }
    out
}

fn octet(d: &[char]) -> bool {
    (1..=3).contains(&d.len())
        && d.iter()
            .fold(0u32, |n, c| n * 10 + (*c as u32 - '0' as u32))
            <= 255
}

// ---- Variante sin reservas de memoria para el filtro de excepciones ----

/// Usuario y equipo actuales en ASCII, para el filtro. Un valor no ASCII o de mas de 64 caracteres
/// nunca coincide con un nombre de 64 caracteres ASCII: su regla queda desactivada.
pub(crate) struct AsciiIdent {
    user: [u8; 64],
    user_len: usize,
    host: [u8; 64],
    host_len: usize,
}

impl AsciiIdent {
    pub(crate) fn new(user: &str, host: &str) -> Self {
        fn fill(s: &str) -> ([u8; 64], usize) {
            let mut buf = [0u8; 64];
            if !s.is_ascii() || s.len() > 64 {
                return (buf, 0);
            }
            buf[..s.len()].copy_from_slice(s.as_bytes());
            (buf, s.len())
        }
        let (user, user_len) = fill(if is_system_user(user) { "" } else { user });
        let (host, host_len) = fill(host);
        Self {
            user,
            user_len,
            host,
            host_len,
        }
    }
}

/// Caracteres que el filtro copia de `dll` y `proc`; los demas se omiten.
pub(crate) fn is_safe_name_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-')
}

/// Entrada maxima de `scrub_ascii_name`: se depura antes de truncar a 64, con margen para que un
/// patron no quede partido en el corte.
pub(crate) const ASCII_INPUT: usize = 128;
/// Tope de la salida intermedia: cada caracter de entrada puede volverse `<user>` (6).
const ASCII_WORK: usize = ASCII_INPUT * 6;

/// Memoria de trabajo de `scrub_ascii_name`, reservada de antemano (el filtro usa una estatica).
pub(crate) struct AsciiWork {
    a: [u8; ASCII_WORK],
    b: [u8; ASCII_WORK],
}

impl AsciiWork {
    pub(crate) const fn new() -> Self {
        Self {
            a: [0; ASCII_WORK],
            b: [0; ASCII_WORK],
        }
    }
}

/// Depura un nombre ASCII de `[A-Za-z0-9._-]` (se usan sus primeros `ASCII_INPUT` caracteres) sin
/// reservar memoria y devuelve la longitud escrita en `out`, ya truncada a 64. Con ese juego de
/// caracteres solo pueden aplicar los pasos 1, 6 y 8: el resto exige `\`, `/`, `:` o espacios.
pub(crate) fn scrub_ascii_name(
    input: &[u8],
    ident: &AsciiIdent,
    work: &mut AsciiWork,
    out: &mut [u8; 64],
) -> usize {
    let AsciiWork { a, b } = work;
    let input = &input[..input.len().min(ASCII_INPUT)];
    // Paso 1.
    let mut n = 0;
    let mut i = 0;
    while i < input.len() {
        let h = ident.host_len > 0 && ascii_starts_ci(input, i, &ident.host[..ident.host_len]);
        let u = ident.user_len > 0 && ascii_starts_ci(input, i, &ident.user[..ident.user_len]);
        let hit: Option<(&[u8], usize)> = match (h, u) {
            (true, true) if ident.user_len > ident.host_len => Some((b"<user>", ident.user_len)),
            (true, _) => Some((b"<host>", ident.host_len)),
            (false, true) => Some((b"<user>", ident.user_len)),
            (false, false) => None,
        };
        match hit {
            Some((marker, len)) => {
                a[n..n + 6].copy_from_slice(marker);
                n += 6;
                i += len;
            }
            None => {
                a[n] = input[i];
                n += 1;
                i += 1;
            }
        }
    }
    // Paso 6 (nunca alarga: `<sid>` mide 5 y el SID mas corto, `S-1-0`, tambien).
    let mut m = 0;
    let mut i = 0;
    while i < n {
        if let Some(end) = ascii_sid_at(&a[..n], i) {
            b[m..m + 5].copy_from_slice(b"<sid>");
            m += 5;
            i = end;
        } else {
            b[m] = a[i];
            m += 1;
            i += 1;
        }
    }
    // Paso 8 (nunca alarga: `<ip>` mide 4 y la IPv4 mas corta 7).
    let mut k = 0;
    let mut i = 0;
    while i < m {
        if !b[i].is_ascii_digit() {
            a[k] = b[i];
            k += 1;
            i += 1;
            continue;
        }
        let start = i;
        let (mut parts, mut ok, mut part_start) = (1, true, i);
        loop {
            while i < m && b[i].is_ascii_digit() {
                i += 1;
            }
            ok &= ascii_octet(&b[part_start..i]);
            if i + 1 < m && b[i] == b'.' && b[i + 1].is_ascii_digit() {
                i += 1;
                part_start = i;
                parts += 1;
            } else {
                break;
            }
        }
        if ok && parts == 4 {
            a[k..k + 4].copy_from_slice(b"<ip>");
            k += 4;
        } else {
            a[k..k + (i - start)].copy_from_slice(&b[start..i]);
            k += i - start;
        }
    }
    // Paso 9: ASCII, un byte por punto de codigo.
    let len = k.min(64);
    out[..len].copy_from_slice(&a[..len]);
    len
}

fn ascii_starts_ci(v: &[u8], at: usize, pat: &[u8]) -> bool {
    v.len() >= at + pat.len() && v[at..at + pat.len()].eq_ignore_ascii_case(pat)
}

fn ascii_sid_at(v: &[u8], i: usize) -> Option<usize> {
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    if !(matches!(v[i], b'S' | b's')
        && v.get(i + 1) == Some(&b'-')
        && v.get(i + 2) == Some(&b'1')
        && v.get(i + 3) == Some(&b'-')
        && (i == 0 || !word(v[i - 1])))
    {
        return None;
    }
    let mut j = i + 4;
    let mut groups = 0;
    loop {
        let start = j;
        while j < v.len() && v[j].is_ascii_digit() {
            j += 1;
        }
        if j == start {
            break;
        }
        groups += 1;
        if v.get(j) != Some(&b'-') || !v.get(j + 1).is_some_and(u8::is_ascii_digit) {
            break;
        }
        j += 1;
    }
    (groups > 0 && !v.get(j).is_some_and(|c| word(*c))).then_some(j)
}

fn ascii_octet(d: &[u8]) -> bool {
    (1..=3).contains(&d.len()) && d.iter().fold(0u32, |n, c| n * 10 + u32::from(c - b'0')) <= 255
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{self, Value};

    fn contract_file(name: &str) -> String {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../diag-collector/contract/"
        );
        std::fs::read_to_string(format!("{path}{name}")).expect("leer archivo del contrato")
    }

    fn field<'a>(obj: &'a Value, key: &str) -> Option<&'a str> {
        let Value::Obj(m) = obj else { return None };
        m.iter().find(|(k, _)| k == key).and_then(|(_, v)| match v {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        })
    }

    #[test]
    fn vectores_de_depuracion_del_contrato() {
        let Some(Value::Arr(vectors)) = json::parse(&contract_file("scrub-vectors.json")) else {
            panic!("scrub-vectors.json no es un arreglo JSON");
        };
        assert!(vectors.len() > 100);
        let default_client = Scrubber::client("alice", "DESKTOP-EXAMPLE");
        let common = Scrubber::common();
        for v in &vectors {
            let name = field(v, "name").unwrap();
            let input = field(v, "input").unwrap();
            let expected = field(v, "expected").unwrap();
            let filename = field(v, "field") == Some("filename");
            match field(v, "scope").unwrap() {
                "client" => {
                    let sc = Scrubber::client(
                        field(v, "env_user").unwrap(),
                        field(v, "env_host").unwrap(),
                    );
                    assert_eq!(sc.scrub(input, filename), expected, "vector {name}");
                }
                "all" => {
                    assert_eq!(
                        common.scrub(input, filename),
                        expected,
                        "vector {name} (comun)"
                    );
                    assert_eq!(
                        default_client.scrub(input, filename),
                        expected,
                        "vector {name} (cliente)"
                    );
                    if name != "filename_field_trailing_separator_gives_empty" {
                        assert_eq!(
                            common.scrub(expected, filename),
                            expected,
                            "punto fijo {name}"
                        );
                    }
                }
                other => panic!("scope desconocido {other}"),
            }
        }
    }

    #[test]
    fn vectores_de_truncado_del_contrato() {
        let Some(Value::Arr(vectors)) = json::parse(&contract_file("truncate-vectors.json")) else {
            panic!("truncate-vectors.json no es un arreglo JSON");
        };
        for v in &vectors {
            let Value::Obj(m) = v else { panic!() };
            let limit = m.iter().find_map(|(k, v)| match (k.as_str(), v) {
                ("limit", Value::Int(n)) => Some(*n as usize),
                _ => None,
            });
            let (input, expected) = (field(v, "input").unwrap(), field(v, "expected").unwrap());
            assert_eq!(
                truncate(input, limit.unwrap()),
                expected,
                "{}",
                field(v, "name").unwrap()
            );
        }
    }

    #[test]
    fn variante_ascii_igual_a_la_completa() {
        let cases = [
            "dxgi.dll",
            "CreateWindowExW",
            "alice.dll",
            "ALICE-x",
            "xDESKTOP-EXAMPLEy",
            "bob",
            "bobby",
            "S-1-5-18.dll",
            "S-1-5-21x",
            "s-1-5-21-1-2-3",
            "AS-1-5-18",
            "sym_192.0.2.1",
            "1.2.3.4.5",
            "1.2.3.4.dll",
            "256.1.1.1",
            "192.000.002.010",
            "10.0.26100.1",
            "a1.2.3.4b",
            "S-1-",
            "_S-1-5",
            "S-1-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16-17",
            "S-1-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16-17x",
            "System32.dll",
            "system",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxalice.dll",
        ];
        for (user, host) in [
            ("alice", "DESKTOP-EXAMPLE"),
            ("bob", "bobby"),
            ("a", ""),
            ("", ""),
            ("SYSTEM", "DESKTOP-EXAMPLE"),
        ] {
            let full = Scrubber::client(user, host);
            let ident = AsciiIdent::new(user, host);
            let mut work = AsciiWork::new();
            for case in cases {
                let input = &case.as_bytes()[..case.len().min(ASCII_INPUT)];
                let mut out = [0u8; 64];
                let n = scrub_ascii_name(case.as_bytes(), &ident, &mut work, &mut out);
                let expected = truncate(&full.scrub(std::str::from_utf8(input).unwrap(), true), 64);
                assert_eq!(
                    std::str::from_utf8(&out[..n]).unwrap(),
                    expected,
                    "{case} con {user}/{host}"
                );
            }
        }
    }

    #[test]
    fn rutas_del_propio_crate_en_ubicaciones_de_panico() {
        let sc = Scrubber::client("alice", "DESKTOP-EXAMPLE");
        assert_eq!(
            sc.scrub("crates\\awawa-installer\\src\\main.rs:412:13", false),
            "crates\\awawa-installer\\src\\main.rs:412:13"
        );
        assert_eq!(
            sc.scrub(
                "C:\\Users\\alice\\.cargo\\registry\\src\\index\\x-1.0\\src\\lib.rs:7",
                false
            ),
            "lib.rs:7"
        );
    }
}
