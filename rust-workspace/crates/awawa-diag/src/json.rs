//! JSON minimo del contrato: analizador estricto (RFC 8259) y codificador canonico (contrato,
//! seccion 4). Sin dependencias: la lista cerrada de crates no tiene `serde_json`.

use std::fmt::Write as _;

/// Mayor entero que el contrato admite (2^53 - 1).
pub(crate) const MAX_SAFE: u64 = 9_007_199_254_740_991;
/// Profundidad maxima de anidamiento; el contrato usa 4. Evita agotar la pila con un rastro hostil.
const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    /// Entero decimal sin signo de 0 a 2^53 - 1, sin fraccion ni exponente.
    Int(u64),
    /// Numero JSON valido que no es un entero del contrato (negativo, fraccion, exponente o mayor
    /// que 2^53 - 1): siempre invalido para el contrato.
    OtherNumber,
    Str(String),
    Arr(Vec<Value>),
    /// Claves en el orden en que aparecen (se conservan las repetidas).
    Obj(Vec<(String, Value)>),
}

impl Value {
    pub(crate) fn str(s: &str) -> Self {
        Value::Str(s.to_string())
    }

    pub(crate) fn obj(members: Vec<(&str, Value)>) -> Self {
        Value::Obj(
            members
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }
}

/// Un unico valor JSON, con espacio en blanco JSON permitido alrededor.
pub(crate) fn parse(text: &str) -> Option<Value> {
    let mut p = Parser {
        b: text.as_bytes(),
        i: 0,
    };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    (p.i == p.b.len()).then_some(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> bool {
        let hit = self.peek() == Some(c);
        if hit {
            self.i += 1;
        }
        hit
    }

    fn literal(&mut self, word: &[u8], v: Value) -> Option<Value> {
        if self.b[self.i..].starts_with(word) {
            self.i += word.len();
            Some(v)
        } else {
            None
        }
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        match self.peek()? {
            b'{' => {
                self.i += 1;
                let mut members = Vec::new();
                self.ws();
                if self.eat(b'}') {
                    return Some(Value::Obj(members));
                }
                loop {
                    self.ws();
                    if self.peek() != Some(b'"') {
                        return None;
                    }
                    let key = self.string()?;
                    self.ws();
                    if !self.eat(b':') {
                        return None;
                    }
                    self.ws();
                    let v = self.value(depth + 1)?;
                    members.push((key, v));
                    self.ws();
                    if self.eat(b',') {
                        continue;
                    }
                    return self.eat(b'}').then_some(Value::Obj(members));
                }
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.eat(b']') {
                    return Some(Value::Arr(items));
                }
                loop {
                    self.ws();
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    if self.eat(b',') {
                        continue;
                    }
                    return self.eat(b']').then_some(Value::Arr(items));
                }
            }
            b'"' => self.string().map(Value::Str),
            b't' => self.literal(b"true", Value::Bool(true)),
            b'f' => self.literal(b"false", Value::Bool(false)),
            b'n' => self.literal(b"null", Value::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        self.i - start
    }

    fn number(&mut self) -> Option<Value> {
        let negative = self.eat(b'-');
        let start = self.i;
        match self.peek()? {
            b'0' => self.i += 1,
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return None,
        }
        let int_end = self.i;
        let mut integer = !negative;
        if self.eat(b'.') {
            if self.digits() == 0 {
                return None;
            }
            integer = false;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                return None;
            }
            integer = false;
        }
        if !integer {
            return Some(Value::OtherNumber);
        }
        let mut n: u64 = 0;
        for &d in &self.b[start..int_end] {
            n = n.saturating_mul(10).saturating_add(u64::from(d - b'0'));
        }
        Some(if n <= MAX_SAFE {
            Value::Int(n)
        } else {
            Value::OtherNumber
        })
    }

    fn hex4(&mut self) -> Option<u32> {
        let digits = self.b.get(self.i..self.i + 4)?;
        let text = std::str::from_utf8(digits).ok()?;
        if !text.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        self.i += 4;
        u32::from_str_radix(text, 16).ok()
    }

    /// Cadena JSON; un sustituto UTF-16 suelto se convierte en U+FFFD.
    fn string(&mut self) -> Option<String> {
        self.i += 1;
        let mut out = String::new();
        loop {
            match self.peek()? {
                b'"' => {
                    self.i += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.i += 1;
                    let e = self.peek()?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let u = self.hex4()?;
                            let c = if (0xD800..0xDC00).contains(&u) {
                                let save = self.i;
                                if self.b[self.i..].starts_with(b"\\u") {
                                    self.i += 2;
                                    let low = self.hex4()?;
                                    if (0xDC00..0xE000).contains(&low) {
                                        char::from_u32(
                                            0x10000 + ((u - 0xD800) << 10) + (low - 0xDC00),
                                        )
                                    } else {
                                        self.i = save;
                                        None
                                    }
                                } else {
                                    None
                                }
                            } else {
                                char::from_u32(u)
                            };
                            out.push(c.unwrap_or('\u{FFFD}'));
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1F => return None,
                _ => {
                    let start = self.i;
                    while let Some(c) = self.peek() {
                        if c == b'"' || c == b'\\' || c < 0x20 {
                            break;
                        }
                        self.i += 1;
                    }
                    // Los cortes caen en bytes ASCII: el tramo sigue siendo UTF-8 valido.
                    out.push_str(std::str::from_utf8(&self.b[start..self.i]).ok()?);
                }
            }
        }
    }
}

/// Codificacion canonica: compacta, claves en el orden guardado, escapes de la seccion 4.4.
pub(crate) fn encode(v: &Value, out: &mut String) {
    match v {
        Value::Null | Value::OtherNumber => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(n) => {
            let _ = write!(out, "{n}");
        }
        Value::Str(s) => encode_str(s, out),
        Value::Arr(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                encode(item, out);
            }
            out.push(']');
        }
        Value::Obj(members) => {
            out.push('{');
            for (i, (k, item)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                encode_str(k, out);
                out.push(':');
                encode(item, out);
            }
            out.push('}');
        }
    }
}

/// Escapa exactamente `"`, `\` y U+0000 a U+001F (seccion 4, punto 4); lo demas va tal cual.
pub(crate) fn encode_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub(crate) fn to_string(v: &Value) -> String {
    let mut out = String::new();
    encode(v, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analiza_y_rechaza() {
        assert_eq!(
            parse(" {\"a\":[1,true,null]} "),
            Some(Value::obj(vec![(
                "a",
                Value::Arr(vec![Value::Int(1), Value::Bool(true), Value::Null])
            )]))
        );
        for bad in [
            "",
            "{",
            "[1,]",
            "{\"a\":1,}",
            "01",
            "\"\u{1}\"",
            "{} x",
            "nul",
            "\"\\x\"",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
        for other in [
            "-1",
            "-0",
            "1.0",
            "1e3",
            "9007199254740992",
            "99999999999999999999999",
        ] {
            assert_eq!(parse(other), Some(Value::OtherNumber), "{other}");
        }
        assert_eq!(parse("9007199254740991"), Some(Value::Int(MAX_SAFE)));
    }

    #[test]
    fn escapes_unicode_y_sustitutos() {
        assert_eq!(
            parse(r#""caf\u00e9 \ud83d\ude00 \/""#),
            Some(Value::str("caf\u{e9} \u{1f600} /"))
        );
        assert_eq!(parse(r#""\ud83d x""#), Some(Value::str("\u{FFFD} x")));
        assert_eq!(parse(r#""\ude00""#), Some(Value::str("\u{FFFD}")));
    }

    #[test]
    fn codifica_canonico() {
        let s = "\"\\/\u{8}\t\n\u{c}\r\u{1}\u{1f}\u{7f}\u{2028}\u{e9}\u{1f600}<>&'";
        assert_eq!(
            to_string(&Value::str(s)),
            "\"\\\"\\\\/\\b\\t\\n\\f\\r\\u0001\\u001f\u{7f}\u{2028}\u{e9}\u{1f600}<>&'\""
        );
        let v = parse(r#"{"b":1,"a":{"c":[false,"x"]}}"#).unwrap();
        assert_eq!(to_string(&v), r#"{"b":1,"a":{"c":[false,"x"]}}"#);
    }

    #[test]
    fn profundidad_acotada() {
        let deep = "[".repeat(100) + &"]".repeat(100);
        assert_eq!(parse(&deep), None);
    }
}
