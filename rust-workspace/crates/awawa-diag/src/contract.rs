//! Contrato version 1 (`diag-collector\contract\README.md`): tablas de `kind`, `name` y `data`,
//! validacion y codificacion canonica de eventos, cabecera y lectura del rastro en disco (seccion 5),
//! decision de pendientes (5.1) y reparto en peticiones (5.2).

use crate::json::{self, Value};
use crate::scrub::{Scrubber, truncate};

/// Tamano maximo del rastro en disco (seccion 5).
pub(crate) const MAX_TRAIL_BYTES: usize = 65536;
/// Tamano maximo del cuerpo de una peticion (seccion 1.2).
pub(crate) const MAX_BODY_BYTES: usize = 16384;
/// Eventos por peticion (seccion 1.1).
pub(crate) const MAX_EVENTS: usize = 64;

pub(crate) const PRODUCTS: [&str; 6] = [
    "installer",
    "host",
    "operator",
    "session-agent",
    "service",
    "script",
];
pub(crate) const STAGES: [&str; 7] = [
    "cli_parsed",
    "probe_dxgi",
    "gui_init",
    "ui_ready",
    "plan_start",
    "plan_done",
    "service_run",
];
pub(crate) const ACTIONS: [&str; 18] = [
    "Run",
    "CreateInstallDir",
    "Extract",
    "ValidateProgramFiles",
    "CreateRelayDataDir",
    "CreateDir",
    "WriteFile",
    "RemoveFile",
    "RemoveDir",
    "RemoveDirIfEmpty",
    "WaitForFile",
    "CreateShortcut",
    "RemoveService",
    "StartService",
    "RestartService",
    "ConfigurePassword",
    "ReadServiceIdentity",
    "WriteConnectionFile",
];

#[derive(Clone, Copy)]
enum Ty {
    U32,
    Uint,
    Bool,
    Enum(&'static [&'static str]),
    Text(usize),
    Name(usize),
    Ascii(usize),
    Hex(usize),
    Utc,
    ZoneId,
    Dlls,
    Adapters,
    Controllers,
    Codes,
    Runs,
}

struct Field {
    key: &'static str,
    ty: Ty,
    required: bool,
}

const fn req(key: &'static str, ty: Ty) -> Field {
    Field {
        key,
        ty,
        required: true,
    }
}

const fn opt(key: &'static str, ty: Ty) -> Field {
    Field {
        key,
        ty,
        required: false,
    }
}

const PRODUCT_TYPES: &[&str] = &["workstation", "server", "domain_controller"];
const ARCHS: &[&str] = &["x64", "arm64", "x86"];

const START: &[Field] = &[
    req("os_major", Ty::U32),
    req("os_minor", Ty::U32),
    req("os_build", Ty::U32),
    req("os_product_type", Ty::Enum(PRODUCT_TYPES)),
    req("os_installation_type", Ty::Text(32)),
    req("os_edition", Ty::Text(48)),
    req("arch", Ty::Enum(ARCHS)),
    req("elevated", Ty::Bool),
    req("rdp", Ty::Bool),
    req("utc", Ty::Utc),
    req("zone_id", Ty::ZoneId),
    req("exe_size", Ty::Uint),
    req("missing_dlls", Ty::Dlls),
];
const PROBE_OS: &[Field] = &[
    req("os_major", Ty::U32),
    req("os_minor", Ty::U32),
    req("os_build", Ty::U32),
    req("os_product_type", Ty::Enum(PRODUCT_TYPES)),
    req("os_installation_type", Ty::Text(32)),
    req("os_edition", Ty::Text(48)),
    req("arch", Ty::Enum(ARCHS)),
    req("elevated", Ty::Bool),
    req("rdp", Ty::Bool),
    req("utc", Ty::Utc),
    req("missing_dlls", Ty::Dlls),
];
const EMPTY: &[Field] = &[];
const DXGI: &[Field] = &[req("adapters", Ty::Adapters), opt("hr", Ty::U32)];
const ADAPTER: &[Field] = &[
    req("desc", Ty::Text(128)),
    req("vendor", Ty::U32),
    req("device", Ty::U32),
    req("vram_mb", Ty::U32),
    req("software", Ty::Bool),
];
const EXE_HASH: &[Field] = &[req("sha256", Ty::Hex(64))];
const SIGNATURE: &[Field] = &[
    req("status", Ty::Text(32)),
    req("sha256", Ty::Hex(64)),
    req("zone_id", Ty::ZoneId),
];
const SAC: &[Field] = &[req("state", Ty::U32)];
const LAUNCH: &[Field] = &[
    req("attempted", Ty::Bool),
    req("exit_code", Ty::U32),
    req("win32_error", Ty::U32),
];
const VIDEO: &[Field] = &[req("controllers", Ty::Controllers)];
const CONTROLLER: &[Field] = &[
    req("desc", Ty::Text(128)),
    req("driver_version", Ty::Text(32)),
];
const EVENT: &[Field] = &[
    req("provider", Ty::Text(64)),
    req("event_id", Ty::U32),
    req("level", Ty::U32),
    req("age_min", Ty::U32),
    req("codes", Ty::Codes),
    req("module", Ty::Name(64)),
    req("offset", Ty::Uint),
];
const PENDING_RUNS: &[Field] = &[req("runs", Ty::Runs)];
const FATAL: &[Field] = &[
    req("error", Ty::Text(512)),
    req("location", Ty::Text(128)),
    req("thread_main", Ty::Bool),
    opt("action", Ty::Enum(&ACTIONS)),
    opt("step", Ty::U32),
    opt("label", Ty::Ascii(64)),
];
const CRASH: &[Field] = &[
    req("code", Ty::U32),
    req("offset", Ty::Uint),
    req("module", Ty::Name(64)),
    opt("dll", Ty::Name(64)),
    opt("proc", Ty::Name(64)),
];

fn table(kind: &str, name: &str) -> Option<&'static [Field]> {
    Some(match (kind, name) {
        ("start", "start") => START,
        ("stage", n) if STAGES.contains(&n) => EMPTY,
        ("probe", "dxgi_adapters") => DXGI,
        ("probe", "exe_hash") => EXE_HASH,
        ("probe", "os") => PROBE_OS,
        ("probe", "signature") => SIGNATURE,
        ("probe", "sac_state") => SAC,
        ("probe", "launch") => LAUNCH,
        ("probe", "video") => VIDEO,
        ("probe", "event") => EVENT,
        ("probe", "pending_runs") => PENDING_RUNS,
        ("fatal", n) if n == "plan_run" || STAGES.contains(&n) => FATAL,
        ("crash", "crash") => CRASH,
        ("end", "end") => EMPTY,
        _ => return None,
    })
}

/// Evento ya validado y en forma canonica.
#[derive(Debug, Clone)]
pub(crate) struct CanonEvent {
    pub kind: String,
    /// Solo lo leen las pruebas (`last_stage` de `index.json`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub name: String,
    pub json: String,
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn valid_run(s: &str) -> bool {
    is_hex(s, 32)
}

/// `version` del sobre y de la cabecera: de 1 a 32 caracteres de `[0-9A-Za-z.+_-]`.
pub(crate) fn valid_version(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'_' | b'-'))
}

fn valid_utc(s: &str) -> bool {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let part = &b[r];
        part.iter()
            .all(u8::is_ascii_digit)
            .then(|| part.iter().fold(0, |n, c| n * 10 + u32::from(c - b'0')))
    };
    b.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && num(0..4).is_some()
        && num(5..7).is_some_and(|m| (1..=12).contains(&m))
        && num(8..10).is_some_and(|d| (1..=31).contains(&d))
        && num(11..13).is_some_and(|h| h <= 23)
        && num(14..16).is_some_and(|m| m <= 59)
        && num(17..19).is_some_and(|s| s <= 59)
}

fn valid_dll(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() <= 32
        && b.len() > 4
        && s.ends_with(".dll")
        && matches!(b[0], b'a'..=b'z' | b'0'..=b'9')
        && b.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
}

fn canon_value(v: &Value, ty: Ty, sc: &Scrubber) -> Option<Value> {
    let u32_of = |v: &Value| match v {
        Value::Int(n) if *n <= u64::from(u32::MAX) => Some(Value::Int(*n)),
        _ => None,
    };
    match (ty, v) {
        (Ty::U32, _) => u32_of(v),
        (Ty::Uint, Value::Int(n)) => Some(Value::Int(*n)),
        (Ty::Bool, Value::Bool(b)) => Some(Value::Bool(*b)),
        (Ty::Enum(list), Value::Str(s)) if list.contains(&s.as_str()) => Some(v.clone()),
        (Ty::Text(n), Value::Str(s)) => Some(Value::Str(truncate(&sc.scrub(s, false), n))),
        (Ty::Name(n), Value::Str(s)) => Some(Value::Str(truncate(&sc.scrub(s, true), n))),
        (Ty::Ascii(n), Value::Str(s)) if s.chars().all(|c| (' '..='~').contains(&c)) => {
            Some(Value::Str(truncate(&sc.scrub(s, false), n)))
        }
        (Ty::Hex(len), Value::Str(s)) if is_hex(s, len) => Some(v.clone()),
        (Ty::Utc, Value::Str(s)) if valid_utc(s) => Some(v.clone()),
        (Ty::ZoneId, Value::Null) => Some(Value::Null),
        (Ty::ZoneId, _) => u32_of(v),
        (Ty::Dlls, Value::Arr(items))
            if items.len() <= 17
                && items
                    .iter()
                    .all(|i| matches!(i, Value::Str(s) if valid_dll(s))) =>
        {
            Some(v.clone())
        }
        (Ty::Adapters, Value::Arr(items)) if items.len() <= 8 => items
            .iter()
            .map(|i| canon_object(i, ADAPTER, sc))
            .collect::<Option<Vec<_>>>()
            .map(Value::Arr),
        (Ty::Controllers, Value::Arr(items)) if items.len() <= 8 => items
            .iter()
            .map(|i| canon_object(i, CONTROLLER, sc))
            .collect::<Option<Vec<_>>>()
            .map(Value::Arr),
        (Ty::Codes, Value::Arr(items)) if items.len() <= 4 => items
            .iter()
            .map(u32_of)
            .collect::<Option<Vec<_>>>()
            .map(Value::Arr),
        (Ty::Runs, Value::Arr(items))
            if items.len() <= 8
                && items
                    .iter()
                    .all(|i| matches!(i, Value::Str(s) if is_hex(s, 32))) =>
        {
            Some(v.clone())
        }
        _ => None,
    }
}

/// Objeto con exactamente las claves de la tabla (sin repetidas), en el orden de la tabla.
fn canon_object(v: &Value, fields: &[Field], sc: &Scrubber) -> Option<Value> {
    let Value::Obj(members) = v else { return None };
    for (i, (k, _)) in members.iter().enumerate() {
        if !fields.iter().any(|f| f.key == k) || members[..i].iter().any(|(p, _)| p == k) {
            return None;
        }
    }
    let mut out = Vec::with_capacity(members.len());
    for f in fields {
        match members.iter().find(|(k, _)| k == f.key) {
            Some((_, value)) => out.push((f.key.to_string(), canon_value(value, f.ty, sc)?)),
            None if f.required => return None,
            None => {}
        }
    }
    Some(Value::Obj(out))
}

fn get<'a>(members: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    members.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Valida un evento (secciones 1.4 y 3) y lo devuelve canonico, con sus textos depurados por `sc`
/// y truncados. `None` si es invalido.
pub(crate) fn canon_event(v: &Value, sc: &Scrubber) -> Option<CanonEvent> {
    const KEYS: [&str; 5] = ["seq", "t_ms", "kind", "name", "data"];
    let Value::Obj(members) = v else { return None };
    if members.len() != KEYS.len() || !KEYS.iter().all(|k| get(members, k).is_some()) {
        return None;
    }
    let seq = match get(members, "seq")? {
        Value::Int(n) if *n <= u64::from(u32::MAX) => *n,
        _ => return None,
    };
    let Value::Int(t_ms) = get(members, "t_ms")? else {
        return None;
    };
    let (Value::Str(kind), Value::Str(name)) = (get(members, "kind")?, get(members, "name")?)
    else {
        return None;
    };
    let data = canon_object(get(members, "data")?, table(kind, name)?, sc)?;
    if kind == "fatal" {
        let Value::Obj(d) = &data else { return None };
        let (action, step, label) = (get(d, "action"), get(d, "step"), get(d, "label"));
        let ok = if name == "plan_run" {
            action.is_some()
                && step.is_some()
                && (label.is_none() || action == Some(&Value::str("Run")))
        } else {
            action.is_none() && step.is_none() && label.is_none()
        };
        if !ok {
            return None;
        }
    }
    let event = Value::obj(vec![
        ("seq", Value::Int(seq)),
        ("t_ms", Value::Int(*t_ms)),
        ("kind", Value::Str(kind.clone())),
        ("name", Value::Str(name.clone())),
        ("data", data),
    ]);
    Some(CanonEvent {
        kind: kind.clone(),
        name: name.clone(),
        json: json::to_string(&event),
    })
}

/// Evento propio (de este crate) antes de validar: `canon_event` lo deja canonico y depurado.
pub(crate) fn event(
    seq: u32,
    t_ms: u64,
    kind: &str,
    name: &str,
    data: Vec<(&str, Value)>,
) -> Value {
    Value::obj(vec![
        ("seq", Value::Int(u64::from(seq))),
        ("t_ms", Value::Int(t_ms.min(json::MAX_SAFE))),
        ("kind", Value::str(kind)),
        ("name", Value::str(name)),
        ("data", Value::obj(data)),
    ])
}

/// Cabecera del rastro (seccion 5).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Header {
    pub run: String,
    pub product: String,
    pub version: String,
    pub mode: String,
}

impl Header {
    pub(crate) fn line(&self) -> String {
        json::to_string(&Value::obj(vec![
            ("fmt", Value::Int(1)),
            ("run", Value::str(&self.run)),
            ("product", Value::str(&self.product)),
            ("version", Value::str(&self.version)),
            ("mode", Value::str(&self.mode)),
        ]))
    }

    fn parse(v: &Value, file_run: &str) -> Option<Self> {
        const KEYS: [&str; 5] = ["fmt", "run", "product", "version", "mode"];
        let Value::Obj(m) = v else { return None };
        if m.len() != KEYS.len() || !KEYS.iter().all(|k| get(m, k).is_some()) {
            return None;
        }
        let text = |k: &str| match get(m, k) {
            Some(Value::Str(s)) => Some(s.clone()),
            _ => None,
        };
        let header = Header {
            run: text("run")?,
            product: text("product")?,
            version: text("version")?,
            mode: text("mode")?,
        };
        (get(m, "fmt") == Some(&Value::Int(1))
            && header.run == file_run
            && valid_run(&header.run)
            && PRODUCTS.contains(&header.product.as_str())
            && valid_version(&header.version)
            && matches!(header.mode.as_str(), "full" | "failure_only"))
        .then_some(header)
    }
}

/// Rastro valido: cabecera y eventos canonicos en el orden del archivo.
#[derive(Debug)]
pub(crate) struct Trail {
    pub header: Header,
    pub events: Vec<CanonEvent>,
}

/// Lee un rastro (seccion 5): solo las lineas terminadas en `\n`; cualquier linea completa fuera
/// de contrato invalida el rastro entero. Los textos se vuelven a depurar con `sc`.
pub(crate) fn parse_trail(file_run: &str, bytes: &[u8], sc: &Scrubber) -> Option<Trail> {
    if bytes.len() > MAX_TRAIL_BYTES {
        return None;
    }
    let complete = &bytes[..bytes.iter().rposition(|c| *c == b'\n')? + 1];
    let mut lines = complete[..complete.len() - 1].split(|c| *c == b'\n');
    let header = Header::parse(
        &json::parse(std::str::from_utf8(lines.next()?).ok()?)?,
        file_run,
    )?;
    let events = lines
        .map(|line| canon_event(&json::parse(std::str::from_utf8(line).ok()?)?, sc))
        .collect::<Option<Vec<_>>>()?;
    Some(Trail { header, events })
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Decision {
    Upload,
    Discard,
}

pub(crate) fn has_failure(events: &[CanonEvent]) -> bool {
    events
        .iter()
        .any(|e| e.kind == "fatal" || e.kind == "crash")
}

/// Tabla de la seccion 5.1, punto 4, segun el `mode` de la cabecera.
pub(crate) fn decide(trail: &Trail) -> Decision {
    let failure = has_failure(&trail.events);
    let end = trail.events.iter().any(|e| e.kind == "end");
    let upload = !trail.events.is_empty() && (failure || (trail.header.mode == "full" && !end));
    if upload {
        Decision::Upload
    } else {
        Decision::Discard
    }
}

/// Inicio comun de las peticiones de una corrida.
pub(crate) fn envelope_prefix(key: &str, run: &str, product: &str, version: &str) -> String {
    let mut out = String::from("{\"v\":1,\"key\":");
    json::encode_str(key, &mut out);
    out.push_str(",\"run\":");
    json::encode_str(run, &mut out);
    out.push_str(",\"product\":");
    json::encode_str(product, &mut out);
    out.push_str(",\"version\":");
    json::encode_str(version, &mut out);
    out.push_str(",\"events\":[");
    out
}

/// Cuantos eventos del principio de `events` entran en una peticion (seccion 5.2, voraz). Un
/// primer evento que no cabe solo da 0: el llamador lo omite.
pub(crate) fn batch_len<S: AsRef<str>>(prefix_len: usize, events: &[S]) -> usize {
    let mut size = prefix_len + 2;
    let mut n = 0;
    for e in events.iter().take(MAX_EVENTS) {
        let add = e.as_ref().len() + usize::from(n > 0);
        if size + add > MAX_BODY_BYTES {
            break;
        }
        size += add;
        n += 1;
    }
    n
}

pub(crate) fn body<S: AsRef<str>>(prefix: &str, events: &[S]) -> String {
    let mut out = String::from(prefix);
    for (i, e) in events.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(e.as_ref());
    }
    out.push_str("]}");
    out
}

/// Todas las peticiones de un rastro (seccion 5.2).
pub(crate) fn batches(key: &str, header: &Header, events: &[CanonEvent]) -> Vec<String> {
    let prefix = envelope_prefix(key, &header.run, &header.product, &header.version);
    let jsons: Vec<&str> = events.iter().map(|e| e.json.as_str()).collect();
    let mut out = Vec::new();
    let mut rest = &jsons[..];
    while !rest.is_empty() {
        let n = batch_len(prefix.len(), rest);
        if n == 0 {
            rest = &rest[1..];
            continue;
        }
        out.push(body(&prefix, &rest[..n]));
        rest = &rest[n..];
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn contract_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../diag-collector/contract")
    }

    fn read(rel: &str) -> Vec<u8> {
        std::fs::read(contract_dir().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
    }

    fn obj_get<'a>(v: &'a Value, key: &str) -> &'a Value {
        let Value::Obj(m) = v else {
            panic!("no es objeto")
        };
        get(m, key).unwrap_or_else(|| panic!("falta {key}"))
    }

    fn as_str(v: &Value) -> &str {
        match v {
            Value::Str(s) => s,
            _ => panic!("no es texto"),
        }
    }

    fn as_arr(v: &Value) -> &[Value] {
        match v {
            Value::Arr(a) => a,
            _ => panic!("no es arreglo"),
        }
    }

    fn index() -> Value {
        json::parse(std::str::from_utf8(&read("samples/index.json")).unwrap()).unwrap()
    }

    /// Reconstruye una peticion valida con el codificador del crate (eventos re-validados y
    /// depurados con la regla de cliente) y la compara byte a byte.
    #[test]
    fn peticiones_validas_byte_a_byte() {
        let index = index();
        let client = Scrubber::client("alice", "DESKTOP-EXAMPLE");
        let mut count = 0;
        for entry in as_arr(obj_get(&index, "requests")) {
            let file = as_str(obj_get(entry, "file"));
            if !file.starts_with("requests/valid/") {
                continue;
            }
            count += 1;
            let bytes = read(&format!("samples/{file}"));
            assert_eq!(
                Value::Int(bytes.len() as u64),
                *obj_get(entry, "bytes"),
                "{file}"
            );
            let v = json::parse(std::str::from_utf8(&bytes).unwrap()).unwrap();
            let events: Vec<String> = as_arr(obj_get(&v, "events"))
                .iter()
                .map(|e| {
                    canon_event(e, &client)
                        .unwrap_or_else(|| panic!("{file}: evento invalido"))
                        .json
                })
                .collect();
            assert_eq!(obj_get(&v, "v"), &Value::Int(1));
            let prefix = envelope_prefix(
                as_str(obj_get(&v, "key")),
                as_str(obj_get(&v, "run")),
                as_str(obj_get(&v, "product")),
                as_str(obj_get(&v, "version")),
            );
            assert_eq!(
                batch_len(prefix.len(), &events),
                events.len(),
                "{file}: no cabe en un lote"
            );
            assert_eq!(body(&prefix, &events).as_bytes(), &bytes[..], "{file}");
        }
        assert_eq!(count, 29);
    }

    /// Las posiciones descartadas de `index.json` son exactamente las que este validador rechaza
    /// (el procesador de pendientes descarta un rastro con cualquiera de ellas).
    #[test]
    fn eventos_invalidos_de_las_muestras() {
        let index = index();
        let common = Scrubber::common();
        for entry in as_arr(obj_get(&index, "requests")) {
            if obj_get(entry, "accept") != &Value::Bool(true) {
                continue;
            }
            let file = as_str(obj_get(entry, "file"));
            let bytes = read(&format!("samples/{file}"));
            let v = json::parse(std::str::from_utf8(&bytes).unwrap()).unwrap();
            let dropped: Vec<u64> = as_arr(obj_get(entry, "dropped_index"))
                .iter()
                .map(|i| match i {
                    Value::Int(n) => *n,
                    _ => panic!(),
                })
                .collect();
            for (i, e) in as_arr(obj_get(&v, "events")).iter().enumerate() {
                assert_eq!(
                    canon_event(e, &common).is_none(),
                    dropped.contains(&(i as u64)),
                    "{file}, evento {i}"
                );
            }
        }
    }

    #[test]
    fn texto_sin_depurar_se_depura_como_en_el_worker() {
        let bytes = read("samples/requests/non-canonical/text-unscrubbed.json");
        let v = json::parse(std::str::from_utf8(&bytes).unwrap()).unwrap();
        let events = as_arr(obj_get(&v, "events"));
        let first = canon_event(&events[0], &Scrubber::common()).unwrap();
        assert!(
            first
                .json
                .contains("\"error\":\"fallo en a.dll hacia <ip> por <account> (<sid>)\"")
        );
        let second = canon_event(&events[1], &Scrubber::common()).unwrap();
        assert!(second.json.contains("\"module\":\"nvoglv64.dll\""));
    }

    /// Cada rastro de ejemplo: validez, decision, conteos y peticiones esperadas byte a byte.
    #[test]
    fn rastros_de_ejemplo() {
        let index = index();
        let trails = as_arr(obj_get(&index, "trails"));
        assert_eq!(trails.len(), 23);
        for entry in trails {
            let file = as_str(obj_get(entry, "file"));
            let bytes = read(&format!("samples/{file}"));
            let run = file
                .strip_prefix("trails/Awawa-Diag-")
                .and_then(|r| r.strip_suffix(".jsonl"))
                .unwrap();
            let parsed = parse_trail(run, &bytes, &Scrubber::common());
            assert_eq!(
                Value::Bool(parsed.is_some()),
                *obj_get(entry, "trail_valid"),
                "{file}"
            );
            let expected_requests: Vec<Vec<u8>> = as_arr(obj_get(entry, "requests"))
                .iter()
                .map(|r| read(&format!("samples/{}", as_str(r))))
                .collect();
            let Some(trail) = parsed else {
                assert_eq!(as_str(obj_get(entry, "action")), "discard");
                assert!(expected_requests.is_empty());
                continue;
            };
            assert_eq!(
                Value::str(&trail.header.mode),
                *obj_get(entry, "mode"),
                "{file}"
            );
            let decision = decide(&trail);
            let action = if decision == Decision::Upload {
                "upload"
            } else {
                "discard"
            };
            assert_eq!(action, as_str(obj_get(entry, "action")), "{file}");
            assert_eq!(
                Value::Int(trail.events.len() as u64),
                *obj_get(entry, "event_count"),
                "{file}"
            );
            assert_eq!(
                Value::Bool(trail.events.iter().any(|e| e.kind == "end")),
                *obj_get(entry, "has_end")
            );
            assert_eq!(
                Value::Bool(has_failure(&trail.events)),
                *obj_get(entry, "has_fatal_or_crash")
            );
            let last_stage = trail
                .events
                .iter()
                .rev()
                .find(|e| e.kind == "stage")
                .map_or(Value::Null, |e| Value::str(&e.name));
            assert_eq!(last_stage, *obj_get(entry, "last_stage"), "{file}");
            let produced = if decision == Decision::Upload {
                batches("EXAMPLE-KEY-NOT-REAL-0000", &trail.header, &trail.events)
            } else {
                Vec::new()
            };
            assert_eq!(produced.len(), expected_requests.len(), "{file}");
            for (p, e) in produced.iter().zip(&expected_requests) {
                assert_eq!(p.as_bytes(), &e[..], "{file}");
            }
        }
    }

    #[test]
    fn cabecera_canonica() {
        let bytes = read("samples/trails/Awawa-Diag-a1b2c3d4e5f60718293a4b5c6d7e0068.jsonl");
        let first = bytes.split(|c| *c == b'\n').next().unwrap();
        let header = Header {
            run: "a1b2c3d4e5f60718293a4b5c6d7e0068".into(),
            product: "session-agent".into(),
            version: "0.1.0".into(),
            mode: "failure_only".into(),
        };
        assert_eq!(header.line().as_bytes(), first);
    }

    #[test]
    fn rastro_sobredimensionado_es_invalido() {
        let mut bytes = read("samples/trails/Awawa-Diag-a1b2c3d4e5f60718293a4b5c6d7e0066.jsonl");
        let run = "a1b2c3d4e5f60718293a4b5c6d7e0066";
        assert!(parse_trail(run, &bytes, &Scrubber::common()).is_some());
        bytes.resize(MAX_TRAIL_BYTES + 1, b' ');
        assert!(parse_trail(run, &bytes, &Scrubber::common()).is_none());
    }
}
