//! Capa D: rastros de corridas anteriores que no terminaron (plan 4.3; contrato 5.1).
//!
//! Frontera de seguridad: un proceso elevado lee de una carpeta donde otros pueden escribir. Cada
//! rastro se abre pidiendo `DELETE` y con `FILE_FLAG_OPEN_REPARSE_POINT`, sin compartir; una
//! violacion de uso compartido significa que el escritor vive y el archivo se salta. Sobre el
//! manejador se exige: archivo regular sin atributo de reanalisis, un solo enlace y dueno igual al
//! `TokenOwner` del proceso; si no, el archivo no se toca. Despues: mas de 65536 bytes, mas de
//! `MAX_AGE` de antiguedad, contenido fuera de contrato o decision "descartar" => se borra por su
//! manejador; decision "subir" => se sube y se borra por su manejador solo tras 204 en todas sus
//! peticiones. Nunca se borra por ruta.
//!
//! Topes: como mucho `MAX_PER_RUN` rastros procesados por arranque (el resto espera a otra corrida).
//! No cuentan los rechazados por confianza ni los saltados por escritor vivo: quien escribe en la
//! carpeta no puede ocupar el tope y dejar sin atender los rastros propios. Para acotar el recorrido,
//! se examinan como mucho `MAX_EXAMINED` rastros por arranque, de cualquier veredicto.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::contract::{self, Decision, MAX_TRAIL_BYTES};
use crate::net::PendingJob;
use crate::scrub::Scrubber;
use crate::sys;

/// Rastros procesados como maximo en un arranque (observacion 4). No cuentan los rechazados por
/// confianza ni los saltados por escritor vivo.
pub(crate) const MAX_PER_RUN: usize = 8;
/// Rastros examinados (abiertos o no) como maximo en un arranque, cuenten o no para el tope anterior.
pub(crate) const MAX_EXAMINED: usize = 64;
/// Antiguedad maxima: un rastro mas viejo se borra sin subir (observacion 4).
pub(crate) const MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);

const GENERIC_READ: u32 = 0x8000_0000;
const DELETE: u32 = 0x0001_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const ERROR_SHARING_VIOLATION: i32 = 32;
/// Segundos entre 1601-01-01 y 1970-01-01.
const EPOCH_DIFF_SECS: u64 = 11_644_473_600;

/// Dueno que se exige a los rastros.
pub(crate) enum ExpectedOwner {
    /// `TokenOwner` del proceso.
    Process,
    /// SID dado (solo pruebas: simula un dueno ajeno sin una segunda cuenta).
    #[cfg(test)]
    Sid(Vec<u8>),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Escritor vivo (violacion de uso compartido): no cuenta para `MAX_PER_RUN`.
    Busy,
    /// No se pudo abrir por otra razon (por ejemplo, una carpeta con ese nombre): no cuenta para
    /// `MAX_PER_RUN`.
    Unopenable,
    /// No pasa las comprobaciones de confianza: no se toca y no cuenta para `MAX_PER_RUN`.
    Untrusted(&'static str),
    /// Borrado sin subir.
    Discarded(&'static str),
    /// Valido para subir pero sin endpoint: se deja en disco (lo puede subir el recolector externo).
    Kept,
    /// Entregado al hilo de envio.
    Upload,
}

/// Datos del manejador que deciden si el archivo es de confianza.
pub(crate) struct HandleFacts {
    pub attributes: u32,
    pub links: u32,
    pub owner_matches: bool,
}

/// Comprobaciones de confianza sobre el manejador (antes de leer nada).
pub(crate) fn trust(f: &HandleFacts) -> Result<(), &'static str> {
    if f.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err("punto de reanalisis");
    }
    if f.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err("no es un archivo regular");
    }
    if f.links != 1 {
        return Err("mas de un enlace");
    }
    if !f.owner_matches {
        return Err("dueno distinto del TokenOwner del proceso");
    }
    Ok(())
}

/// `Awawa-Diag-<32 hex>.jsonl` => `<32 hex>`.
pub(crate) fn run_of(name: &str) -> Option<&str> {
    let run = name.strip_prefix("Awawa-Diag-")?.strip_suffix(".jsonl")?;
    contract::valid_run(run).then_some(run)
}

fn now_ticks() -> u64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    (secs + EPOCH_DIFF_SECS) * 10_000_000
}

/// Resultado por archivo y trabajos de subida para el hilo de envio.
pub(crate) struct Outcome {
    pub verdicts: Vec<(String, Verdict)>,
    pub jobs: Vec<PendingJob>,
}

/// Procesa los rastros de `dir` salvo el de la corrida propia. `key` = clave de ingesta (sin
/// endpoint, `None`: lo que habria que subir se deja en disco).
pub(crate) fn process(
    dir: &Path,
    own_run: &str,
    expected: &ExpectedOwner,
    key: Option<&str>,
) -> Outcome {
    let mut outcome = Outcome {
        verdicts: Vec::new(),
        jobs: Vec::new(),
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return outcome;
    };
    let expected_sid = match expected {
        ExpectedOwner::Process => sys::token_owner(),
        #[cfg(test)]
        ExpectedOwner::Sid(sid) => Some(sid.clone()),
    };
    let common = Scrubber::common();
    let mut processed = 0;
    let mut examined = 0;
    for entry in entries.flatten() {
        if processed >= MAX_PER_RUN || examined >= MAX_EXAMINED {
            break;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(run) = run_of(&name).map(str::to_string) else {
            continue;
        };
        if run == own_run {
            continue;
        }
        examined += 1;
        let opened_file = OpenOptions::new()
            .read(true)
            .access_mode(GENERIC_READ | DELETE)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(entry.path());
        let file = match opened_file {
            Ok(f) => f,
            Err(e) => {
                let verdict = if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
                    Verdict::Busy
                } else {
                    Verdict::Unopenable
                };
                outcome.verdicts.push((name, verdict));
                continue;
            }
        };
        let verdict = examine(
            file,
            &run,
            expected_sid.as_deref(),
            key,
            &common,
            &mut outcome.jobs,
        );
        if !matches!(verdict, Verdict::Untrusted(_)) {
            processed += 1;
        }
        outcome.verdicts.push((name, verdict));
    }
    outcome
}

fn examine(
    file: File,
    run: &str,
    expected_sid: Option<&[u8]>,
    key: Option<&str>,
    common: &Scrubber,
    jobs: &mut Vec<PendingJob>,
) -> Verdict {
    let Some(info) = sys::file_info(&file) else {
        return Verdict::Untrusted("sin informacion del manejador");
    };
    let owner = sys::file_owner(&file);
    let facts = HandleFacts {
        attributes: info.attributes,
        links: info.links,
        owner_matches: owner.is_some() && owner.as_deref() == expected_sid,
    };
    if let Err(why) = trust(&facts) {
        return Verdict::Untrusted(why);
    }
    let discard = |why| {
        sys::delete_on_close(&file);
        Verdict::Discarded(why)
    };
    let size = (u64::from(info.size_high) << 32) | u64::from(info.size_low);
    if size > MAX_TRAIL_BYTES as u64 {
        return discard("mas de 65536 bytes");
    }
    if now_ticks().saturating_sub(info.last_write.ticks()) > MAX_AGE.as_secs() * 10_000_000 {
        return discard("mas antiguo que el tope");
    }
    let mut bytes = Vec::new();
    if (&file)
        .take(MAX_TRAIL_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Verdict::Untrusted("no se pudo leer");
    }
    let Some(trail) = contract::parse_trail(run, &bytes, common) else {
        return discard("fuera de contrato");
    };
    if contract::decide(&trail) == Decision::Discard {
        return discard("la tabla 5.1 dice descartar");
    }
    let Some(key) = key else {
        return Verdict::Kept;
    };
    let bodies = contract::batches(key, &trail.header, &trail.events);
    jobs.push(PendingJob {
        bodies,
        file,
        next: 0,
    });
    Verdict::Upload
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::tests::contract_dir;
    use std::path::PathBuf;

    /// Carpeta de prueba dentro de `OUT_DIR` (nunca la carpeta temporal real).
    struct TestDir(PathBuf);

    impl TestDir {
        fn new(name: &str) -> Self {
            let path = Path::new(env!("OUT_DIR"))
                .join("pending-tests")
                .join(format!("{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn copy_sample(&self, run: &str) -> PathBuf {
            let name = format!("Awawa-Diag-{run}.jsonl");
            let dest = self.0.join(&name);
            std::fs::copy(contract_dir().join("samples/trails").join(&name), &dest).unwrap();
            dest
        }

        fn names(&self) -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(&self.0)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect();
            v.sort();
            v
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const KEY: &str = "EXAMPLE-KEY-NOT-REAL-0000";
    const R66: &str = "a1b2c3d4e5f60718293a4b5c6d7e0066";
    const R65: &str = "a1b2c3d4e5f60718293a4b5c6d7e0065";
    const R68: &str = "a1b2c3d4e5f60718293a4b5c6d7e0068";
    const R67: &str = "a1b2c3d4e5f60718293a4b5c6d7e0067";
    const R77: &str = "a1b2c3d4e5f60718293a4b5c6d7e0077";

    fn verdict<'a>(o: &'a Outcome, run: &str) -> &'a Verdict {
        let name = format!("Awawa-Diag-{run}.jsonl");
        &o.verdicts.iter().find(|(n, _)| *n == name).unwrap().1
    }

    #[test]
    fn decisiones_y_borrado_por_manejador() {
        let dir = TestDir::new("decisiones");
        for run in [R65, R66, R67, R68, R77] {
            dir.copy_sample(run);
        }
        let outcome = process(
            &dir.0,
            "f".repeat(32).as_str(),
            &ExpectedOwner::Process,
            Some(KEY),
        );
        assert_eq!(
            verdict(&outcome, R65),
            &Verdict::Discarded("la tabla 5.1 dice descartar")
        );
        assert_eq!(
            verdict(&outcome, R68),
            &Verdict::Discarded("la tabla 5.1 dice descartar")
        );
        assert_eq!(
            verdict(&outcome, R77),
            &Verdict::Discarded("fuera de contrato")
        );
        assert_eq!(verdict(&outcome, R66), &Verdict::Upload);
        assert_eq!(verdict(&outcome, R67), &Verdict::Upload);
        // Los subibles siguen abiertos (sin compartir) hasta la entrega; los descartados ya no estan.
        let names = dir.names();
        assert_eq!(names.len(), 2, "{names:?}");
        let expected = std::fs::read(contract_dir().join(format!(
            "samples/trails/expected-requests/Awawa-Diag-{R66}.1.json"
        )))
        .unwrap();
        let job = outcome
            .jobs
            .iter()
            .find(|j| j.bodies[0].contains(R66))
            .unwrap();
        assert_eq!(job.bodies, vec![String::from_utf8(expected).unwrap()]);
        // Simula la entrega confirmada: borra por manejador.
        for job in outcome.jobs {
            assert!(sys::delete_on_close(&job.file));
        }
        assert!(dir.names().is_empty());
    }

    #[test]
    fn sin_endpoint_lo_subible_se_conserva() {
        let dir = TestDir::new("sin-endpoint");
        dir.copy_sample(R66);
        let outcome = process(&dir.0, &"f".repeat(32), &ExpectedOwner::Process, None);
        assert_eq!(verdict(&outcome, R66), &Verdict::Kept);
        assert!(outcome.jobs.is_empty());
        assert_eq!(dir.names().len(), 1);
    }

    #[test]
    fn escritor_vivo_se_salta() {
        let dir = TestDir::new("vivo");
        let path = dir.copy_sample(R66);
        // Como el escritor real: comparte solo lectura.
        let _writer = OpenOptions::new()
            .append(true)
            .share_mode(0x1)
            .open(&path)
            .unwrap();
        let outcome = process(&dir.0, &"f".repeat(32), &ExpectedOwner::Process, Some(KEY));
        assert_eq!(verdict(&outcome, R66), &Verdict::Busy);
        assert!(outcome.jobs.is_empty());
        drop(_writer);
        assert_eq!(dir.names().len(), 1);
    }

    #[test]
    fn el_rastro_propio_no_se_toca() {
        let dir = TestDir::new("propio");
        dir.copy_sample(R66);
        let outcome = process(&dir.0, R66, &ExpectedOwner::Process, Some(KEY));
        assert!(outcome.verdicts.is_empty());
        assert_eq!(dir.names().len(), 1);
    }

    #[test]
    fn enlace_duro_rechazado() {
        let dir = TestDir::new("enlace");
        let original = dir.copy_sample(R66);
        let link = dir.0.join(format!("Awawa-Diag-{R67}.jsonl"));
        std::fs::hard_link(&original, &link).unwrap();
        let outcome = process(&dir.0, &"f".repeat(32), &ExpectedOwner::Process, Some(KEY));
        assert_eq!(
            verdict(&outcome, R66),
            &Verdict::Untrusted("mas de un enlace")
        );
        assert_eq!(
            verdict(&outcome, R67),
            &Verdict::Untrusted("mas de un enlace")
        );
        assert_eq!(dir.names().len(), 2);
    }

    /// Enlace simbolico real (requiere modo de desarrollador o privilegio); si el sistema no deja
    /// crearlo, la prueba lo dice y se apoya en `confianza_por_atributos`.
    #[test]
    fn punto_de_reanalisis_rechazado() {
        let dir = TestDir::new("reanalisis");
        let target = dir.0.join("objetivo.txt");
        std::fs::copy(
            contract_dir().join(format!("samples/trails/Awawa-Diag-{R66}.jsonl")),
            &target,
        )
        .unwrap();
        let link = dir.0.join(format!("Awawa-Diag-{R66}.jsonl"));
        if let Err(e) = std::os::windows::fs::symlink_file(&target, &link) {
            eprintln!(
                "AVISO: no se pudo crear el enlace simbolico ({e}); se cubre con confianza_por_atributos"
            );
            return;
        }
        let outcome = process(&dir.0, &"f".repeat(32), &ExpectedOwner::Process, Some(KEY));
        assert_eq!(
            verdict(&outcome, R66),
            &Verdict::Untrusted("punto de reanalisis")
        );
        assert!(link.exists() && target.exists());
    }

    /// Dueno ajeno: el dueno real se lee del manejador; como la prueba no tiene una segunda cuenta,
    /// se inyecta como esperado un SID distinto (LocalSystem, S-1-5-18).
    #[test]
    fn dueno_ajeno_rechazado() {
        let dir = TestDir::new("dueno");
        dir.copy_sample(R66);
        let system_sid = vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let outcome = process(
            &dir.0,
            &"f".repeat(32),
            &ExpectedOwner::Sid(system_sid),
            Some(KEY),
        );
        assert_eq!(
            verdict(&outcome, R66),
            &Verdict::Untrusted("dueno distinto del TokenOwner del proceso")
        );
        assert_eq!(dir.names().len(), 1);
        // Con el dueno real (el TokenOwner de esta cuenta) el mismo archivo si se acepta.
        let outcome = process(&dir.0, &"f".repeat(32), &ExpectedOwner::Process, Some(KEY));
        assert_eq!(verdict(&outcome, R66), &Verdict::Upload);
    }

    #[test]
    fn sobredimensionado_descartado() {
        let dir = TestDir::new("grande");
        let path = dir.copy_sample(R66);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.resize(MAX_TRAIL_BYTES + 1, b'\n');
        std::fs::write(&path, bytes).unwrap();
        let outcome = process(&dir.0, &"f".repeat(32), &ExpectedOwner::Process, Some(KEY));
        assert_eq!(
            verdict(&outcome, R66),
            &Verdict::Discarded("mas de 65536 bytes")
        );
        assert!(dir.names().is_empty());
    }

    #[test]
    fn antiguo_descartado_sin_subir() {
        let dir = TestDir::new("antiguo");
        let path = dir.copy_sample(R67);
        let old = SystemTime::now() - MAX_AGE - Duration::from_secs(3600);
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let outcome = process(&dir.0, &"f".repeat(32), &ExpectedOwner::Process, Some(KEY));
        assert_eq!(
            verdict(&outcome, R67),
            &Verdict::Discarded("mas antiguo que el tope")
        );
        assert!(outcome.jobs.is_empty());
        assert!(dir.names().is_empty());
    }

    #[test]
    fn tope_de_rastros_por_arranque() {
        let dir = TestDir::new("tope");
        let sample =
            std::fs::read(contract_dir().join(format!("samples/trails/Awawa-Diag-{R68}.jsonl")))
                .unwrap();
        for i in 0..12u8 {
            let run = format!("{}{:02x}", &R68[..30], 0x80 + i);
            let text = String::from_utf8(sample.clone())
                .unwrap()
                .replace(R68, &run);
            std::fs::write(dir.0.join(format!("Awawa-Diag-{run}.jsonl")), text).unwrap();
        }
        let outcome = process(&dir.0, &"f".repeat(32), &ExpectedOwner::Process, Some(KEY));
        assert_eq!(outcome.verdicts.len(), MAX_PER_RUN);
        assert_eq!(dir.names().len(), 12 - MAX_PER_RUN);
    }

    /// Rastros ajenos delante (dos nombres por archivo con enlace duro: ambos con mas de un enlace)
    /// no ocupan el tope: el rastro propio valido, que va detras, si se procesa.
    #[test]
    fn los_no_confiables_no_cuentan_para_el_tope() {
        let dir = TestDir::new("tope-confianza");
        let sample =
            std::fs::read(contract_dir().join(format!("samples/trails/Awawa-Diag-{R66}.jsonl")))
                .unwrap();
        let run_n = |n: u8| format!("{}{n:02x}", &R66[..30]);
        let with_run = |run: &str| String::from_utf8(sample.clone()).unwrap().replace(R66, run);
        // 5 originales (0x10..) y sus 5 enlaces duros (0x20..): 10 nombres no confiables.
        for i in 0..5 {
            let original = dir.0.join(format!("Awawa-Diag-{}.jsonl", run_n(0x10 + i)));
            std::fs::write(&original, with_run(&run_n(0x10 + i))).unwrap();
            let link = dir.0.join(format!("Awawa-Diag-{}.jsonl", run_n(0x20 + i)));
            std::fs::hard_link(&original, &link).unwrap();
        }
        const { assert!(10 > MAX_PER_RUN) };
        let valid = run_n(0xf0);
        std::fs::write(
            dir.0.join(format!("Awawa-Diag-{valid}.jsonl")),
            with_run(&valid),
        )
        .unwrap();
        let outcome = process(&dir.0, &"f".repeat(32), &ExpectedOwner::Process, Some(KEY));
        let untrusted = outcome
            .verdicts
            .iter()
            .filter(|(_, v)| *v == Verdict::Untrusted("mas de un enlace"))
            .count();
        assert_eq!(untrusted, 10);
        assert_eq!(verdict(&outcome, &valid), &Verdict::Upload);
        assert_eq!(outcome.jobs.len(), 1);
        // Los no confiables no se tocan.
        assert_eq!(dir.names().len(), 11);
    }

    /// El recorrido sigue acotado aunque los rechazados no cuenten para `MAX_PER_RUN`.
    #[test]
    fn el_tope_de_examinados_se_respeta() {
        let dir = TestDir::new("tope-examinados");
        let sample =
            std::fs::read(contract_dir().join(format!("samples/trails/Awawa-Diag-{R66}.jsonl")))
                .unwrap();
        let total = MAX_EXAMINED + 10;
        for i in 0..total {
            let run = format!("{}{i:02x}", &R66[..30]);
            let text = String::from_utf8(sample.clone())
                .unwrap()
                .replace(R66, &run);
            std::fs::write(dir.0.join(format!("Awawa-Diag-{run}.jsonl")), text).unwrap();
        }
        // Dueno esperado ajeno: todos son no confiables.
        let system_sid = vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let outcome = process(
            &dir.0,
            &"f".repeat(32),
            &ExpectedOwner::Sid(system_sid),
            Some(KEY),
        );
        assert_eq!(outcome.verdicts.len(), MAX_EXAMINED);
        assert!(
            outcome
                .verdicts
                .iter()
                .all(|(_, v)| matches!(v, Verdict::Untrusted(_)))
        );
        assert!(outcome.jobs.is_empty());
        assert_eq!(dir.names().len(), total);
    }

    #[test]
    fn confianza_por_atributos() {
        let ok = HandleFacts {
            attributes: 0x20,
            links: 1,
            owner_matches: true,
        };
        assert_eq!(trust(&ok), Ok(()));
        assert!(
            trust(&HandleFacts {
                attributes: 0x20 | FILE_ATTRIBUTE_REPARSE_POINT,
                ..ok
            })
            .is_err()
        );
        assert!(
            trust(&HandleFacts {
                attributes: FILE_ATTRIBUTE_DIRECTORY,
                ..ok
            })
            .is_err()
        );
        assert!(trust(&HandleFacts { links: 2, ..ok }).is_err());
        assert!(
            trust(&HandleFacts {
                owner_matches: false,
                ..ok
            })
            .is_err()
        );
    }

    #[test]
    fn nombres_de_rastro() {
        assert_eq!(run_of(&format!("Awawa-Diag-{R66}.jsonl")), Some(R66));
        assert_eq!(
            run_of(&format!("Awawa-Diag-{}.jsonl", R66.to_uppercase())),
            None
        );
        assert_eq!(run_of("Awawa-Diag-123.jsonl"), None);
        assert_eq!(run_of(&format!("x-Awawa-Diag-{R66}.jsonl")), None);
    }
}
