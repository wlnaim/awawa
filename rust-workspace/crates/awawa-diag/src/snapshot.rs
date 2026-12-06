//! Fotografia del entorno del evento `start` (contrato, seccion 3.1). Solo datos tecnicos: jamas
//! usuario, equipo, dominio, SID, IP ni IDs de sesion.

use std::ffi::OsStr;
use std::ffi::OsString;
use std::io::Read;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::Product;
use crate::json::Value;
use crate::sys::{self, symbol, wide};

/// Las 17 DLL que el Setup carga de forma diferida, en el orden de la constante `DELAY_LOAD` de
/// `awawa-installer\build.rs` (contrato, seccion 10; una prueba compara las tres listas).
pub(crate) const DELAY_LOAD_DLLS: [&str; 17] = [
    "advapi32.dll",
    "bcrypt.dll",
    "combase.dll",
    "crypt32.dll",
    "dwmapi.dll",
    "dxgi.dll",
    "gdi32.dll",
    "imm32.dll",
    "ole32.dll",
    "oleaut32.dll",
    "opengl32.dll",
    "setupapi.dll",
    "shell32.dll",
    "uiautomationcore.dll",
    "user32.dll",
    "uxtheme.dll",
    "ws2_32.dll",
];

pub(crate) struct StartInfo {
    pub os_major: u32,
    pub os_minor: u32,
    pub os_build: u32,
    pub product_type: &'static str,
    pub installation_type: String,
    pub edition: String,
    pub arch: &'static str,
    pub elevated: bool,
    pub rdp: bool,
    pub utc: String,
    pub zone_id: Option<u32>,
    pub exe_size: u64,
    pub missing_dlls: Vec<&'static str>,
}

impl StartInfo {
    pub(crate) fn data(&self) -> Vec<(&'static str, Value)> {
        vec![
            ("os_major", Value::Int(self.os_major.into())),
            ("os_minor", Value::Int(self.os_minor.into())),
            ("os_build", Value::Int(self.os_build.into())),
            ("os_product_type", Value::str(self.product_type)),
            ("os_installation_type", Value::str(&self.installation_type)),
            ("os_edition", Value::str(&self.edition)),
            ("arch", Value::str(self.arch)),
            ("elevated", Value::Bool(self.elevated)),
            ("rdp", Value::Bool(self.rdp)),
            ("utc", Value::str(&self.utc)),
            (
                "zone_id",
                self.zone_id.map_or(Value::Null, |z| Value::Int(z.into())),
            ),
            ("exe_size", Value::Int(self.exe_size)),
            (
                "missing_dlls",
                Value::Arr(self.missing_dlls.iter().map(|d| Value::str(d)).collect()),
            ),
        ]
    }
}

pub(crate) fn collect(product: Product, exe: Option<&Path>) -> StartInfo {
    let mut v = sys::OsVersionInfoExW {
        size: size_of::<sys::OsVersionInfoExW>() as u32,
        major: 0,
        minor: 0,
        build: 0,
        platform: 0,
        csd_version: [0; 128],
        sp_major: 0,
        sp_minor: 0,
        suite_mask: 0,
        product_type: 0,
        reserved: 0,
    };
    // SAFETY: estructura con su tamano en el primer campo; RtlGetVersion no falla.
    unsafe { sys::RtlGetVersion(&mut v) };
    StartInfo {
        os_major: v.major,
        os_minor: v.minor,
        os_build: v.build,
        product_type: match v.product_type {
            2 => "domain_controller",
            3 => "server",
            _ => "workstation",
        },
        installation_type: sys::current_version_text("InstallationType").unwrap_or_default(),
        edition: sys::current_version_text("EditionID").unwrap_or_default(),
        arch: arch(),
        elevated: sys::token_elevated(),
        // El servicio no carga user32 (plan 4.6): para el, `rdp` es falso.
        rdp: product != Product::Service && remote_session(),
        utc: utc_now(),
        zone_id: exe.and_then(zone_id),
        exe_size: exe
            .and_then(|p| std::fs::metadata(p).ok())
            .map_or(0, |m| m.len().min(crate::json::MAX_SAFE)),
        missing_dlls: missing_dlls(),
    }
}

/// Arquitectura nativa del sistema (no la del proceso, que bajo emulacion puede ser otra).
fn arch() -> &'static str {
    type IsWow64Process2 = unsafe extern "system" fn(sys::Handle, *mut u16, *mut u16) -> i32;
    let kernel32 = wide(OsStr::new("kernel32.dll"));
    // SAFETY: nombre ancho terminado en NUL; kernel32 siempre esta cargada.
    let module = unsafe { sys::GetModuleHandleW(kernel32.as_ptr()) };
    if !module.is_null()
        // SAFETY: firma de IsWow64Process2 (Windows 10 1511 o posterior).
        && let Some(f) = unsafe { symbol::<IsWow64Process2>(module, c"IsWow64Process2") }
    {
        let (mut process, mut native) = (0u16, 0u16);
        // SAFETY: pseudo-manejador del proceso; destinos validos.
        if unsafe { f(sys::GetCurrentProcess(), &mut process, &mut native) } != 0 {
            match native {
                0x8664 => return "x64",
                0xAA64 => return "arm64",
                0x014C => return "x86",
                _ => {}
            }
        }
    }
    let mut info: sys::SystemInfo = sys::SystemInfo {
        processor_architecture: 0,
        reserved: 0,
        page_size: 0,
        min_address: core::ptr::null_mut(),
        max_address: core::ptr::null_mut(),
        active_mask: 0,
        processors: 0,
        processor_type: 0,
        granularity: 0,
        level: 0,
        revision: 0,
    };
    // SAFETY: destino valido.
    unsafe { sys::GetNativeSystemInfo(&mut info) };
    match info.processor_architecture {
        12 => "arm64",
        0 => "x86",
        _ => "x64",
    }
}

/// Sesion de Escritorio remoto (`GetSystemMetrics(SM_REMOTESESSION)` de user32 dinamica).
fn remote_session() -> bool {
    type GetSystemMetrics = unsafe extern "system" fn(i32) -> i32;
    const SM_REMOTESESSION: i32 = 0x1000;
    let Some(user32) = sys::system_library("user32.dll") else {
        return false;
    };
    // SAFETY: firma de GetSystemMetrics.
    match unsafe { symbol::<GetSystemMetrics>(user32, c"GetSystemMetrics") } {
        // SAFETY: constante documentada.
        Some(f) => unsafe { f(SM_REMOTESESSION) != 0 },
        None => false,
    }
}

/// Solo el `ZoneId` del flujo `Zone.Identifier` del ejecutable; nada mas de la marca.
fn zone_id(exe: &Path) -> Option<u32> {
    let mut stream = exe.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    let mut text = Vec::new();
    std::fs::File::open(PathBuf::from(stream))
        .ok()?
        .take(4096)
        .read_to_end(&mut text)
        .ok()?;
    String::from_utf8_lossy(&text).lines().find_map(|line| {
        let line = line.trim();
        let (key, value) = line.split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case("ZoneId")
            .then(|| value.trim().parse::<u32>().ok())?
    })
}

fn missing_dlls() -> Vec<&'static str> {
    let mut buf = [0u16; 260];
    // SAFETY: destino de 260 unidades.
    let len = unsafe { sys::GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Vec::new();
    }
    let dir = PathBuf::from(OsString::from_wide(&buf[..len]));
    DELAY_LOAD_DLLS
        .iter()
        .copied()
        .filter(|dll| !dir.join(dll).exists())
        .collect()
}

/// `AAAA-MM-DDTHH:MM:SSZ` (contrato, tipo `utc`).
pub(crate) fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_utc(secs)
}

pub(crate) fn format_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Conversion de dias desde 1970-01-01 a fecha civil (algoritmo de H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::tests::contract_dir;

    #[test]
    fn lista_de_dll_diferidas_igual_al_contrato_y_a_build_rs() {
        let contract = std::fs::read_to_string(contract_dir().join("delay-load-dlls.txt")).unwrap();
        assert!(contract.ends_with('\n'));
        let from_contract: Vec<&str> = contract.lines().collect();
        assert_eq!(from_contract, DELAY_LOAD_DLLS);

        let build = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../awawa-installer/build.rs"
        ))
        .unwrap();
        let start = build
            .find("const DELAY_LOAD: [&str; 17] = [")
            .expect("constante DELAY_LOAD");
        let body = &build[start..start + build[start..].find("];").unwrap()];
        let from_build: Vec<&str> = body.split('"').skip(1).step_by(2).collect();
        assert_eq!(from_build, DELAY_LOAD_DLLS);
    }

    #[test]
    fn fecha_utc() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(1_796_479_389), "2026-12-05T14:03:09Z");
        assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc_now().len(), 20);
    }

    #[test]
    fn fotografia_valida_para_el_contrato() {
        let exe = std::env::current_exe().ok();
        for product in [Product::Installer, Product::Service] {
            let info = collect(product, exe.as_deref());
            assert!(info.os_major >= 10);
            if product == Product::Service {
                assert!(!info.rdp);
            }
            let event = crate::contract::event(0, 0, "start", "start", info.data());
            let canon = crate::contract::canon_event(&event, &crate::scrub::Scrubber::common());
            assert!(canon.is_some(), "start fuera de contrato");
        }
    }
}
