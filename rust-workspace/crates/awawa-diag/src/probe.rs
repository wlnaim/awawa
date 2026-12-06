//! Sondas `dxgi_adapters` (DXGI cargada solo desde System32, vtable a mano) y `exe_hash`
//! (SHA-256 del ejecutable).

use core::ffi::c_void;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::json::Value;
use crate::sys::{symbol, system_library};

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const IID_IDXGI_FACTORY1: Guid = Guid {
    data1: 0x770a_ae78,
    data2: 0xf26f,
    data3: 0x4dba,
    data4: [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87],
};

#[repr(C)]
struct AdapterDesc1 {
    description: [u16; 128],
    vendor: u32,
    device: u32,
    subsys: u32,
    revision: u32,
    dedicated_video: usize,
    dedicated_system: usize,
    shared_system: usize,
    luid_low: u32,
    luid_high: i32,
    flags: u32,
}

// Indices de vtable: IUnknown 0..=2, IDXGIObject 3..=6, IDXGIFactory 7..=11, IDXGIFactory1 12..=13;
// IDXGIAdapter 7..=9, IDXGIAdapter1 10.
const RELEASE: usize = 2;
const FACTORY1_ENUM_ADAPTERS1: usize = 12;
const ADAPTER1_GET_DESC1: usize = 10;
const DXGI_ERROR_NOT_FOUND: u32 = 0x887A_0002;
const DXGI_ADAPTER_FLAG_SOFTWARE: u32 = 2;
const MAX_ADAPTERS: u32 = 8;

pub(crate) struct Adapter {
    pub desc: String,
    pub vendor: u32,
    pub device: u32,
    pub vram_mb: u32,
    pub software: bool,
}

pub(crate) enum Dxgi {
    Adapters(Vec<Adapter>),
    /// HRESULT del fallo, como entero sin signo.
    Failed(u32),
}

impl Dxgi {
    pub(crate) fn data(&self) -> Vec<(&'static str, Value)> {
        match self {
            Dxgi::Adapters(list) => vec![(
                "adapters",
                Value::Arr(
                    list.iter()
                        .map(|a| {
                            Value::obj(vec![
                                ("desc", Value::str(&a.desc)),
                                ("vendor", Value::Int(a.vendor.into())),
                                ("device", Value::Int(a.device.into())),
                                ("vram_mb", Value::Int(a.vram_mb.into())),
                                ("software", Value::Bool(a.software)),
                            ])
                        })
                        .collect(),
                ),
            )],
            Dxgi::Failed(hr) => vec![
                ("adapters", Value::Arr(Vec::new())),
                ("hr", Value::Int((*hr).into())),
            ],
        }
    }
}

/// HRESULT_FROM_WIN32 del ultimo error del hilo.
fn last_error_hr() -> u32 {
    let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
    if code == 0 {
        0x8000_4005
    } else {
        0x8007_0000 | (code & 0xFFFF)
    }
}

/// Puntero COM que se libera al soltarse.
struct Com(*mut c_void);

impl Com {
    /// # Safety
    /// `index` debe ser una entrada valida de la vtable de la interfaz de `self`.
    unsafe fn slot(&self, index: usize) -> *const c_void {
        // SAFETY: un objeto COM empieza por el puntero a su vtable; el llamador garantiza el indice.
        unsafe { *(*(self.0 as *const *const *const c_void)).add(index) }
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        // SAFETY: IUnknown::Release sobre un puntero valido; una sola vez.
        unsafe {
            let release = core::mem::transmute::<
                *const c_void,
                unsafe extern "system" fn(*mut c_void) -> u32,
            >(self.slot(RELEASE));
            release(self.0);
        }
    }
}

/// Adaptadores DXGI (hasta 8) o el HRESULT del fallo.
pub(crate) fn dxgi() -> Dxgi {
    type CreateFactory1 = unsafe extern "system" fn(*const Guid, *mut *mut c_void) -> i32;
    type EnumAdapters1 = unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32;
    type GetDesc1 = unsafe extern "system" fn(*mut c_void, *mut AdapterDesc1) -> i32;

    let Some(module) = system_library("dxgi.dll") else {
        return Dxgi::Failed(last_error_hr());
    };
    // SAFETY: firma de CreateDXGIFactory1.
    let Some(create) = (unsafe { symbol::<CreateFactory1>(module, c"CreateDXGIFactory1") }) else {
        return Dxgi::Failed(0x8007_007F);
    };
    let mut raw = core::ptr::null_mut();
    // SAFETY: IID documentado; destino valido.
    let hr = unsafe { create(&IID_IDXGI_FACTORY1, &mut raw) };
    if hr < 0 || raw.is_null() {
        return Dxgi::Failed(hr as u32);
    }
    let factory = Com(raw);
    let mut adapters = Vec::new();
    for index in 0..MAX_ADAPTERS {
        let mut raw = core::ptr::null_mut();
        // SAFETY: IDXGIFactory1 valido; indice de su vtable (SDK); destino valido.
        let hr = unsafe {
            let enum_adapters = core::mem::transmute::<*const c_void, EnumAdapters1>(
                factory.slot(FACTORY1_ENUM_ADAPTERS1),
            );
            enum_adapters(factory.0, index, &mut raw)
        };
        if hr as u32 == DXGI_ERROR_NOT_FOUND {
            break;
        }
        if hr < 0 || raw.is_null() {
            if adapters.is_empty() {
                return Dxgi::Failed(hr as u32);
            }
            break;
        }
        let adapter = Com(raw);
        // SAFETY: estructura POD; la llena GetDesc1.
        let mut desc: AdapterDesc1 = unsafe { core::mem::zeroed() };
        // SAFETY: IDXGIAdapter1 valido; indice de su vtable (SDK); destino valido.
        let hr = unsafe {
            let get_desc =
                core::mem::transmute::<*const c_void, GetDesc1>(adapter.slot(ADAPTER1_GET_DESC1));
            get_desc(adapter.0, &mut desc)
        };
        if hr < 0 {
            continue;
        }
        let end = desc.description.iter().position(|c| *c == 0).unwrap_or(128);
        adapters.push(Adapter {
            desc: String::from_utf16_lossy(&desc.description[..end]),
            vendor: desc.vendor,
            device: desc.device,
            vram_mb: u32::try_from(desc.dedicated_video / (1024 * 1024)).unwrap_or(u32::MAX),
            software: desc.flags & DXGI_ADAPTER_FLAG_SOFTWARE != 0,
        });
    }
    Dxgi::Adapters(adapters)
}

/// SHA-256 del archivo en hexadecimal en minusculas.
pub(crate) fn sha256_hex(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{canon_event, event};
    use crate::scrub::Scrubber;

    #[test]
    fn sonda_dxgi_dentro_del_contrato() {
        let result = dxgi();
        let e = event(3, 31, "probe", "dxgi_adapters", result.data());
        assert!(canon_event(&e, &Scrubber::common()).is_some());
    }

    #[test]
    fn muestras_dxgi_y_hash() {
        let ok = Dxgi::Adapters(vec![
            Adapter {
                desc: "NVIDIA GeForce RTX 4060".into(),
                vendor: 4318,
                device: 10080,
                vram_mb: 8188,
                software: false,
            },
            Adapter {
                desc: "Microsoft Basic Render Driver".into(),
                vendor: 5140,
                device: 140,
                vram_mb: 0,
                software: true,
            },
        ]);
        let sc = Scrubber::client("alice", "DESKTOP-EXAMPLE");
        let json = canon_event(&event(0, 31, "probe", "dxgi_adapters", ok.data()), &sc)
            .unwrap()
            .json;
        assert_eq!(
            json,
            r#"{"seq":0,"t_ms":31,"kind":"probe","name":"dxgi_adapters","data":{"adapters":[{"desc":"NVIDIA GeForce RTX 4060","vendor":4318,"device":10080,"vram_mb":8188,"software":false},{"desc":"Microsoft Basic Render Driver","vendor":5140,"device":140,"vram_mb":0,"software":true}]}}"#
        );
        let failed = canon_event(
            &event(
                0,
                31,
                "probe",
                "dxgi_adapters",
                Dxgi::Failed(2_289_696_772).data(),
            ),
            &sc,
        )
        .unwrap()
        .json;
        assert_eq!(
            failed,
            r#"{"seq":0,"t_ms":31,"kind":"probe","name":"dxgi_adapters","data":{"adapters":[],"hr":2289696772}}"#
        );
        let exe = std::env::current_exe().unwrap();
        let hash = sha256_hex(&exe).unwrap();
        assert_eq!(hash.len(), 64);
        assert!(hash.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
    }
}
