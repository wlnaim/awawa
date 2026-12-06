//! Endpoint del colector fijado en compilacion (plan, seccion 4.3): `AWAWA_DIAG_ENDPOINT` y
//! `AWAWA_DIAG_KEY`, que `scripts\package.ps1` toma de `diag-collector\endpoint.txt`.
//!
//! - Las dos ausentes o vacias: envio desactivado (solo rastro local). Es el caso de las
//!   compilaciones de desarrollo y de `cargo test`.
//! - Presentes pero invalidas (contrato, seccion 9), o solo una de las dos: error de compilacion.
//!
//! Genera `diag_config.rs` en `OUT_DIR` con la constante `BUILD_ENDPOINT`.

use std::env;
use std::fs;
use std::path::PathBuf;

#[path = "src/endpoint.rs"]
mod endpoint;

fn read(name: &str) -> String {
    match env::var(name) {
        Ok(v) => v,
        Err(env::VarError::NotPresent) => String::new(),
        Err(env::VarError::NotUnicode(_)) => panic!("{name} no es texto valido"),
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/endpoint.rs");
    println!("cargo:rerun-if-env-changed=AWAWA_DIAG_ENDPOINT");
    println!("cargo:rerun-if-env-changed=AWAWA_DIAG_KEY");
    let url = read("AWAWA_DIAG_ENDPOINT");
    let key = read("AWAWA_DIAG_KEY");
    let code = match (url.is_empty(), key.is_empty()) {
        (true, true) => {
            "pub(crate) const BUILD_ENDPOINT: Option<BuildEndpoint> = None;\n".to_string()
        }
        (false, true) => panic!("AWAWA_DIAG_ENDPOINT esta definida pero AWAWA_DIAG_KEY no"),
        (true, false) => panic!("AWAWA_DIAG_KEY esta definida pero AWAWA_DIAG_ENDPOINT no"),
        (false, false) => {
            let parsed = endpoint::parse_endpoint(&url).unwrap_or_else(|| {
                panic!(
                    "AWAWA_DIAG_ENDPOINT invalido (contrato seccion 9: https://host[:puerto][/segmentos]/v1/events, \
                     hasta 256 caracteres, sin usuario, consulta ni fragmento): {url}"
                )
            });
            assert!(
                endpoint::valid_key(&key),
                "AWAWA_DIAG_KEY invalida (contrato seccion 9: de 16 a 64 caracteres de [A-Za-z0-9_-])"
            );
            format!(
                "pub(crate) const BUILD_ENDPOINT: Option<BuildEndpoint> = Some(BuildEndpoint {{ host: {:?}, port: {}, path: {:?}, key: {:?} }});\n",
                parsed.host, parsed.port, parsed.path, key
            )
        }
    };
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    fs::write(out_dir.join("diag_config.rs"), code).expect("escribir diag_config.rs");
}
