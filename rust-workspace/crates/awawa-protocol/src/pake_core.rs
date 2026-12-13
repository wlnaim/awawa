//! Primitivas compartidas de intercambio PAKE (SPAKE2 `Ed25519Group`), transcript SHA-256,
//! HKDF-SHA256, HMAC-SHA256 y tipo de cable de parámetros KDF.
//!
//! Módulo estrictamente interno al crate (`pub(crate)`): no expone una interfaz genérica con
//! etiquetas libres. Las interfaces públicas tipadas viven en `relay_auth` y `unattended_pake`,
//! con identidades, etiquetas de transcript y etiquetas HKDF distintas e incompatibles.

use hkdf::Hkdf;
use hkdf::hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use zeroize::Zeroizing;

use crate::credentials::{CredentialsError, PASSWORD_ALPHABET, fill_os_random};
use crate::handshake::SasCode;
use crate::unattended::{UnattendedError, VerifierKdfParams, validate_kdf_params};

type HmacSha256 = Hmac<Sha256>;

/// Parámetros de KDF en el cable (compartido por `relay_auth` y `unattended_pake`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireKdfParams {
    Pbkdf2HmacSha256 {
        iterations: u32,
    },
    Argon2id {
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    },
}

impl From<VerifierKdfParams> for WireKdfParams {
    fn from(params: VerifierKdfParams) -> Self {
        match params {
            VerifierKdfParams::Pbkdf2HmacSha256 { iterations } => {
                Self::Pbkdf2HmacSha256 { iterations }
            }
            VerifierKdfParams::Argon2id {
                m_cost_kib,
                t_cost,
                p_cost,
            } => Self::Argon2id {
                m_cost_kib,
                t_cost,
                p_cost,
            },
        }
    }
}

impl WireKdfParams {
    /// Convierte a [`VerifierKdfParams`] aplicando exactamente los mismos mínimos y topes que
    /// `PasswordVerifierRecord::from_bytes`.
    pub fn into_validated(self) -> Result<VerifierKdfParams, UnattendedError> {
        let params = match self {
            Self::Pbkdf2HmacSha256 { iterations } => {
                VerifierKdfParams::Pbkdf2HmacSha256 { iterations }
            }
            Self::Argon2id {
                m_cost_kib,
                t_cost,
                p_cost,
            } => VerifierKdfParams::Argon2id {
                m_cost_kib,
                t_cost,
                p_cost,
            },
        };
        validate_kdf_params(params)?;
        Ok(params)
    }

    /// Serialización canónica con postcard para el transcript.
    pub(crate) fn to_postcard_bytes(self) -> Vec<u8> {
        postcard::to_allocvec(&self).expect("la serializacion postcard de WireKdfParams no falla")
    }
}

/// Genera `N` bytes aleatorios con el CSPRNG del sistema operativo.
pub(crate) fn os_random_bytes<const N: usize>() -> Result<[u8; N], CredentialsError> {
    let mut out = [0u8; N];
    fill_os_random(&mut out)?;
    Ok(out)
}

/// Inicia SPAKE2 en el rol A (terminal / operador).
pub(crate) fn spake2_start_a(
    secret: &[u8],
    id_a: &[u8],
    id_b: &[u8],
) -> (Spake2<Ed25519Group>, Vec<u8>) {
    Spake2::<Ed25519Group>::start_a(
        &Password::new(secret),
        &Identity::new(id_a),
        &Identity::new(id_b),
    )
}

/// Inicia SPAKE2 en el rol B (relay / servicio).
pub(crate) fn spake2_start_b(
    secret: &[u8],
    id_a: &[u8],
    id_b: &[u8],
) -> (Spake2<Ed25519Group>, Vec<u8>) {
    Spake2::<Ed25519Group>::start_b(
        &Password::new(secret),
        &Identity::new(id_a),
        &Identity::new(id_b),
    )
}

/// Concluye SPAKE2 y envuelve la clave compartida en [`Zeroizing`].
pub(crate) fn spake2_finish(
    state: Spake2<Ed25519Group>,
    peer_msg: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ()> {
    state.finish(peer_msg).map(Zeroizing::new).map_err(|_| ())
}

/// Añade un bloque con prefijo de longitud de 8 bytes big-endian (`lp(bytes)`).
pub(crate) fn update_lp(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Expande 32 bytes con HKDF-SHA256 en un búfer [`Zeroizing`].
pub(crate) fn hkdf_expand_32(hk: &Hkdf<Sha256>, info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut())
        .expect("32 bytes es una longitud valida para HKDF-SHA256");
    out
}

/// Deriva el código SAS de 6 caracteres del alfabeto sin ambigüedades.
pub(crate) fn derive_sas(hk: &Hkdf<Sha256>, info: &[u8]) -> SasCode {
    let mut sas_raw = Zeroizing::new([0u8; 6]);
    hk.expand(info, sas_raw.as_mut())
        .expect("6 bytes es una longitud valida para HKDF-SHA256");
    let mut sas = [0u8; 6];
    for (dst, src) in sas.iter_mut().zip(sas_raw.iter()) {
        *dst = PASSWORD_ALPHABET[(src & 0x1F) as usize];
    }
    SasCode(sas)
}

/// Calcula HMAC-SHA256 de `data` con `key`.
pub(crate) fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key)
        .expect("HMAC acepta claves de cualquier longitud");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Verifica HMAC-SHA256 en tiempo constante.
pub(crate) fn verify_hmac_sha256(key: &[u8; 32], data: &[u8], tag: &[u8; 32]) -> bool {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key)
        .expect("HMAC acepta claves de cualquier longitud");
    mac.update(data);
    mac.verify_slice(tag).is_ok()
}
