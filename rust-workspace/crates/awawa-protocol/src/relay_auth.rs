//! Autenticación mutua entre terminal y relay (`support-relay/2`) mediante SPAKE2 ligada al
//! exportador de material de clave de TLS 1.3.
//!
//! Secuencia en el único flujo bidireccional, antes de cualquier `Register` o `Lookup`:
//! 1. Terminal → Relay: [`RelayAuthHello`] (`client_nonce` de 32 bytes; no revela ID ni rol).
//! 2. Relay → Terminal: [`RelayAuthChallengeReply::Challenge`] (`kdf`, `salt`, `spake_msg`) o
//!    [`RelayAuthChallengeReply::RateLimited`]. El relay usa su clave derivada almacenada; no
//!    ejecuta el KDF.
//! 3. Terminal → Relay: [`RelayAuthConfirm`] (`spake_msg`, `client_confirmation`). La terminal
//!    valida el perfil KDF antes de derivar y confirma primero.
//! 4. Relay → Terminal: [`RelayAuthResult::Authenticated`] (`server_confirmation`) o
//!    [`RelayAuthResult::Rejected`].
//!
//! Módulo puro: sin red, sin E/S y sin dependencia de Argon2 (el KDF se inyecta).

use std::fmt;

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Spake2};
use zeroize::Zeroizing;

use crate::credentials::CredentialsError;
use crate::pake_core::{
    WireKdfParams, hkdf_expand_32, hmac_sha256, os_random_bytes, spake2_finish, spake2_start_a,
    spake2_start_b, update_lp, verify_hmac_sha256,
};
use crate::unattended::{
    PRODUCTION_ARGON2ID_M_COST_KIB, PRODUCTION_ARGON2ID_P_COST, PRODUCTION_ARGON2ID_T_COST,
};

/// Etiqueta para `Connection::export_keying_material` en TLS 1.3.
pub const RELAY_TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-support-relay-v2-auth";
/// Contexto para `Connection::export_keying_material` en TLS 1.3.
pub const RELAY_TLS_EXPORTER_CONTEXT: &[u8] = b"support-relay/2";

const RELAY_ID_TERMINAL: &[u8] = b"support-relay/2 terminal";
const RELAY_ID_SERVER: &[u8] = b"support-relay/2 relay";

const TRANSCRIPT_LABEL: &[u8] = b"support-relay/2 auth transcript";
const INFO_CONFIRM_TERMINAL: &[u8] = b"support-relay/2 confirm terminal->relay";
const INFO_CONFIRM_RELAY: &[u8] = b"support-relay/2 confirm relay->terminal";

/// Único perfil KDF aceptado en producción para la contraseña del relay: Argon2id 19 MiB, t=2, p=1.
pub const RELAY_PRODUCTION_KDF: WireKdfParams = WireKdfParams::Argon2id {
    m_cost_kib: PRODUCTION_ARGON2ID_M_COST_KIB,
    t_cost: PRODUCTION_ARGON2ID_T_COST,
    p_cost: PRODUCTION_ARGON2ID_P_COST,
};

/// Perfil KDF reducido exclusivo de pruebas (`test` o feature `test-support`).
/// Nunca se compila en binarios de producción.
#[cfg(any(test, feature = "test-support"))]
pub const RELAY_TEST_KDF: WireKdfParams = WireKdfParams::Argon2id {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

/// Genera un `salt` aleatorio de 16 bytes con el CSPRNG del sistema operativo.
pub fn generate_salt() -> Result<[u8; 16], CredentialsError> {
    os_random_bytes::<16>()
}

/// Genera un nonce aleatorio de 32 bytes con el CSPRNG del sistema operativo.
pub fn generate_nonce() -> Result<[u8; 32], CredentialsError> {
    os_random_bytes::<32>()
}

/// Vuelo 1 (Terminal → Relay): nonce aleatorio de 32 bytes. No revela ID ni rol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAuthHello {
    pub client_nonce: [u8; 32],
}

/// Vuelo 2 (Relay → Terminal): desafío SPAKE2 o límite de intentos/capacidad.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayAuthChallengeReply {
    Challenge {
        kdf: WireKdfParams,
        salt: [u8; 16],
        spake_msg: Vec<u8>,
    },
    RateLimited {
        retry_after_secs: u32,
    },
}

/// Vuelo 3 (Terminal → Relay): mensaje SPAKE2 de la terminal y su MAC de confirmación.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAuthConfirm {
    pub spake_msg: Vec<u8>,
    pub client_confirmation: [u8; 32],
}

/// Vuelo 4 (Relay → Terminal): confirmación del relay o rechazo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayAuthResult {
    Authenticated { server_confirmation: [u8; 32] },
    Rejected,
}

/// Resultado del relay al verificar el vuelo 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayServerOutcome {
    Authenticated { reply: RelayAuthResult },
    Rejected { reply: RelayAuthResult },
}

/// Errores del intercambio de autenticación del relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayAuthError {
    Rng(CredentialsError),
    RateLimited { retry_after_secs: u32 },
    UnsupportedKdfProfile,
    KdfFailed(String),
    MalformedChallenge,
    Rejected,
    ServerConfirmationFailed,
}

impl fmt::Display for RelayAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rng(e) => write!(f, "fallo del CSPRNG: {e}"),
            Self::RateLimited { retry_after_secs } => {
                write!(
                    f,
                    "relay limito los intentos; reintentar en {retry_after_secs} s"
                )
            }
            Self::UnsupportedKdfProfile => {
                f.write_str("perfil KDF del relay no permitido por la politica")
            }
            Self::KdfFailed(msg) => write!(f, "fallo al derivar clave del relay: {msg}"),
            Self::MalformedChallenge => f.write_str("desafio de autenticacion del relay invalido"),
            Self::Rejected => f.write_str("el relay rechazo la contrasena"),
            Self::ServerConfirmationFailed => {
                f.write_str("el relay no demostro conocer la contrasena")
            }
        }
    }
}

impl std::error::Error for RelayAuthError {}

/// Calcula el transcript del intercambio `support-relay/2`:
/// `SHA-256(etiqueta || tls_exporter || client_nonce || lp(postcard(kdf)) || salt || lp(relay_spake) || lp(terminal_spake))`.
pub(crate) fn relay_transcript(
    tls_exporter: &[u8; 32],
    client_nonce: &[u8; 32],
    kdf: WireKdfParams,
    salt: &[u8; 16],
    relay_spake_msg: &[u8],
    terminal_spake_msg: &[u8],
) -> [u8; 32] {
    let kdf_bytes = kdf.to_postcard_bytes();
    let mut h = Sha256::new();
    h.update(TRANSCRIPT_LABEL);
    h.update(tls_exporter);
    h.update(client_nonce);
    update_lp(&mut h, &kdf_bytes);
    h.update(salt);
    update_lp(&mut h, relay_spake_msg);
    update_lp(&mut h, terminal_spake_msg);
    h.finalize().into()
}

struct RelayAuthKeys {
    transcript: [u8; 32],
    confirm_terminal: Zeroizing<[u8; 32]>,
    confirm_relay: Zeroizing<[u8; 32]>,
}

impl RelayAuthKeys {
    fn derive(spake_key: &[u8], transcript: [u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(&transcript), spake_key);
        Self {
            transcript,
            confirm_terminal: hkdf_expand_32(&hk, INFO_CONFIRM_TERMINAL),
            confirm_relay: hkdf_expand_32(&hk, INFO_CONFIRM_RELAY),
        }
    }

    fn terminal_confirmation(&self) -> [u8; 32] {
        hmac_sha256(&self.confirm_terminal, &self.transcript)
    }

    fn relay_confirmation(&self) -> [u8; 32] {
        hmac_sha256(&self.confirm_relay, &self.transcript)
    }

    fn verify_terminal(&self, tag: &[u8; 32]) -> bool {
        verify_hmac_sha256(&self.confirm_terminal, &self.transcript, tag)
    }

    fn verify_relay(&self, tag: &[u8; 32]) -> bool {
        verify_hmac_sha256(&self.confirm_relay, &self.transcript, tag)
    }
}

// ---------------------------------------------------------------------------------------------
// Terminal (rol A)
// ---------------------------------------------------------------------------------------------

/// Estado de la terminal tras enviar el vuelo 1 (`RelayAuthHello`).
pub struct RelayTerminalAuth {
    tls_exporter: [u8; 32],
    client_nonce: [u8; 32],
    expected_kdf: WireKdfParams,
}

/// Estado de la terminal tras enviar el vuelo 3 (`RelayAuthConfirm`), esperando el vuelo 4.
pub struct RelayTerminalAwaitingResult {
    keys: RelayAuthKeys,
}

impl RelayTerminalAuth {
    /// Inicia el intercambio con el exportador TLS 1.3 de la conexión concreta y el perfil KDF de
    /// producción.
    pub fn start(tls_exporter: [u8; 32]) -> Result<(Self, RelayAuthHello), RelayAuthError> {
        let client_nonce = generate_nonce().map_err(RelayAuthError::Rng)?;
        Ok(Self::start_with_nonce(tls_exporter, client_nonce))
    }

    /// Variante determinista para pruebas con nonce conocido.
    pub fn start_with_nonce(
        tls_exporter: [u8; 32],
        client_nonce: [u8; 32],
    ) -> (Self, RelayAuthHello) {
        (
            Self {
                tls_exporter,
                client_nonce,
                expected_kdf: RELAY_PRODUCTION_KDF,
            },
            RelayAuthHello { client_nonce },
        )
    }

    /// Solo pruebas / `test-support`: permite fijar un perfil KDF esperado distinto (p. ej.
    /// [`RELAY_TEST_KDF`]).
    #[cfg(any(test, feature = "test-support"))]
    pub fn start_with_expected_kdf(
        tls_exporter: [u8; 32],
        expected_kdf: WireKdfParams,
    ) -> Result<(Self, RelayAuthHello), RelayAuthError> {
        let client_nonce = generate_nonce().map_err(RelayAuthError::Rng)?;
        Ok((
            Self {
                tls_exporter,
                client_nonce,
                expected_kdf,
            },
            RelayAuthHello { client_nonce },
        ))
    }

    /// Procesa el vuelo 2 del relay. Valida el perfil KDF **antes** de invocar `derive_dk`, de modo
    /// que un relay hostil no puede forzar reservas de memoria ni parámetros distintos de la
    /// política.
    pub fn handle_challenge<F>(
        self,
        reply: &RelayAuthChallengeReply,
        derive_dk: F,
    ) -> Result<(RelayTerminalAwaitingResult, RelayAuthConfirm), RelayAuthError>
    where
        F: FnOnce(WireKdfParams, &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, RelayAuthError>,
    {
        let (kdf, salt, relay_spake_msg) = match reply {
            RelayAuthChallengeReply::RateLimited { retry_after_secs } => {
                return Err(RelayAuthError::RateLimited {
                    retry_after_secs: *retry_after_secs,
                });
            }
            RelayAuthChallengeReply::Challenge {
                kdf,
                salt,
                spake_msg,
            } => (*kdf, *salt, spake_msg.as_slice()),
        };

        if kdf != self.expected_kdf {
            return Err(RelayAuthError::UnsupportedKdfProfile);
        }

        let dk = derive_dk(kdf, &salt)?;
        let (spake, terminal_spake_msg) =
            spake2_start_a(dk.as_slice(), RELAY_ID_TERMINAL, RELAY_ID_SERVER);
        let shared = spake2_finish(spake, relay_spake_msg)
            .map_err(|()| RelayAuthError::MalformedChallenge)?;

        let transcript = relay_transcript(
            &self.tls_exporter,
            &self.client_nonce,
            kdf,
            &salt,
            relay_spake_msg,
            &terminal_spake_msg,
        );
        let keys = RelayAuthKeys::derive(shared.as_slice(), transcript);
        let confirm = RelayAuthConfirm {
            spake_msg: terminal_spake_msg,
            client_confirmation: keys.terminal_confirmation(),
        };
        Ok((RelayTerminalAwaitingResult { keys }, confirm))
    }
}

impl RelayTerminalAwaitingResult {
    /// Verifica el vuelo 4 del relay en tiempo constante. Solo tras `Ok(())` la terminal puede
    /// enviar `Register` o `Lookup`.
    pub fn verify_server(self, result: &RelayAuthResult) -> Result<(), RelayAuthError> {
        match result {
            RelayAuthResult::Rejected => Err(RelayAuthError::Rejected),
            RelayAuthResult::Authenticated {
                server_confirmation,
            } => {
                if self.keys.verify_relay(server_confirmation) {
                    Ok(())
                } else {
                    Err(RelayAuthError::ServerConfirmationFailed)
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Relay (rol B)
// ---------------------------------------------------------------------------------------------

/// Estado del relay tras enviar el vuelo 2 (`RelayAuthChallengeReply::Challenge`).
pub struct RelayServerAuth {
    tls_exporter: [u8; 32],
    client_nonce: [u8; 32],
    kdf: WireKdfParams,
    salt: [u8; 16],
    relay_spake_msg: Vec<u8>,
    spake: Spake2<Ed25519Group>,
}

impl RelayServerAuth {
    /// Responde al vuelo 1 usando la clave derivada `dk` almacenada en el verificador del relay
    /// (nunca ejecuta el KDF).
    pub fn respond(
        tls_exporter: [u8; 32],
        hello: &RelayAuthHello,
        kdf: WireKdfParams,
        salt: [u8; 16],
        dk: &[u8; 32],
    ) -> (Self, RelayAuthChallengeReply) {
        let (spake, relay_spake_msg) = spake2_start_b(dk, RELAY_ID_TERMINAL, RELAY_ID_SERVER);
        let reply = RelayAuthChallengeReply::Challenge {
            kdf,
            salt,
            spake_msg: relay_spake_msg.clone(),
        };
        (
            Self {
                tls_exporter,
                client_nonce: hello.client_nonce,
                kdf,
                salt,
                relay_spake_msg,
                spake,
            },
            reply,
        )
    }

    /// Verifica el vuelo 3 en tiempo constante y produce el vuelo 4.
    pub fn verify_client(self, confirm: &RelayAuthConfirm) -> RelayServerOutcome {
        let Ok(shared) = spake2_finish(self.spake, &confirm.spake_msg) else {
            return RelayServerOutcome::Rejected {
                reply: RelayAuthResult::Rejected,
            };
        };
        let transcript = relay_transcript(
            &self.tls_exporter,
            &self.client_nonce,
            self.kdf,
            &self.salt,
            &self.relay_spake_msg,
            &confirm.spake_msg,
        );
        let keys = RelayAuthKeys::derive(shared.as_slice(), transcript);
        if keys.verify_terminal(&confirm.client_confirmation) {
            RelayServerOutcome::Authenticated {
                reply: RelayAuthResult::Authenticated {
                    server_confirmation: keys.relay_confirmation(),
                },
            }
        } else {
            RelayServerOutcome::Rejected {
                reply: RelayAuthResult::Rejected,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{decode_message, encode_message};

    fn fake_dk(seed: u8) -> Zeroizing<[u8; 32]> {
        Zeroizing::new([seed; 32])
    }

    fn wire<T: Serialize + serde::de::DeserializeOwned>(v: &T) -> T {
        let bytes = encode_message(v).expect("encode");
        decode_message(&bytes).expect("decode")
    }

    #[test]
    fn transcript_vector_is_fixed_and_sensitive_to_every_field() {
        let exporter = [0x11u8; 32];
        let nonce = [0x22u8; 32];
        let salt = [0x33u8; 16];
        let relay_msg = [0x44u8; 33];
        let term_msg = [0x55u8; 33];

        let t1 = relay_transcript(
            &exporter,
            &nonce,
            RELAY_PRODUCTION_KDF,
            &salt,
            &relay_msg,
            &term_msg,
        );
        // Recomputar explícitamente según la especificación de la sección 4.1.
        let kdf_bytes = postcard::to_allocvec(&RELAY_PRODUCTION_KDF).unwrap();
        let mut h = Sha256::new();
        h.update(b"support-relay/2 auth transcript");
        h.update(exporter);
        h.update(nonce);
        h.update((kdf_bytes.len() as u64).to_be_bytes());
        h.update(&kdf_bytes);
        h.update(salt);
        h.update((relay_msg.len() as u64).to_be_bytes());
        h.update(relay_msg);
        h.update((term_msg.len() as u64).to_be_bytes());
        h.update(term_msg);
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(t1, expected);

        // Sensibilidad a cada campo.
        assert_ne!(
            t1,
            relay_transcript(
                &[0x12u8; 32],
                &nonce,
                RELAY_PRODUCTION_KDF,
                &salt,
                &relay_msg,
                &term_msg
            )
        );
        assert_ne!(
            t1,
            relay_transcript(
                &exporter,
                &[0x23u8; 32],
                RELAY_PRODUCTION_KDF,
                &salt,
                &relay_msg,
                &term_msg
            )
        );
        assert_ne!(
            t1,
            relay_transcript(
                &exporter,
                &nonce,
                RELAY_TEST_KDF,
                &salt,
                &relay_msg,
                &term_msg
            )
        );
        assert_ne!(
            t1,
            relay_transcript(
                &exporter,
                &nonce,
                RELAY_PRODUCTION_KDF,
                &[0x34u8; 16],
                &relay_msg,
                &term_msg
            )
        );
        assert_ne!(
            t1,
            relay_transcript(
                &exporter,
                &nonce,
                RELAY_PRODUCTION_KDF,
                &salt,
                &[0x45u8; 33],
                &term_msg
            )
        );
        assert_ne!(
            t1,
            relay_transcript(
                &exporter,
                &nonce,
                RELAY_PRODUCTION_KDF,
                &salt,
                &relay_msg,
                &[0x56u8; 33]
            )
        );
    }

    #[test]
    fn round_trip_succeeds_and_never_exposes_dk_on_wire() {
        let exporter = [0xAA; 32];
        let salt = [0xBB; 16];
        let dk = fake_dk(0x77);

        let (term, hello) = RelayTerminalAuth::start(exporter).unwrap();
        let hello_bytes = encode_message(&hello).unwrap();
        let hello_rx: RelayAuthHello = decode_message(&hello_bytes).unwrap();

        let (srv, challenge) =
            RelayServerAuth::respond(exporter, &hello_rx, RELAY_PRODUCTION_KDF, salt, &dk);
        let challenge_bytes = encode_message(&challenge).unwrap();
        let challenge_rx: RelayAuthChallengeReply = decode_message(&challenge_bytes).unwrap();

        let (term_wait, confirm) = term
            .handle_challenge(&challenge_rx, |_, _| Ok(dk.clone()))
            .unwrap();
        let confirm_bytes = encode_message(&confirm).unwrap();
        let confirm_rx: RelayAuthConfirm = decode_message(&confirm_bytes).unwrap();

        let outcome = srv.verify_client(&confirm_rx);
        let reply = match outcome {
            RelayServerOutcome::Authenticated { reply } => reply,
            RelayServerOutcome::Rejected { .. } => panic!("debe autenticar"),
        };
        let reply_bytes = encode_message(&reply).unwrap();
        let reply_rx: RelayAuthResult = decode_message(&reply_bytes).unwrap();
        term_wait.verify_server(&reply_rx).unwrap();

        // Ninguna trama contiene dk.
        for frame in [&hello_bytes, &challenge_bytes, &confirm_bytes, &reply_bytes] {
            assert!(!frame.windows(dk.len()).any(|w| w == dk.as_slice()));
        }
    }

    #[test]
    fn mismatched_tls_exporter_fails_both_confirmations() {
        let salt = [0x10; 16];
        let dk = fake_dk(0x55);

        let (term, hello) = RelayTerminalAuth::start([0x01; 32]).unwrap();
        let (srv, challenge) =
            RelayServerAuth::respond([0x02; 32], &wire(&hello), RELAY_PRODUCTION_KDF, salt, &dk);
        let (term_wait, confirm) = term
            .handle_challenge(&wire(&challenge), |_, _| Ok(dk.clone()))
            .unwrap();

        match srv.verify_client(&wire(&confirm)) {
            RelayServerOutcome::Rejected { reply } => {
                assert_eq!(reply, RelayAuthResult::Rejected);
                assert_eq!(
                    term_wait.verify_server(&wire(&reply)),
                    Err(RelayAuthError::Rejected)
                );
            }
            RelayServerOutcome::Authenticated { .. } => {
                panic!("exportador distinto debe rechazar")
            }
        }
    }

    #[test]
    fn non_production_kdf_is_rejected_before_deriving() {
        let exporter = [0xAA; 32];
        let salt = [0xBB; 16];
        let dk = fake_dk(0x77);
        let mut derived = false;

        let (term, hello) = RelayTerminalAuth::start(exporter).unwrap();
        let (_, challenge) = RelayServerAuth::respond(exporter, &hello, RELAY_TEST_KDF, salt, &dk);

        let err = term
            .handle_challenge(&challenge, |_, _| {
                derived = true;
                Ok(dk.clone())
            })
            .err()
            .expect("debe rechazar perfil KDF no permitido");
        assert_eq!(err, RelayAuthError::UnsupportedKdfProfile);
        assert!(!derived, "no debe invocar el KDF si el perfil es invalido");
    }

    #[test]
    fn forged_swapped_and_replayed_confirmations_fail() {
        let exporter = [0xCC; 32];
        let salt = [0xDD; 16];
        let dk = fake_dk(0x33);

        // 1. Confirmación falsificada del cliente.
        let (term, hello) = RelayTerminalAuth::start(exporter).unwrap();
        let (srv, challenge) =
            RelayServerAuth::respond(exporter, &hello, RELAY_PRODUCTION_KDF, salt, &dk);
        let (term_wait, mut confirm) = term
            .handle_challenge(&challenge, |_, _| Ok(dk.clone()))
            .unwrap();
        confirm.client_confirmation[0] ^= 0xFF;
        assert!(matches!(
            srv.verify_client(&confirm),
            RelayServerOutcome::Rejected { .. }
        ));

        // 2. Confirmación del cliente devuelta como si fuera la del servidor (intercambio de dirección).
        let (term2, hello2) = RelayTerminalAuth::start(exporter).unwrap();
        let (srv2, challenge2) =
            RelayServerAuth::respond(exporter, &hello2, RELAY_PRODUCTION_KDF, salt, &dk);
        let (term_wait2, confirm2) = term2
            .handle_challenge(&challenge2, |_, _| Ok(dk.clone()))
            .unwrap();
        let swapped_server_reply = RelayAuthResult::Authenticated {
            server_confirmation: confirm2.client_confirmation,
        };
        assert_eq!(
            term_wait2.verify_server(&swapped_server_reply),
            Err(RelayAuthError::ServerConfirmationFailed)
        );

        // 3. Confirmación legítima de una sesión repetida en otra sesión distinta.
        let RelayServerOutcome::Authenticated { reply: real_reply } = srv2.verify_client(&confirm2)
        else {
            panic!("debe autenticar sesion 2");
        };
        assert_eq!(
            term_wait.verify_server(&real_reply),
            Err(RelayAuthError::ServerConfirmationFailed)
        );
    }

    #[test]
    fn rate_limited_and_malformed_spake_are_handled_cleanly() {
        let exporter = [0xEE; 32];
        let (term, _) = RelayTerminalAuth::start(exporter).unwrap();
        let err = term
            .handle_challenge(
                &RelayAuthChallengeReply::RateLimited {
                    retry_after_secs: 5,
                },
                |_, _| panic!("no debe derivar"),
            )
            .err()
            .unwrap();
        assert_eq!(
            err,
            RelayAuthError::RateLimited {
                retry_after_secs: 5
            }
        );

        let (term2, hello2) = RelayTerminalAuth::start(exporter).unwrap();
        let (srv, _) = RelayServerAuth::respond(
            exporter,
            &hello2,
            RELAY_PRODUCTION_KDF,
            [0x01; 16],
            &fake_dk(0x22),
        );
        let bad_challenge = RelayAuthChallengeReply::Challenge {
            kdf: RELAY_PRODUCTION_KDF,
            salt: [0x01; 16],
            spake_msg: vec![0xFF; 5],
        };
        assert_eq!(
            term2
                .handle_challenge(&bad_challenge, |_, _| Ok(fake_dk(0x22)))
                .err(),
            Some(RelayAuthError::MalformedChallenge)
        );
        let bad_confirm = RelayAuthConfirm {
            spake_msg: vec![0x00; 3],
            client_confirmation: [0u8; 32],
        };
        assert!(matches!(
            srv.verify_client(&bad_confirm),
            RelayServerOutcome::Rejected { .. }
        ));
    }
}
