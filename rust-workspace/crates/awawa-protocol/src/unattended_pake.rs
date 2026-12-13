//! Protocolo desatendido v2: autenticación mutua SPAKE2 sobre la clave derivada `dk` del
//! verificador del servicio. Ni la contraseña ni `dk` viajan por la red.
//!
//! Secuencia en el stream de control (tramas de `framing`, cuerpo postcard):
//! 1. Operador → Servicio: [`UnattendedHello`] con `protocol_version: 2` y `operator_ephemeral`
//!    como nonce aleatorio de 32 bytes.
//! 2. Servicio → Operador: [`UnattendedHelloReply::DerivedKeyChallenge`] (`kdf`, `salt`,
//!    `spake_msg`). El servicio nunca ejecuta el KDF.
//! 3. Operador → Servicio: [`UnattendedPakeConfirm`] (`spake_msg`, `operator_confirmation`).
//!    El operador valida `kdf` antes de derivar `dk` y confirma primero.
//! 4. Servicio → Operador: [`UnattendedPakeReply::Granted`] (`host_confirmation`) o
//!    [`UnattendedPakeReply::Rejected`] (`retry_after_secs`), en claro y genérico.
//!
//! Transcript:
//! `SHA-256(etiqueta v2 || lp(postcard(hello)) || lp(postcard(kdf)) || salt || lp(service_spake) || lp(operator_spake))`.

use std::time::{Duration, Instant};

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Spake2};
use zeroize::Zeroizing;

use crate::handshake::SasCode;
use crate::pake_core::{
    WireKdfParams, derive_sas, hkdf_expand_32, hmac_sha256, os_random_bytes, spake2_finish,
    spake2_start_a, spake2_start_b, update_lp, verify_hmac_sha256,
};
use crate::secure_channel::{Direction, SecureChannel};
use crate::unattended::{
    PasswordKdf, ThrottleScope, UnattendedAuthenticator, UnattendedAuthorization, UnattendedError,
    VERIFIER_DK_LEN, VERIFIER_SALT_LEN, VerifierKdfParams, VerifierSnapshot,
};
use crate::unattended_channel::{
    OperatorUnattendedSession, ServiceHelloRejection, ServiceUnattendedSession,
    UnattendedChannelError, UnattendedHello, UnattendedHelloReply,
};
use crate::video_channel::{VideoOpener, VideoSealer};

/// Versión del protocolo desatendido v2 (SPAKE2 sobre la clave derivada).
pub const UNATTENDED_PROTOCOL_VERSION_V2: u16 = 2;

const TRANSCRIPT_LABEL: &[u8] = b"support-protocol/v2 unattended pake transcript";
const INFO_CONFIRM_OPERATOR: &[u8] = b"support-protocol/v2 unattended confirm op->host";
const INFO_CONFIRM_HOST: &[u8] = b"support-protocol/v2 unattended confirm host->op";
const INFO_KEY_OPERATOR_TO_HOST: &[u8] = b"support-protocol/v2 unattended key op->host";
const INFO_KEY_HOST_TO_OPERATOR: &[u8] = b"support-protocol/v2 unattended key host->op";
const INFO_KEY_VIDEO_HOST_TO_OPERATOR: &[u8] = b"support-protocol/v2 unattended key video host->op";
const INFO_SAS: &[u8] = b"support-protocol/v2 unattended sas";
const INFO_FINGERPRINT: &[u8] = b"support-protocol/v2 unattended fingerprint";

const DUMMY_CHALLENGE_SALT: &[u8] = b"support-protocol/v2 dummy challenge";
const DUMMY_INFO_SALT: &[u8] = b"dummy-salt";
const DUMMY_INFO_DK: &[u8] = b"dummy-dk";

/// Vuelo 3 (Operador → Servicio): mensaje SPAKE2 del operador y confirmación HMAC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnattendedPakeConfirm {
    pub spake_msg: Vec<u8>,
    pub operator_confirmation: [u8; 32],
}

/// Vuelo 4 (Servicio → Operador): veredicto genérico en claro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnattendedPakeReply {
    Granted { host_confirmation: [u8; 32] },
    Rejected { retry_after_secs: Option<u32> },
}

/// Motivo interno de rechazo en el servicio (para auditoría; nunca se envía en claro al operador).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PakeRejectReason {
    InvalidPassword,
    Throttled {
        scope: ThrottleScope,
        retry_after: Duration,
    },
    /// El verificador cambió o se revocó entre el desafío y la confirmación (no cuenta intento).
    VerifierChanged,
    /// Acceso no configurado o revocado (desafío ficticio; sí cuenta intento).
    Disabled,
}

/// Resultado de concluir un intento desatendido v2 en el servicio.
#[derive(Debug)]
pub enum ServicePakeOutcome {
    Granted {
        session: ServiceUnattendedSession,
        authorization: UnattendedAuthorization,
        reply: UnattendedPakeReply,
    },
    Rejected {
        reason: PakeRejectReason,
        reply: UnattendedPakeReply,
    },
}

fn identities(target_id: u32) -> (String, String) {
    (
        format!("unattended-operator/{target_id:09}"),
        format!("unattended-service/{target_id:09}"),
    )
}

pub(crate) fn unattended_v2_transcript(
    hello: &UnattendedHello,
    kdf: WireKdfParams,
    salt: &[u8; VERIFIER_SALT_LEN],
    service_spake_msg: &[u8],
    operator_spake_msg: &[u8],
) -> [u8; 32] {
    let hello_bytes = postcard::to_allocvec(hello)
        .expect("la serializacion postcard de UnattendedHello no falla");
    let kdf_bytes = kdf.to_postcard_bytes();
    let mut h = Sha256::new();
    h.update(TRANSCRIPT_LABEL);
    update_lp(&mut h, &hello_bytes);
    update_lp(&mut h, &kdf_bytes);
    h.update(salt);
    update_lp(&mut h, service_spake_msg);
    update_lp(&mut h, operator_spake_msg);
    h.finalize().into()
}

struct V2SessionSecrets {
    transcript: [u8; 32],
    confirm_operator: Zeroizing<[u8; 32]>,
    confirm_host: Zeroizing<[u8; 32]>,
    key_operator_to_host: Zeroizing<[u8; 32]>,
    key_host_to_operator: Zeroizing<[u8; 32]>,
    key_video_host_to_operator: Zeroizing<[u8; 32]>,
    sas: SasCode,
    fingerprint: [u8; 8],
}

impl V2SessionSecrets {
    fn derive(spake_key: &[u8], transcript: [u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(&transcript), spake_key);
        let mut fingerprint = [0u8; 8];
        hk.expand(INFO_FINGERPRINT, &mut fingerprint)
            .expect("8 bytes es una longitud valida para HKDF-SHA256");
        Self {
            transcript,
            confirm_operator: hkdf_expand_32(&hk, INFO_CONFIRM_OPERATOR),
            confirm_host: hkdf_expand_32(&hk, INFO_CONFIRM_HOST),
            key_operator_to_host: hkdf_expand_32(&hk, INFO_KEY_OPERATOR_TO_HOST),
            key_host_to_operator: hkdf_expand_32(&hk, INFO_KEY_HOST_TO_OPERATOR),
            key_video_host_to_operator: hkdf_expand_32(&hk, INFO_KEY_VIDEO_HOST_TO_OPERATOR),
            sas: derive_sas(&hk, INFO_SAS),
            fingerprint,
        }
    }

    fn operator_confirmation(&self) -> [u8; 32] {
        hmac_sha256(&self.confirm_operator, &self.transcript)
    }

    fn host_confirmation(&self) -> [u8; 32] {
        hmac_sha256(&self.confirm_host, &self.transcript)
    }

    fn verify_operator(&self, tag: &[u8; 32]) -> bool {
        verify_hmac_sha256(&self.confirm_operator, &self.transcript, tag)
    }

    fn verify_host(&self, tag: &[u8; 32]) -> bool {
        verify_hmac_sha256(&self.confirm_host, &self.transcript, tag)
    }
}

fn derive_dummy_material(
    identity_seed: &[u8; 32],
) -> ([u8; VERIFIER_SALT_LEN], Zeroizing<[u8; VERIFIER_DK_LEN]>) {
    let hk = Hkdf::<Sha256>::new(Some(DUMMY_CHALLENGE_SALT), identity_seed);
    let mut salt = [0u8; VERIFIER_SALT_LEN];
    hk.expand(DUMMY_INFO_SALT, &mut salt)
        .expect("16 bytes es una longitud valida para HKDF-SHA256");
    let dk = hkdf_expand_32(&hk, DUMMY_INFO_DK);
    (salt, dk)
}

// ---------------------------------------------------------------------------------------------
// Operador (rol A)
// ---------------------------------------------------------------------------------------------

/// Operador v2: `UnattendedHello` enviado, esperando `DerivedKeyChallenge`.
pub struct OperatorUnattendedV2Handshake {
    hello: UnattendedHello,
}

/// Operador v2: `UnattendedPakeConfirm` enviado, esperando `UnattendedPakeReply`.
pub struct OperatorUnattendedV2AwaitingReply {
    secrets: V2SessionSecrets,
}

impl OperatorUnattendedV2Handshake {
    /// Inicia un handshake desatendido v2 (solo ID + contraseña, sin clave fijada del host).
    pub fn start(
        target_id: u32,
        operator_display_name: &str,
    ) -> Result<(Self, UnattendedHello), UnattendedChannelError> {
        let nonce = os_random_bytes::<32>().map_err(UnattendedChannelError::Rng)?;
        Ok(Self::start_with_nonce(
            target_id,
            operator_display_name,
            nonce,
        ))
    }

    /// Variante determinista para pruebas con nonce conocido.
    pub fn start_with_nonce(
        target_id: u32,
        operator_display_name: &str,
        nonce: [u8; 32],
    ) -> (Self, UnattendedHello) {
        let hello = UnattendedHello {
            protocol_version: UNATTENDED_PROTOCOL_VERSION_V2,
            target_id,
            operator_display_name: operator_display_name.to_owned(),
            operator_ephemeral: nonce,
        };
        (
            Self {
                hello: hello.clone(),
            },
            hello,
        )
    }

    /// Procesa el vuelo 2 del servicio. Valida `kdf` antes de derivar `dk`. Nunca cae a v1.
    pub fn handle_reply(
        self,
        reply: &UnattendedHelloReply,
        password: Zeroizing<String>,
        kdf: &dyn PasswordKdf,
    ) -> Result<(OperatorUnattendedV2AwaitingReply, UnattendedPakeConfirm), UnattendedChannelError>
    {
        let (wire_kdf, salt, service_spake_msg) = match reply {
            UnattendedHelloReply::UnsupportedProtocolVersion { supported } => {
                return Err(UnattendedChannelError::UnsupportedProtocolVersion {
                    supported: *supported,
                });
            }
            UnattendedHelloReply::Accepted { .. } => {
                return Err(UnattendedChannelError::Malformed);
            }
            UnattendedHelloReply::DerivedKeyChallenge {
                kdf,
                salt,
                spake_msg,
            } => (*kdf, *salt, spake_msg.as_slice()),
        };

        let validated_kdf = wire_kdf
            .into_validated()
            .map_err(|_| UnattendedChannelError::InvalidKdfParameters)?;

        let mut dk = Zeroizing::new([0u8; VERIFIER_DK_LEN]);
        kdf.derive(password.as_bytes(), &salt, validated_kdf, &mut dk)
            .map_err(|_| UnattendedChannelError::KdfFailed)?;
        drop(password);

        let (id_a, id_b) = identities(self.hello.target_id);
        let (spake, operator_spake_msg) =
            spake2_start_a(dk.as_slice(), id_a.as_bytes(), id_b.as_bytes());
        drop(dk);
        let shared = spake2_finish(spake, service_spake_msg)
            .map_err(|()| UnattendedChannelError::Malformed)?;

        let transcript = unattended_v2_transcript(
            &self.hello,
            wire_kdf,
            &salt,
            service_spake_msg,
            &operator_spake_msg,
        );
        let secrets = V2SessionSecrets::derive(shared.as_slice(), transcript);
        let confirm = UnattendedPakeConfirm {
            spake_msg: operator_spake_msg,
            operator_confirmation: secrets.operator_confirmation(),
        };
        Ok((OperatorUnattendedV2AwaitingReply { secrets }, confirm))
    }
}

impl OperatorUnattendedV2AwaitingReply {
    pub fn sas(&self) -> SasCode {
        self.secrets.sas
    }

    pub fn fingerprint(&self) -> [u8; 8] {
        self.secrets.fingerprint
    }

    /// Verifica el vuelo 4 del servicio y, si es válido, abre el canal AEAD y el video.
    pub fn handle_verdict(
        self,
        reply: &UnattendedPakeReply,
    ) -> Result<OperatorUnattendedSession, UnattendedChannelError> {
        match reply {
            UnattendedPakeReply::Rejected { retry_after_secs } => {
                Err(UnattendedChannelError::Rejected {
                    retry_after: retry_after_secs.map(|s| Duration::from_secs(u64::from(s))),
                })
            }
            UnattendedPakeReply::Granted { host_confirmation } => {
                if !self.secrets.verify_host(host_confirmation) {
                    return Err(UnattendedChannelError::HostConfirmationFailed);
                }
                let channel = SecureChannel::new(
                    &self.secrets.key_operator_to_host,
                    Direction::OperatorToHost,
                    &self.secrets.key_host_to_operator,
                    Direction::HostToOperator,
                );
                Ok(OperatorUnattendedSession {
                    sas: self.secrets.sas,
                    fingerprint: self.secrets.fingerprint,
                    channel,
                    video: VideoOpener::new(&self.secrets.key_video_host_to_operator),
                })
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Servicio (rol B) — API de dos fases sobre `UnattendedAuthenticator`
// ---------------------------------------------------------------------------------------------

/// Estado pendiente entre el vuelo 2 y el vuelo 3 en el servicio. Opaco fuera del crate:
/// ni `salt` ni `dk` salen de `awawa-protocol`. Se consume por valor al concluir.
pub struct PendingPakeAttempt {
    source: String,
    hello: UnattendedHello,
    wire_kdf: WireKdfParams,
    salt: [u8; VERIFIER_SALT_LEN],
    service_spake_msg: Vec<u8>,
    spake: Spake2<Ed25519Group>,
    /// `Some(snap)` si el desafío salió de un verificador habilitado; `None` si es un desafío
    /// ficticio (acceso no configurado o revocado).
    snapshot: Option<VerifierSnapshot>,
}

impl PendingPakeAttempt {
    /// Nombre que declaró el operador en el hello (sin sanear).
    pub fn operator_display_name(&self) -> &str {
        &self.hello.operator_display_name
    }

    /// Origen asociado al intento.
    pub fn source(&self) -> &str {
        &self.source
    }
}

impl UnattendedAuthenticator {
    /// Fase 1 (vuelo 2): valida el `hello` v2 y emite un `DerivedKeyChallenge` real (desde el
    /// verificador habilitado) o un desafío ficticio estable derivado de `identity_seed` si el
    /// acceso no está configurado o fue revocado. No ejecuta el KDF ni cuenta intento.
    pub fn begin_pake_v2(
        &self,
        source: &str,
        hello: &UnattendedHello,
        expected_target_id: u32,
        identity_seed: &[u8; 32],
    ) -> Result<(PendingPakeAttempt, UnattendedHelloReply), ServiceHelloRejection> {
        if hello.protocol_version != UNATTENDED_PROTOCOL_VERSION_V2 {
            return Err((
                UnattendedChannelError::UnsupportedProtocolVersion {
                    supported: UNATTENDED_PROTOCOL_VERSION_V2,
                },
                Some(UnattendedHelloReply::UnsupportedProtocolVersion {
                    supported: UNATTENDED_PROTOCOL_VERSION_V2,
                }),
            ));
        }
        if hello.target_id != expected_target_id {
            return Err((UnattendedChannelError::TargetMismatch, None));
        }

        let (id_a, id_b) = identities(hello.target_id);
        let (wire_kdf, salt, spake, service_spake_msg, snapshot) =
            if let Some(snap) = self.enabled_snapshot() {
                let wire_kdf = WireKdfParams::from(snap.params);
                let salt = snap.salt;
                let (spake, msg) = spake2_start_b(&snap.dk, id_a.as_bytes(), id_b.as_bytes());
                (wire_kdf, salt, spake, msg, Some(snap))
            } else {
                let (salt, dummy_dk) = derive_dummy_material(identity_seed);
                let wire_kdf = WireKdfParams::from(VerifierKdfParams::PRODUCTION);
                let (spake, msg) =
                    spake2_start_b(dummy_dk.as_slice(), id_a.as_bytes(), id_b.as_bytes());
                (wire_kdf, salt, spake, msg, None)
            };

        let reply = UnattendedHelloReply::DerivedKeyChallenge {
            kdf: wire_kdf,
            salt,
            spake_msg: service_spake_msg.clone(),
        };
        let pending = PendingPakeAttempt {
            source: source.to_owned(),
            hello: hello.clone(),
            wire_kdf,
            salt,
            service_spake_msg,
            spake,
            snapshot,
        };
        Ok((pending, reply))
    }

    /// Fase 2 (vuelo 3 → vuelo 4): consume `attempt` por valor, comprueba el límite de intentos,
    /// revalida que el verificador siga habilitado con la misma generación, `salt` y `dk` fijados
    /// en el desafío, y verifica la confirmación del operador.
    pub fn finish_pake_v2(
        &mut self,
        attempt: PendingPakeAttempt,
        confirm: &UnattendedPakeConfirm,
        now: Instant,
    ) -> ServicePakeOutcome {
        let PendingPakeAttempt {
            source,
            hello,
            wire_kdf,
            salt,
            service_spake_msg,
            spake,
            snapshot,
        } = attempt;

        // 1. Con la fuente bloqueada se responde Rejected { retry_after_secs } sin verificar.
        if let Err(UnattendedError::Throttled { scope, retry_after }) =
            self.check_throttle(&source, now)
        {
            let secs = u32::try_from(retry_after.as_secs().max(1)).unwrap_or(u32::MAX);
            return ServicePakeOutcome::Rejected {
                reason: PakeRejectReason::Throttled { scope, retry_after },
                reply: UnattendedPakeReply::Rejected {
                    retry_after_secs: Some(secs),
                },
            };
        }

        // 2. Desafío ficticio (no configurado o revocado): siempre Rejected y cuenta en el límite.
        let Some(snap) = snapshot else {
            self.record_pake_failure(&source, now);
            return ServicePakeOutcome::Rejected {
                reason: PakeRejectReason::Disabled,
                reply: UnattendedPakeReply::Rejected {
                    retry_after_secs: None,
                },
            };
        };

        // 3. Revalidación contra el estado actual del autenticador (posiblemente recargado del disco).
        if !self.matches_enabled_snapshot(&snap) {
            return ServicePakeOutcome::Rejected {
                reason: PakeRejectReason::VerifierChanged,
                reply: UnattendedPakeReply::Rejected {
                    retry_after_secs: None,
                },
            };
        }

        // 4. Completar SPAKE2 y verificar la confirmación del operador en tiempo constante.
        let Ok(shared) = spake2_finish(spake, &confirm.spake_msg) else {
            self.record_pake_failure(&source, now);
            return ServicePakeOutcome::Rejected {
                reason: PakeRejectReason::InvalidPassword,
                reply: UnattendedPakeReply::Rejected {
                    retry_after_secs: None,
                },
            };
        };

        let transcript = unattended_v2_transcript(
            &hello,
            wire_kdf,
            &salt,
            &service_spake_msg,
            &confirm.spake_msg,
        );
        let secrets = V2SessionSecrets::derive(shared.as_slice(), transcript);
        if !secrets.verify_operator(&confirm.operator_confirmation) {
            self.record_pake_failure(&source, now);
            return ServicePakeOutcome::Rejected {
                reason: PakeRejectReason::InvalidPassword,
                reply: UnattendedPakeReply::Rejected {
                    retry_after_secs: None,
                },
            };
        }

        let authorization = self.record_pake_success(&source, snap.generation, now);
        let channel = SecureChannel::new(
            &secrets.key_host_to_operator,
            Direction::HostToOperator,
            &secrets.key_operator_to_host,
            Direction::OperatorToHost,
        );
        let session = ServiceUnattendedSession {
            sas: secrets.sas,
            fingerprint: secrets.fingerprint,
            generation: snap.generation,
            channel,
            video: VideoSealer::new(&secrets.key_video_host_to_operator),
        };
        let reply = UnattendedPakeReply::Granted {
            host_confirmation: secrets.host_confirmation(),
        };
        ServicePakeOutcome::Granted {
            session,
            authorization,
            reply,
        }
    }
}

/// Ejecuta en memoria el intercambio desatendido v2 completo pasando cada mensaje por postcard.
/// Solo existe en pruebas o con la feature `test-support`.
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::too_many_arguments)]
pub fn run_in_memory_unattended_v2(
    auth: &mut UnattendedAuthenticator,
    source: &str,
    target_id: u32,
    identity_seed: &[u8; 32],
    operator_display_name: &str,
    password: Zeroizing<String>,
    kdf: &dyn PasswordKdf,
    now: Instant,
) -> Result<(ServiceUnattendedSession, OperatorUnattendedSession), UnattendedChannelError> {
    fn wire<T: Serialize + serde::de::DeserializeOwned>(msg: &T) -> T {
        let bytes = crate::wire::encode_message(msg).expect("encode");
        crate::wire::decode_message(&bytes).expect("decode")
    }

    let (op_h, hello) = OperatorUnattendedV2Handshake::start(target_id, operator_display_name)?;
    let (pending, hello_reply) = auth
        .begin_pake_v2(source, &wire(&hello), target_id, identity_seed)
        .map_err(|(e, _)| e)?;
    let (op_wait, confirm) = op_h.handle_reply(&wire(&hello_reply), password, kdf)?;
    let outcome = auth.finish_pake_v2(pending, &wire(&confirm), now);
    match outcome {
        ServicePakeOutcome::Granted { session, reply, .. } => {
            let op_session = op_wait.handle_verdict(&wire(&reply))?;
            Ok((session, op_session))
        }
        ServicePakeOutcome::Rejected { reply, .. } => {
            let err = op_wait.handle_verdict(&wire(&reply)).unwrap_err();
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay_auth::{RELAY_PRODUCTION_KDF, RelayServerAuth, RelayTerminalAuth};
    use crate::unattended::test_kdf::CountingFakeKdf;
    use crate::unattended::{
        ARGON2ID_MAX_M_COST_KIB, PBKDF2_MAX_ITERATIONS, PRODUCTION_PBKDF2_ITERATIONS,
        PasswordVerifierRecord, UnattendedCredentialState, VERIFIER_ALGORITHM_PBKDF2_HMAC_SHA256,
        VERIFIER_RECORD_VERSION,
    };
    use crate::wire::{decode_message, encode_message};

    const TARGET: u32 = 420_123_456;
    const SEED: [u8; 32] = [0x42; 32];
    const PW: &str = "Clave-Desatendida-Segura-2026";
    const PW_UTF8: &str = "Contraseña-Ñandú-2026-🔐";

    fn pw(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_owned())
    }

    fn wire<T: Serialize + serde::de::DeserializeOwned>(msg: &T) -> T {
        let bytes = encode_message(msg).expect("encode");
        decode_message(&bytes).expect("decode")
    }

    fn build_pbkdf2_record(password: &str, kdf: &dyn PasswordKdf) -> PasswordVerifierRecord {
        let salt = [0x99u8; 16];
        let mut dk = [0u8; 32];
        kdf.derive(
            password.as_bytes(),
            &salt,
            VerifierKdfParams::Pbkdf2HmacSha256 {
                iterations: PRODUCTION_PBKDF2_ITERATIONS,
            },
            &mut dk,
        )
        .unwrap();
        let mut raw = Vec::with_capacity(64);
        raw.extend_from_slice(b"UAPV");
        raw.extend_from_slice(&[
            VERIFIER_RECORD_VERSION,
            VERIFIER_ALGORITHM_PBKDF2_HMAC_SHA256,
            1, // enabled
            0,
        ]);
        raw.extend_from_slice(&PRODUCTION_PBKDF2_ITERATIONS.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&salt);
        raw.extend_from_slice(&dk);
        PasswordVerifierRecord::from_bytes(&raw).unwrap()
    }

    #[test]
    fn transcript_vector_is_fixed() {
        let hello = UnattendedHello {
            protocol_version: UNATTENDED_PROTOCOL_VERSION_V2,
            target_id: TARGET,
            operator_display_name: "Soporte".to_owned(),
            operator_ephemeral: [0x11; 32],
        };
        let kdf = WireKdfParams::from(VerifierKdfParams::PRODUCTION);
        let salt = [0x22; 16];
        let svc_msg = [0x33; 33];
        let op_msg = [0x44; 33];

        let t = unattended_v2_transcript(&hello, kdf, &salt, &svc_msg, &op_msg);

        let hello_bytes = postcard::to_allocvec(&hello).unwrap();
        let kdf_bytes = postcard::to_allocvec(&kdf).unwrap();
        let mut h = Sha256::new();
        h.update(b"support-protocol/v2 unattended pake transcript");
        h.update((hello_bytes.len() as u64).to_be_bytes());
        h.update(&hello_bytes);
        h.update((kdf_bytes.len() as u64).to_be_bytes());
        h.update(&kdf_bytes);
        h.update(salt);
        h.update((svc_msg.len() as u64).to_be_bytes());
        h.update(svc_msg);
        h.update((op_msg.len() as u64).to_be_bytes());
        h.update(op_msg);
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(t, expected);
    }

    #[test]
    fn round_trip_argon2id_pbkdf2_and_utf8_passwords() {
        let kdf = CountingFakeKdf::default();
        let now = Instant::now();

        // 1. Argon2id + UTF-8 no ASCII.
        let mut auth = UnattendedAuthenticator::default();
        auth.credentials_mut().configure(PW_UTF8, &kdf).unwrap();
        let (mut svc, mut op) = run_in_memory_unattended_v2(
            &mut auth,
            "relay",
            TARGET,
            &SEED,
            "Técnico",
            pw(PW_UTF8),
            &kdf,
            now,
        )
        .unwrap();
        assert_eq!(svc.sas, op.sas);
        assert_eq!(svc.fingerprint, op.fingerprint);
        assert_eq!(svc.generation, 1);

        // Canal AEAD funcional en ambos sentidos.
        let c2s = op.channel.seal(b"hola-servicio").unwrap();
        assert_eq!(svc.channel.open(&c2s).unwrap(), b"hola-servicio");
        let s2c = svc.channel.seal(b"hola-operador").unwrap();
        assert_eq!(op.channel.open(&s2c).unwrap(), b"hola-operador");

        // 2. Verificador PBKDF2 legado sin cambio de formato.
        let rec = build_pbkdf2_record(PW, &kdf);
        let mut auth_pbkdf2 =
            UnattendedAuthenticator::new(UnattendedCredentialState::from_record(rec));
        let (svc2, op2) = run_in_memory_unattended_v2(
            &mut auth_pbkdf2,
            "relay",
            TARGET,
            &SEED,
            "Soporte",
            pw(PW),
            &kdf,
            now,
        )
        .unwrap();
        assert_eq!(svc2.sas, op2.sas);
        assert_eq!(svc2.fingerprint, op2.fingerprint);
    }

    #[test]
    fn wire_bytes_never_contain_password_or_dk() {
        let kdf = CountingFakeKdf::default();
        let mut auth = UnattendedAuthenticator::default();
        auth.credentials_mut().configure(PW, &kdf).unwrap();
        let snap = auth.enabled_snapshot().unwrap();

        let (op_h, hello) = OperatorUnattendedV2Handshake::start(TARGET, "Soporte").unwrap();
        let hello_bytes = encode_message(&hello).unwrap();
        let (pending, challenge) = auth
            .begin_pake_v2("relay", &wire(&hello), TARGET, &SEED)
            .unwrap();
        let challenge_bytes = encode_message(&challenge).unwrap();
        let (op_wait, confirm) = op_h.handle_reply(&wire(&challenge), pw(PW), &kdf).unwrap();
        let confirm_bytes = encode_message(&confirm).unwrap();
        let ServicePakeOutcome::Granted { reply, .. } =
            auth.finish_pake_v2(pending, &wire(&confirm), Instant::now())
        else {
            panic!("debe autenticar");
        };
        let reply_bytes = encode_message(&reply).unwrap();
        op_wait.handle_verdict(&wire(&reply)).unwrap();

        for frame in [&hello_bytes, &challenge_bytes, &confirm_bytes, &reply_bytes] {
            assert!(!frame.windows(PW.len()).any(|w| w == PW.as_bytes()));
            assert!(!frame.windows(snap.dk.len()).any(|w| w == snap.dk));
        }
    }

    #[test]
    fn out_of_range_kdf_params_rejected_before_deriving() {
        let kdf = CountingFakeKdf::default();
        let bad_cases = [
            WireKdfParams::Pbkdf2HmacSha256 {
                iterations: PRODUCTION_PBKDF2_ITERATIONS - 1,
            },
            WireKdfParams::Pbkdf2HmacSha256 {
                iterations: PBKDF2_MAX_ITERATIONS + 1,
            },
            WireKdfParams::Argon2id {
                m_cost_kib: 1024,
                t_cost: 2,
                p_cost: 1,
            },
            WireKdfParams::Argon2id {
                m_cost_kib: ARGON2ID_MAX_M_COST_KIB + 1,
                t_cost: 2,
                p_cost: 1,
            },
        ];
        for bad_kdf in bad_cases {
            let (op_h, _) = OperatorUnattendedV2Handshake::start(TARGET, "Soporte").unwrap();
            let reply = UnattendedHelloReply::DerivedKeyChallenge {
                kdf: bad_kdf,
                salt: [0x11; 16],
                spake_msg: vec![0x22; 33],
            };
            let err = op_h.handle_reply(&reply, pw(PW), &kdf).err().unwrap();
            assert_eq!(err, UnattendedChannelError::InvalidKdfParameters);
        }
        assert_eq!(kdf.calls.get(), 0, "nunca debe derivar con KDF invalido");
    }

    #[test]
    fn operator_v2_rejects_v1_accepted_and_does_not_fallback() {
        let kdf = CountingFakeKdf::default();
        let (op_h, _) = OperatorUnattendedV2Handshake::start(TARGET, "Soporte").unwrap();
        let v1_reply = UnattendedHelloReply::Accepted {
            service_ephemeral: [0x11; 32],
            signature: vec![0x22; 64],
        };
        assert_eq!(
            op_h.handle_reply(&v1_reply, pw(PW), &kdf).err(),
            Some(UnattendedChannelError::Malformed)
        );
        assert_eq!(kdf.calls.get(), 0);
    }

    #[test]
    fn tampering_any_field_breaks_confirmation() {
        let kdf = CountingFakeKdf::default();
        let mut auth = UnattendedAuthenticator::default();
        auth.credentials_mut().configure(PW, &kdf).unwrap();
        let now = Instant::now();

        // Alterar salt, nombre, target_id, spake_msg en vuelo 2 o 3.
        for case in 0..5 {
            let (op_h, mut hello) =
                OperatorUnattendedV2Handshake::start(TARGET, "Soporte").unwrap();
            if case == 0 {
                hello.operator_display_name = "Impostor".to_owned();
            }
            let (pending, mut challenge) =
                auth.begin_pake_v2("relay", &hello, TARGET, &SEED).unwrap();
            if case == 1
                && let UnattendedHelloReply::DerivedKeyChallenge { ref mut salt, .. } = challenge
            {
                salt[0] ^= 0x01;
            }
            if case == 2
                && let UnattendedHelloReply::DerivedKeyChallenge {
                    ref mut spake_msg, ..
                } = challenge
            {
                spake_msg[1] ^= 0x01;
            }
            let Ok((op_wait, mut confirm)) = op_h.handle_reply(&challenge, pw(PW), &kdf) else {
                // Si el punto SPAKE2 alterado ya no es válido, el operador ya abortó.
                assert_eq!(case, 2);
                continue;
            };
            if case == 3 {
                confirm.operator_confirmation[0] ^= 0x01;
            }
            if case == 4 {
                confirm.spake_msg[1] ^= 0x01;
            }
            let outcome = auth.finish_pake_v2(pending, &confirm, now);
            assert!(
                matches!(outcome, ServicePakeOutcome::Rejected { .. }),
                "caso {case} debe rechazar"
            );
            let ServicePakeOutcome::Rejected { reply, .. } = outcome else {
                unreachable!();
            };
            assert!(op_wait.handle_verdict(&reply).is_err());
        }
    }

    #[test]
    fn dummy_challenge_matches_wire_shape_and_throttles_identically() {
        let kdf = CountingFakeKdf::default();
        let mut auth = UnattendedAuthenticator::default(); // NotConfigured
        let now = Instant::now();

        let mut first_salt = None;
        for attempt in 0..4 {
            let (op_h, hello) = OperatorUnattendedV2Handshake::start(TARGET, "Soporte").unwrap();
            let (pending, challenge) = auth.begin_pake_v2("relay", &hello, TARGET, &SEED).unwrap();
            match &challenge {
                UnattendedHelloReply::DerivedKeyChallenge {
                    kdf: wire_kdf,
                    salt,
                    ..
                } => {
                    assert_eq!(
                        *wire_kdf,
                        WireKdfParams::from(VerifierKdfParams::PRODUCTION)
                    );
                    if let Some(prev) = first_salt {
                        assert_eq!(*salt, prev, "salt ficticio debe ser estable");
                    } else {
                        first_salt = Some(*salt);
                    }
                }
                _ => panic!("desafío ficticio debe tener la misma forma DerivedKeyChallenge"),
            }
            let (op_wait, confirm) = op_h.handle_reply(&challenge, pw(PW), &kdf).unwrap();
            let outcome = auth.finish_pake_v2(pending, &confirm, now);
            match outcome {
                ServicePakeOutcome::Rejected { reason, reply } => {
                    if attempt < 3 {
                        assert_eq!(reason, PakeRejectReason::Disabled);
                        assert_eq!(
                            op_wait.handle_verdict(&reply).unwrap_err(),
                            UnattendedChannelError::Rejected { retry_after: None }
                        );
                    } else {
                        assert!(matches!(reason, PakeRejectReason::Throttled { .. }));
                        assert!(matches!(
                            op_wait.handle_verdict(&reply).unwrap_err(),
                            UnattendedChannelError::Rejected {
                                retry_after: Some(_)
                            }
                        ));
                    }
                }
                ServicePakeOutcome::Granted { .. } => panic!("no configurado nunca debe conceder"),
            }
        }
    }

    #[test]
    fn rotation_between_challenge_and_confirm_rejects_without_counting_attempt() {
        let kdf = CountingFakeKdf::default();
        let mut auth = UnattendedAuthenticator::default();
        auth.credentials_mut().configure(PW, &kdf).unwrap();
        let now = Instant::now();

        let (op_h, hello) = OperatorUnattendedV2Handshake::start(TARGET, "Soporte").unwrap();
        let (pending, challenge) = auth.begin_pake_v2("relay", &hello, TARGET, &SEED).unwrap();
        let (op_wait, confirm) = op_h.handle_reply(&challenge, pw(PW), &kdf).unwrap();

        // Rotar la contraseña antes de concluir.
        auth.credentials_mut()
            .rotate("Nueva-Clave-Segura-2026!", &kdf)
            .unwrap();

        let outcome = auth.finish_pake_v2(pending, &confirm, now);
        match outcome {
            ServicePakeOutcome::Rejected { reason, reply } => {
                assert_eq!(reason, PakeRejectReason::VerifierChanged);
                assert_eq!(
                    op_wait.handle_verdict(&reply).unwrap_err(),
                    UnattendedChannelError::Rejected { retry_after: None }
                );
            }
            ServicePakeOutcome::Granted { .. } => {
                panic!("rotacion entre desafio y confirmacion debe rechazar")
            }
        }
        // No contó intento: 3 fallos posteriores aún no disparan el bloqueo hasta el 4.º.
        for _ in 0..3 {
            let err = run_in_memory_unattended_v2(
                &mut auth,
                "relay",
                TARGET,
                &SEED,
                "Soporte",
                pw("clave-incorrecta-12345"),
                &kdf,
                now,
            )
            .unwrap_err();
            assert_eq!(err, UnattendedChannelError::Rejected { retry_after: None });
        }
        let err4 = run_in_memory_unattended_v2(
            &mut auth,
            "relay",
            TARGET,
            &SEED,
            "Soporte",
            pw("clave-incorrecta-12345"),
            &kdf,
            now,
        )
        .unwrap_err();
        assert!(matches!(
            err4,
            UnattendedChannelError::Rejected {
                retry_after: Some(_)
            }
        ));
    }

    #[test]
    fn cross_protocol_messages_do_not_validate() {
        // Confirmación generada por relay_auth con la misma dk no valida en unattended_pake.
        let kdf = CountingFakeKdf::default();
        let mut auth = UnattendedAuthenticator::default();
        auth.credentials_mut().configure(PW, &kdf).unwrap();
        let snap = auth.enabled_snapshot().unwrap();

        let exporter = [0xAA; 32];
        let (r_term, r_hello) = RelayTerminalAuth::start(exporter).unwrap();
        let (_, r_challenge) = RelayServerAuth::respond(
            exporter,
            &r_hello,
            RELAY_PRODUCTION_KDF,
            snap.salt,
            &snap.dk,
        );
        let (_, r_confirm) = r_term
            .handle_challenge(&r_challenge, |_, _| Ok(Zeroizing::new(snap.dk)))
            .unwrap();

        let (_, u_hello) = OperatorUnattendedV2Handshake::start(TARGET, "Soporte").unwrap();
        let (pending, _) = auth
            .begin_pake_v2("relay", &u_hello, TARGET, &SEED)
            .unwrap();
        let cross_confirm = UnattendedPakeConfirm {
            spake_msg: r_confirm.spake_msg,
            operator_confirmation: r_confirm.client_confirmation,
        };
        let outcome = auth.finish_pake_v2(pending, &cross_confirm, Instant::now());
        assert!(matches!(
            outcome,
            ServicePakeOutcome::Rejected {
                reason: PakeRejectReason::InvalidPassword,
                ..
            }
        ));
    }
}
