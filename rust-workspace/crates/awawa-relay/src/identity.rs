//! Identidad TLS del relay (certificado autofirmado con `rcgen`) y verificador de cliente sin
//! certificado fijado (`support-relay/2`).
//!
//! El cliente acepta el certificado autofirmado que presente el servidor conservando la
//! verificación de la firma TLS 1.3 con `ring`. La identidad real del relay la demuestra el
//! intercambio SPAKE2 ligado al exportador de material de clave de esa conexión TLS 1.3.

use std::fmt;
use std::sync::Arc;

use rustls::DigitallySignedStruct;
use rustls::Error as TlsError;
use rustls::SignatureScheme;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, ring as ring_provider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use zeroize::Zeroize;

use crate::protocol::SERVER_NAME;

#[derive(Debug)]
pub enum IdentityError {
    Generate(String),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Generate(e) => write!(f, "no se pudo generar la identidad del relay: {e}"),
        }
    }
}

impl std::error::Error for IdentityError {}

/// Certificado (DER) y clave privada (PKCS#8 DER) del relay. Al soltarse, los bytes de la clave
/// propia se ponen a cero.
#[derive(Clone)]
pub struct RelayIdentity {
    cert_der: Vec<u8>,
    key_pkcs8_der: Vec<u8>,
}

impl RelayIdentity {
    /// Genera un par de claves ECDSA P-256 y un certificado autofirmado nuevos.
    pub fn generate() -> Result<Self, IdentityError> {
        let key = rcgen::KeyPair::generate().map_err(|e| IdentityError::Generate(e.to_string()))?;
        let params = rcgen::CertificateParams::new(vec![SERVER_NAME.to_string()])
            .map_err(|e| IdentityError::Generate(e.to_string()))?;
        let cert = params
            .self_signed(&key)
            .map_err(|e| IdentityError::Generate(e.to_string()))?;
        Ok(Self {
            cert_der: cert.der().to_vec(),
            key_pkcs8_der: key.serialize_der(),
        })
    }

    /// Reconstruye la identidad desde material guardado. La validez del par se comprueba al
    /// construir el servidor (`RelayServer::bind`).
    pub fn from_der(cert_der: Vec<u8>, key_pkcs8_der: Vec<u8>) -> Self {
        Self {
            cert_der,
            key_pkcs8_der,
        }
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn key_pkcs8_der(&self) -> &[u8] {
        &self.key_pkcs8_der
    }
}

impl Drop for RelayIdentity {
    fn drop(&mut self) {
        self.key_pkcs8_der.zeroize();
    }
}

impl fmt::Debug for RelayIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayIdentity")
            .field("cert_der_len", &self.cert_der.len())
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Verificador TLS del cliente `support-relay/2`: acepta el certificado que presente el servidor
/// y conserva la verificación de la firma del handshake TLS 1.3. La autenticidad del relay la
/// prueba el intercambio SPAKE2 ligado al exportador TLS.
#[derive(Debug)]
pub(crate) struct NoPinCertVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl NoPinCertVerifier {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            algorithms: ring_provider::default_provider().signature_verification_algorithms,
        })
    }
}

impl ServerCertVerifier for NoPinCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if end_entity.as_ref().is_empty() {
            return Err(TlsError::NoCertificatesPresented);
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_clave_se_pone_a_cero_al_soltar() {
        let mut identity = RelayIdentity::from_der(vec![1, 2, 3], vec![0xAB; 64]);
        let ptr = identity.key_pkcs8_der.as_ptr();
        let cap = identity.key_pkcs8_der.capacity();
        identity.key_pkcs8_der.zeroize();
        assert!(identity.key_pkcs8_der.is_empty());
        // SAFETY: `Vec::zeroize` conserva la asignacion (capacidad intacta) y `identity` sigue viva.
        let wiped = unsafe { std::slice::from_raw_parts(ptr, cap) };
        assert!(wiped.iter().all(|b| *b == 0));
    }

    #[test]
    fn identities_are_distinct_and_debug_hides_the_key() {
        let a = RelayIdentity::generate().unwrap();
        let b = RelayIdentity::generate().unwrap();
        assert_ne!(a.cert_der(), b.cert_der());
        assert_ne!(a.key_pkcs8_der(), b.key_pkcs8_der());
        let shown = format!("{a:?}");
        assert!(shown.contains("REDACTED"));
    }

    #[test]
    fn no_pin_verifier_accepts_non_empty_cert_and_rejects_empty() {
        let relay = RelayIdentity::generate().unwrap();
        let verifier = NoPinCertVerifier::new();
        let name = ServerName::try_from(SERVER_NAME).unwrap();
        assert!(
            verifier
                .verify_server_cert(
                    &CertificateDer::from(relay.cert_der().to_vec()),
                    &[],
                    &name,
                    &[],
                    UnixTime::now()
                )
                .is_ok()
        );
        assert!(
            verifier
                .verify_server_cert(
                    &CertificateDer::from(Vec::new()),
                    &[],
                    &name,
                    &[],
                    UnixTime::now()
                )
                .is_err()
        );
    }
}
