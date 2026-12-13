//! # `awawa-relay`
//!
//! Relay ciego del sistema de soporte remoto (`support-relay/2`): QUIC sobre UDP 4433 con
//! autenticación mutua por contraseña ligada al exportador TLS 1.3, registro de hosts por ID con
//! TTL de 600 s, emparejamiento con un operador y puente de bytes opaco.
//!
//! Invariante: el relay nunca ve las contraseñas de sesión ni puede descifrar video o entrada;
//! tras el emparejamiento solo copia bytes y no parsea nada.

pub mod auth;
pub mod client;
pub mod identity;
mod limiter;
pub mod protocol;
#[cfg(windows)]
pub mod secret_file;
pub mod server;
mod slots;

pub use auth::{
    AUTH_FILE_NAME, RELAY_VERIFIER_LEN, RelayAuthVerifier, RelayCredential, RelayVerifierError,
    check_auth_file_acl, derive_relay_dk, load_auth_file, write_auth_file_atomic,
};
pub use client::{
    ClientError, HostRegistration, RelayClient, RelayedReceiver, RelayedSender, RelayedStream,
    VideoReceiver, VideoSender, VideoStreams,
};
pub use identity::{IdentityError, RelayIdentity};
pub use limiter::RelayClock;
pub use protocol::{
    ALPN, ClientRequest, MAX_VIDEO_STREAMS, RELAY_PORT, RelayError, RelayResponse, SLOT_TTL,
    StreamError, is_valid_session_id,
};
#[cfg(windows)]
pub use secret_file::{
    SecretFileError, protect_bytes, read_secret_file, unprotect_bytes, write_secret_file,
    write_secret_file_restricted,
};
#[cfg(any(test, feature = "test-support"))]
pub use server::{BridgeDirection, ByteTap};
pub use server::{RelayConfig, RelayHandle, RelayServer, RelayStartError};
