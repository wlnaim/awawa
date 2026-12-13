//! Binario del relay (`support-relay/2`): escucha en UDP 4433 (o `--bind`), exige un verificador
//! de contraseña válido (`relay-auth.bin` en `--dir` o `--auth-file`) y usa la identidad TLS de
//! `--dir`.
//!
//! Uso:
//! - `awawa-relay [--bind IP:PUERTO] [--dir CARPETA] [--auth-file RUTA]`
//! - `awawa-relay set-password [--dir CARPETA | --auth-file RUTA]`
//!
//! Fallo cerrado: el verificador se valida (existencia, permisos y formato) **antes** de cargar o
//! crear `relay-cert.der` y `relay-key.der`. Sin verificador válido, el relay no arranca.

use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use awawa_relay::{
    AUTH_FILE_NAME, RELAY_PORT, RelayAuthVerifier, RelayConfig, RelayIdentity, RelayServer,
    load_auth_file, write_auth_file_atomic,
};
use zeroize::Zeroizing;

#[path = "awawa-relay/keyfile.rs"]
mod keyfile;

const CERT_FILE: &str = "relay-cert.der";
const KEY_FILE: &str = "relay-key.der";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Serve {
        bind: SocketAddr,
        dir: PathBuf,
        auth_file: Option<PathBuf>,
    },
    SetPassword {
        auth_path: PathBuf,
    },
}

fn parse_args_from<I>(mut args: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let first = args.next();
    if first.as_deref() == Some("set-password") {
        let mut dir: Option<PathBuf> = None;
        let mut auth_file: Option<PathBuf> = None;
        while let Some(flag) = args.next() {
            let value = args
                .next()
                .ok_or_else(|| format!("falta el valor de {flag}"))?;
            match flag.as_str() {
                "--dir" => dir = Some(PathBuf::from(value)),
                "--auth-file" => auth_file = Some(PathBuf::from(value)),
                other => return Err(format!("argumento desconocido: {other}")),
            }
        }
        if dir.is_some() && auth_file.is_some() {
            return Err("use --dir o --auth-file, no ambos".into());
        }
        let auth_path = auth_file.unwrap_or_else(|| {
            dir.unwrap_or_else(|| PathBuf::from("."))
                .join(AUTH_FILE_NAME)
        });
        return Ok(Command::SetPassword { auth_path });
    }

    let mut bind: SocketAddr = ([0, 0, 0, 0], RELAY_PORT).into();
    let mut dir = PathBuf::from(".");
    let mut auth_file: Option<PathBuf> = None;
    let mut pending = first;
    while let Some(flag) = pending.take().or_else(|| args.next()) {
        let value = args
            .next()
            .ok_or_else(|| format!("falta el valor de {flag}"))?;
        match flag.as_str() {
            "--bind" => {
                bind = value
                    .parse()
                    .map_err(|_| format!("direccion invalida: {value}"))?;
            }
            "--dir" => dir = PathBuf::from(value),
            "--auth-file" => auth_file = Some(PathBuf::from(value)),
            other => return Err(format!("argumento desconocido: {other}")),
        }
    }
    Ok(Command::Serve {
        bind,
        dir,
        auth_file,
    })
}

fn read_password_from_reader<R: Read>(mut reader: R) -> Result<Zeroizing<String>, String> {
    let mut buf = Zeroizing::new(String::new());
    reader
        .read_to_string(&mut buf)
        .map_err(|e| format!("no se pudo leer la contrasena de entrada estandar: {e}"))?;
    while buf.ends_with('\n') || buf.ends_with('\r') {
        buf.pop();
    }
    Ok(buf)
}

fn run_set_password<R: Read>(auth_path: &Path, reader: R) -> Result<(), String> {
    let password = read_password_from_reader(reader)?;
    let verifier =
        RelayAuthVerifier::from_password(password.as_str()).map_err(|e| e.to_string())?;
    drop(password);
    write_auth_file_atomic(auth_path, &verifier, false)?;
    Ok(())
}

fn load_or_create_identity(dir: &Path) -> Result<RelayIdentity, String> {
    let cert_path = dir.join(CERT_FILE);
    let key_path = dir.join(KEY_FILE);
    match (cert_path.exists(), key_path.exists()) {
        (true, true) => {
            keyfile::check_key_acl(&key_path)?;
            let cert = std::fs::read(&cert_path).map_err(|e| e.to_string())?;
            let key = std::fs::read(&key_path).map_err(|e| e.to_string())?;
            Ok(RelayIdentity::from_der(cert, key))
        }
        (false, false) => {
            let identity = RelayIdentity::generate().map_err(|e| e.to_string())?;
            keyfile::write_key_atomic(&key_path, identity.key_pkcs8_der())?;
            keyfile::write_atomic(&cert_path, identity.cert_der())?;
            tracing::info!(cert = %cert_path.display(), "identidad nueva generada");
            Ok(identity)
        }
        _ => Err(format!(
            "falta {CERT_FILE} o {KEY_FILE} en {}: se necesitan ambos o ninguno",
            dir.display()
        )),
    }
}

fn prepare_startup(
    dir: &Path,
    auth_file: Option<&Path>,
) -> Result<(RelayAuthVerifier, RelayIdentity), String> {
    let auth_path = auth_file
        .map(PathBuf::from)
        .unwrap_or_else(|| dir.join(AUTH_FILE_NAME));
    // Fallo cerrado: validar el verificador ANTES de crear o cargar la identidad TLS.
    let verifier = load_auth_file(&auth_path)?;
    let identity = load_or_create_identity(dir)?;
    Ok((verifier, identity))
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt().init();
    let cmd = match parse_args_from(std::env::args().skip(1)) {
        Ok(cmd) => cmd,
        Err(e) => {
            eprintln!(
                "{e}\nuso:\n  awawa-relay [--bind IP:PUERTO] [--dir CARPETA] [--auth-file RUTA]\n  awawa-relay set-password [--dir CARPETA | --auth-file RUTA]"
            );
            return ExitCode::from(2);
        }
    };

    match cmd {
        Command::SetPassword { auth_path } => {
            if let Err(e) = run_set_password(&auth_path, std::io::stdin()) {
                eprintln!("set-password: {e}");
                return ExitCode::FAILURE;
            }
            tracing::info!(auth_file = %auth_path.display(), "verificador del relay guardado");
            ExitCode::SUCCESS
        }
        Command::Serve {
            bind,
            dir,
            auth_file,
        } => {
            let (verifier, identity) = match prepare_startup(&dir, auth_file.as_deref()) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("arranque del relay: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let server = match RelayServer::bind(bind, &identity, verifier, RelayConfig::default())
            {
                Ok(server) => server,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            drop(identity);
            tracing::info!(addr = %bind, "relay escuchando");
            let handle = server.handle();
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                tracing::info!("cierre solicitado");
                handle.shutdown();
            });
            server.run().await;
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awawa_protocol::SessionId;
    use awawa_relay::{RelayClient, RelayCredential};

    const PW: &str = "Clave-Relay-Binario-2026!";

    #[test]
    fn fallo_cerrado_sin_verificador_no_crea_identidad() {
        let dir = std::env::temp_dir().join(format!("relay-bin-noauth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        assert!(prepare_startup(&dir, None).is_err());
        assert!(
            !dir.join(CERT_FILE).exists() && !dir.join(KEY_FILE).exists(),
            "el verificador se valida antes de crear la identidad TLS"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_password_lee_stdin_valida_longitud_y_permite_arrancar() {
        let dir = std::env::temp_dir().join(format!("relay-bin-setpw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let auth_path = dir.join(AUTH_FILE_NAME);

        // Contraseña demasiado corta rechazada.
        assert!(run_set_password(&auth_path, "corta\n".as_bytes()).is_err());
        assert!(!auth_path.exists());

        // Contraseña demasiado larga rechazada.
        let too_long = format!("{}\n", "x".repeat(129));
        assert!(run_set_password(&auth_path, too_long.as_bytes()).is_err());

        // Contraseña válida crea el verificador protegido.
        let valid = format!("{PW}\r\n");
        run_set_password(&auth_path, valid.as_bytes()).unwrap();
        let (verifier, identity) = prepare_startup(&dir, None).unwrap();
        assert_eq!(verifier.to_bytes().len(), awawa_relay::RELAY_VERIFIER_LEN);
        assert!(!identity.cert_der().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn crea_la_identidad_protegida_la_recarga_y_empareja() {
        let dir = std::env::temp_dir().join(format!("relay-bin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let created = load_or_create_identity(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(KEY_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "la clave nace 0600");
        }
        let reloaded = load_or_create_identity(&dir).unwrap();
        assert_eq!(reloaded.cert_der(), created.cert_der());
        assert_eq!(reloaded.key_pkcs8_der(), created.key_pkcs8_der());
        let tmp: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(tmp.is_empty(), "no debe quedar temporal");

        let verifier = RelayAuthVerifier::from_password_for_tests(PW).unwrap();
        let server = RelayServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            &reloaded,
            verifier,
            RelayConfig::default(),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let handle = server.handle();
        tokio::spawn(server.run());

        let id = SessionId::parse("123-456-789").unwrap();
        let host = RelayClient::new(addr, RelayCredential::for_tests(PW)).unwrap();
        let operator = RelayClient::new(addr, RelayCredential::for_tests(PW)).unwrap();
        let registration = host.register_host(id).await.unwrap();
        let host_task = tokio::spawn(async move {
            let mut stream = registration.wait_for_operator().await.unwrap();
            stream.send_frame(b"hola").await.unwrap();
            stream
        });
        let mut op = operator.connect_operator(id).await.unwrap();
        assert_eq!(op.recv_frame().await.unwrap(), b"hola");
        let _host_stream = host_task.await.unwrap();
        handle.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn una_clave_con_permisos_amplios_impide_arrancar() {
        let dir = std::env::temp_dir().join(format!("relay-bin-insegura-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let identity = RelayIdentity::generate().unwrap();
        std::fs::write(dir.join(CERT_FILE), identity.cert_der()).unwrap();
        std::fs::write(dir.join(KEY_FILE), identity.key_pkcs8_der()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let wide = std::fs::Permissions::from_mode(0o644);
            std::fs::set_permissions(dir.join(KEY_FILE), wide).unwrap();
        }
        let err = load_or_create_identity(&dir).unwrap_err();
        assert!(err.contains("permisos inseguros"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
