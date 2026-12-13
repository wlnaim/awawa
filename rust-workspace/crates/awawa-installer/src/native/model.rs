//! Estado y reglas de la interfaz nativa, sin egui ni manejadores Win32. Replica las pantallas, el
//! estado inicial, las reglas de habilitado, las validaciones y los mensajes de `app::InstallerApp`
//! (instalar Host u operador, importar `.rrs` opcional, desinstalar y abrir la aplicacion
//! instalada) llamando a las mismas funciones de `plan`, `connection`, `ipv4`, `payload` y `Layout`.
//!
//! Las contrasenas (del relay y desatendida) solo pasan por aqui al pulsar "Instalar": se mueven a
//! `Secrets` o se ponen a cero, y la capa Win32 vacia los campos cuando [`Model::take_password_wipe`]
//! lo pide.

use std::path::PathBuf;

use awawa_service::admin_pipe::password_len_ok;
use zeroize::{Zeroize, Zeroizing};

use crate::connection::{self, ConnectionInfo, HostIdentity};
use crate::paths::Layout;
use crate::plan::{self, Action, HostOptions, OperatorOptions, UninstallOptions};
use crate::system::{Outcome, Secrets};
use crate::{ipv4, payload};

/// Aviso del instalador de desarrollo (mismo texto que la interfaz egui).
pub(super) const DEV_WARNING: &str = "Instalador de desarrollo sin carga: no puede instalar. Use dist\\Awawa-Setup-<version>.exe (scripts\\package.ps1).";

/// Error de lectura de la contrasena (UTF-16 no valido en el campo).
pub(super) const INVALID_PASSWORD: &str = "la contrasena contiene caracteres no validos";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Screen {
    Role,
    Host,
    Operator,
    Maintenance,
    Running,
    Finished,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HostRelaySource {
    External,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FinishedRole {
    Host,
    Operator,
    Uninstall,
}

/// Trabajo listo para el hilo de ejecucion.
pub(super) struct Job {
    pub(super) job: &'static str,
    pub(super) layout: Layout,
    pub(super) log_path: PathBuf,
    pub(super) plan: Vec<Action>,
    pub(super) secrets: Secrets,
}

pub(super) struct Model {
    pub(super) layout: Result<Layout, String>,
    payload_present: bool,
    pub(super) screen: Screen,
    // Relay compartido
    relay_password: Zeroizing<String>,
    relay_confirm: Zeroizing<String>,
    // Host
    pub(super) host_source: HostRelaySource,
    pub(super) unattended: bool,
    pub(super) autostart: bool,
    pub(super) export_rrs: bool,
    pub(super) ips: Vec<String>,
    pub(super) relay_host: String,
    pub(super) ext_relay: String,
    pub(super) out_path: String,
    /// Solo durante `install_host`; fuera de esa llamada siempre vacias.
    password: Zeroizing<String>,
    confirm: Zeroizing<String>,
    /// La capa Win32 debe vaciar todos los campos de contrasena.
    wipe_password: bool,
    // Operador
    pub(super) op_relay: String,
    pub(super) conn_path: String,
    pub(super) manual_key: String,
    pub(super) imported_host: Option<HostIdentity>,
    // Mantenimiento
    pub(super) keep_data: bool,
    // Secciones plegables ("Opciones avanzadas" y "Ver detalle tecnico").
    pub(super) host_advanced: bool,
    pub(super) operator_advanced: bool,
    pub(super) detail_open: Option<bool>,
    // Comun
    pub(super) error: Option<String>,
    pub(super) job: &'static str,
    pub(super) finished_role: Option<FinishedRole>,
    pub(super) finished_relay: Option<String>,
    pub(super) log: Vec<String>,
    pub(super) result: Option<Result<Outcome, String>>,
    pub(super) log_path: PathBuf,
    /// Ejecuciones iniciadas (para vaciar el registro en pantalla al empezar otra).
    pub(super) runs: u32,
}

impl Model {
    /// Estado inicial igual que `InstallerApp::new`.
    pub(super) fn new() -> Self {
        let ips: Vec<String> = ipv4::local_ipv4().iter().map(ToString::to_string).collect();
        Self::with_env(Layout::detect(), ips, payload::is_present())
    }

    pub(super) fn with_env(
        layout: Result<Layout, String>,
        ips: Vec<String>,
        payload_present: bool,
    ) -> Self {
        let out_path = layout
            .as_ref()
            .map(|l| l.default_connection_file().display().to_string())
            .unwrap_or_default();
        Self {
            layout,
            payload_present,
            screen: Screen::Role,
            relay_password: Zeroizing::new(String::new()),
            relay_confirm: Zeroizing::new(String::new()),
            host_source: HostRelaySource::External,
            unattended: false,
            autostart: false,
            export_rrs: false,
            relay_host: ips.first().cloned().unwrap_or_default(),
            ips,
            ext_relay: String::new(),
            out_path,
            password: Zeroizing::new(String::new()),
            confirm: Zeroizing::new(String::new()),
            wipe_password: false,
            op_relay: String::new(),
            conn_path: String::new(),
            manual_key: String::new(),
            imported_host: None,
            keep_data: true,
            host_advanced: false,
            operator_advanced: false,
            detail_open: None,
            error: None,
            job: "",
            finished_role: None,
            finished_relay: None,
            log: Vec::new(),
            result: None,
            log_path: PathBuf::new(),
            runs: 0,
        }
    }

    pub(super) fn payload_present(&self) -> bool {
        self.payload_present
    }

    // --- Pantalla de rol -------------------------------------------------------------------

    pub(super) fn choose_host(&mut self) {
        self.error = None;
        self.screen = Screen::Host;
    }

    pub(super) fn choose_operator(&mut self) {
        self.error = None;
        self.screen = Screen::Operator;
    }

    pub(super) fn choose_maintenance(&mut self) {
        self.error = None;
        self.screen = Screen::Maintenance;
    }

    /// "Atras" de Host, operador y mantenimiento. Los campos de contrasena se vacian siempre.
    pub(super) fn back(&mut self) {
        if matches!(self.screen, Screen::Host | Screen::Operator) {
            self.error = None;
        }
        self.screen = Screen::Role;
        self.clear_password();
    }

    /// "Reconfigurar" de mantenimiento.
    pub(super) fn reconfigure(&mut self) {
        self.screen = Screen::Role;
    }

    // --- Host -------------------------------------------------------------------------------

    pub(super) fn set_host_source(&mut self, source: HostRelaySource) {
        self.host_source = source;
    }

    pub(super) fn choose_ip(&mut self, index: usize) {
        if let Some(ip) = self.ips.get(index) {
            self.relay_host = ip.clone();
        }
    }

    pub(super) fn show_rrs(&self) -> bool {
        self.export_rrs
    }

    fn can_install(&self) -> bool {
        self.payload_present && self.layout.is_ok()
    }

    pub(super) fn host_ready(&self) -> bool {
        self.can_install()
    }

    /// "Instalar" del Host con los campos de contrasena recien leidos. Tras la llamada las
    /// contrasenas ya no estan en el modelo (se movieron a `Secrets` o se pusieron a cero) y los
    /// campos se vacian siempre.
    pub(super) fn install_host(
        &mut self,
        relay_password: Zeroizing<String>,
        relay_confirm: Zeroizing<String>,
        password: Zeroizing<String>,
        confirm: Zeroizing<String>,
    ) -> Option<Job> {
        self.relay_password = relay_password;
        self.relay_confirm = relay_confirm;
        self.password = password;
        self.confirm = confirm;
        let result = self.try_install_host();
        self.clear_password();
        self.job_or_error(result)
    }

    /// La contrasena no se pudo leer del campo (UTF-16 no valido).
    pub(super) fn reject_password(&mut self) {
        self.clear_password();
        self.error = Some(INVALID_PASSWORD.into());
    }

    fn try_install_host(&mut self) -> Result<Job, String> {
        let layout = self.layout.clone()?;
        let (local_relay, public_relay) = match self.host_source {
            HostRelaySource::External => (false, plan::public_relay_addr(&self.ext_relay)?),
            HostRelaySource::Local => (true, plan::public_relay_addr(&self.relay_host)?),
        };
        if !password_len_ok(&self.relay_password) {
            return Err("la contrasena del relay debe tener entre 12 y 128 caracteres".into());
        }
        if *self.relay_password != *self.relay_confirm {
            return Err("las contrasenas del relay no coinciden".into());
        }
        if self.unattended {
            if !password_len_ok(&self.password) {
                return Err("la contrasena debe tener entre 12 y 128 caracteres".into());
            }
            if *self.password != *self.confirm {
                return Err("las contrasenas no coinciden".into());
            }
        }
        let connection_file = if self.export_rrs {
            let mut path = PathBuf::from(self.out_path.trim());
            if path.is_dir() {
                path.push(connection::DEFAULT_FILE_NAME);
            }
            Some(path)
        } else {
            None
        };
        let opts = HostOptions {
            unattended: self.unattended,
            autostart: self.autostart,
            public_relay: public_relay.clone(),
            local_relay,
            connection_file,
        };
        let plan = plan::host_plan(&layout, &opts)?;
        let secrets = Secrets {
            password: self
                .unattended
                .then(|| Zeroizing::new(std::mem::take(&mut *self.password))),
            relay_password: Some(Zeroizing::new(std::mem::take(&mut *self.relay_password))),
        };
        self.finished_relay = Some(public_relay);
        Ok(self.start(layout, "Recibir soporte", FinishedRole::Host, plan, secrets))
    }

    fn clear_password(&mut self) {
        self.relay_password.zeroize();
        self.relay_confirm.zeroize();
        self.password.zeroize();
        self.confirm.zeroize();
        self.wipe_password = true;
    }

    /// `true` una vez por cada vez que la capa Win32 debe vaciar los campos de contrasena.
    pub(super) fn take_password_wipe(&mut self) -> bool {
        std::mem::take(&mut self.wipe_password)
    }

    // --- Operador ---------------------------------------------------------------------------

    /// "Cargar .rrs" del operador (rellena la direccion del relay y la clave opcional).
    pub(super) fn load_rrs_clicked(&mut self) {
        match connection::load_file(&PathBuf::from(self.conn_path.trim())) {
            Ok(info) => {
                self.op_relay = info.relay_addr;
                self.imported_host = info.host;
                self.error = None;
            }
            Err(e) => {
                self.error = Some(e);
            }
        }
    }

    pub(super) fn operator_ready(&self) -> bool {
        self.can_install()
    }

    pub(super) fn install_operator(
        &mut self,
        relay_password: Zeroizing<String>,
        relay_confirm: Zeroizing<String>,
    ) -> Option<Job> {
        self.relay_password = relay_password;
        self.relay_confirm = relay_confirm;
        let result = self.try_install_operator();
        self.clear_password();
        self.job_or_error(result)
    }

    fn try_install_operator(&mut self) -> Result<Job, String> {
        let layout = self.layout.clone()?;
        let relay_addr = plan::public_relay_addr(&self.op_relay)?;
        if !password_len_ok(&self.relay_password) {
            return Err("la contrasena del relay debe tener entre 12 y 128 caracteres".into());
        }
        if *self.relay_password != *self.relay_confirm {
            return Err("las contrasenas del relay no coinciden".into());
        }
        let manual_key = self.manual_key.trim();
        let connection = if !manual_key.is_empty() {
            connection::from_files(&relay_addr, Some(&PathBuf::from(manual_key)))?
        } else {
            let info = ConnectionInfo {
                relay_addr: relay_addr.clone(),
                host: self.imported_host.clone(),
            };
            info.validate()?;
            info
        };
        let plan = plan::operator_plan(&layout, &OperatorOptions { connection })?;
        let secrets = Secrets {
            password: None,
            relay_password: Some(Zeroizing::new(std::mem::take(&mut *self.relay_password))),
        };
        self.finished_relay = Some(relay_addr);
        Ok(self.start(
            layout,
            "Agente de soporte",
            FinishedRole::Operator,
            plan,
            secrets,
        ))
    }

    // --- Mantenimiento ----------------------------------------------------------------------

    pub(super) fn uninstall_enabled(&self) -> bool {
        self.layout.is_ok()
    }

    pub(super) fn uninstall(&mut self) -> Option<Job> {
        let result = self.try_uninstall();
        self.job_or_error(result)
    }

    fn try_uninstall(&mut self) -> Result<Job, String> {
        let layout = self.layout.clone()?;
        let plan = plan::uninstall_plan(
            &layout,
            UninstallOptions {
                keep_data: self.keep_data,
            },
        );
        Ok(self.start(
            layout,
            "Desinstalar",
            FinishedRole::Uninstall,
            plan,
            Secrets::default(),
        ))
    }

    // --- Ejecucion --------------------------------------------------------------------------

    fn job_or_error(&mut self, result: Result<Job, String>) -> Option<Job> {
        match result {
            Ok(job) => Some(job),
            Err(e) => {
                self.error = Some(e);
                None
            }
        }
    }

    fn start(
        &mut self,
        layout: Layout,
        job: &'static str,
        role: FinishedRole,
        plan: Vec<Action>,
        secrets: Secrets,
    ) -> Job {
        let log_path = layout.new_log_file();
        self.log_path = log_path.clone();
        self.runs = self.runs.wrapping_add(1);
        self.job = job;
        self.finished_role = Some(role);
        self.log.clear();
        self.result = None;
        self.error = None;
        self.screen = Screen::Running;
        Job {
            job,
            layout,
            log_path,
            plan,
            secrets,
        }
    }

    pub(super) fn worker_line(&mut self, line: String) {
        self.log.push(line);
    }

    pub(super) fn worker_done(&mut self, result: Result<Outcome, String>) {
        if self.detail_open.is_none() {
            self.detail_open = Some(result.is_err());
        }
        self.result = Some(result);
        self.screen = Screen::Finished;
    }

    // --- Pantalla final ---------------------------------------------------------------------

    pub(super) fn can_launch(&self) -> bool {
        matches!(self.result, Some(Ok(_)))
            && matches!(
                self.finished_role,
                Some(FinishedRole::Host | FinishedRole::Operator)
            )
    }

    /// "Abrir ahora": `true` si la ventana debe cerrarse.
    pub(super) fn launch_clicked(&mut self) -> bool {
        match self.launch_installed_app() {
            Ok(()) => true,
            Err(e) => {
                self.error = Some(e);
                false
            }
        }
    }

    /// Lanza la aplicacion recien instalada a traves de `explorer.exe` sobre su acceso directo,
    /// de modo que se abra en la sesion normal del usuario sin heredar la elevacion UAC del Setup.
    fn launch_installed_app(&self) -> Result<(), String> {
        let layout = self.layout.as_ref().map_err(Clone::clone)?;
        let shortcut = match self.finished_role {
            Some(FinishedRole::Host) => {
                layout.shortcut(&layout.start_menu_dir, plan::HOST_SHORTCUT)
            }
            Some(FinishedRole::Operator) => {
                layout.shortcut(&layout.start_menu_dir, plan::OPERATOR_SHORTCUT)
            }
            _ => return Ok(()),
        };
        std::process::Command::new("explorer.exe")
            .arg(&shortcut)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("no se pudo abrir {}: {e}", shortcut.display()))
    }

    /// "Volver al inicio".
    pub(super) fn home(&mut self) {
        self.imported_host = None;
        self.error = None;
        self.screen = Screen::Role;
        self.clear_password();
    }

    pub(super) fn toggle_detail(&mut self) {
        self.detail_open = Some(!self.detail_open.unwrap_or(false));
    }

    // --- Textos -----------------------------------------------------------------------------

    pub(super) fn layout_error_text(&self) -> Option<String> {
        self.layout
            .as_ref()
            .err()
            .map(|e| format!("No se pudieron leer las carpetas del sistema: {e}"))
    }

    pub(super) fn imported_host_text(&self) -> Option<String> {
        self.imported_host.as_ref().map(|host| {
            format!(
                "Clave importada del .rrs: ID {} | huella {}",
                host.id
                    .map(connection::format_host_id)
                    .unwrap_or_else(|| "(sin ID)".into()),
                connection::host_key_fingerprint(&host.key)
            )
        })
    }

    pub(super) fn running_heading(&self) -> String {
        format!("{}: en curso...", self.job)
    }

    pub(super) fn finished_heading(&self) -> String {
        match &self.result {
            Some(Ok(_)) => format!("{}: completado", self.job),
            Some(Err(_)) => format!("{}: con errores", self.job),
            None => String::new(),
        }
    }

    /// Cuerpo de la pantalla final con exito (vacio si hubo error).
    pub(super) fn finished_lines(&self) -> Vec<String> {
        let Some(Ok(outcome)) = &self.result else {
            return Vec::new();
        };
        if let (Some(path), Some(info)) = (&outcome.connection_file, &outcome.connection) {
            let mut lines = vec![
                "Archivo de conexion para el otro equipo:".to_string(),
                path.display().to_string(),
                format!("Relay: {}", info.relay_addr),
            ];
            if let Some(host) = &info.host {
                lines.push(format!(
                    "ID del equipo: {} | huella de la clave: {}",
                    host.id.map(connection::format_host_id).unwrap_or_default(),
                    connection::host_key_fingerprint(&host.key)
                ));
            }
            lines.push("Comparta la direccion y contrasena del relay por un canal seguro; el archivo .rrs es opcional.".into());
            lines
        } else {
            match self.finished_role {
                Some(FinishedRole::Host) => {
                    let mut lines = Vec::new();
                    if let Some(relay) = &self.finished_relay {
                        lines.push(format!("Relay: {relay}"));
                    }
                    if let Some(host) = &outcome.host {
                        if let Some(id) = host.id {
                            lines.push(format!(
                                "ID permanente del equipo: {}",
                                connection::format_host_id(id)
                            ));
                        }
                        lines.push("Comparta de forma segura con el tecnico: direccion del relay, contrasena del relay, ID del equipo y contrasena desatendida.".into());
                    } else {
                        lines.push("Abra \"Awawa - Este equipo\" y comparta el ID y la contrasena temporal con el agente de soporte.".into());
                    }
                    lines
                }
                Some(FinishedRole::Operator) => vec![
                    "Abra \"Agente de soporte\" e ingrese el ID del equipo y su contrasena (temporal o desatendida).".into(),
                ],
                _ => Vec::new(),
            }
        }
    }

    /// Error del plan (en rojo en la pantalla final).
    pub(super) fn result_error(&self) -> Option<&str> {
        match &self.result {
            Some(Err(e)) => Some(e),
            _ => None,
        }
    }

    pub(super) fn log_path_text(&self) -> String {
        format!("Registro: {}", self.log_path.display())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::HostIdentity;
    use crate::connection::tests::sample_key;

    const RELAY_PW: &str = "relay-password-segura-2026";

    fn model(payload: bool) -> Model {
        Model::with_env(
            Ok(Layout::for_tests()),
            vec!["192.168.1.20".into(), "10.0.0.5".into()],
            payload,
        )
    }

    fn secret(text: &str) -> Zeroizing<String> {
        Zeroizing::new(text.to_string())
    }

    /// Carpeta temporal propia de la prueba (se borra al soltarse).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "awawa-native-{name}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn estado_inicial_como_la_interfaz_egui() {
        let m = model(true);
        assert_eq!(m.screen, Screen::Role);
        assert_eq!(m.host_source, HostRelaySource::External);
        assert!(!m.unattended && !m.autostart && !m.export_rrs);
        assert_eq!(m.relay_host, "192.168.1.20");
        assert_eq!(
            m.out_path,
            Layout::for_tests()
                .default_connection_file()
                .display()
                .to_string()
        );
        assert!(m.keep_data);
        assert!(!m.host_advanced && !m.operator_advanced);
        assert_eq!(m.detail_open, None);
        assert!(m.error.is_none() && m.imported_host.is_none());
        let sin_layout = Model::with_env(Err("x".into()), Vec::new(), true);
        assert_eq!(sin_layout.out_path, "");
        assert_eq!(sin_layout.relay_host, "");
        assert_eq!(
            sin_layout.layout_error_text().as_deref(),
            Some("No se pudieron leer las carpetas del sistema: x")
        );
        assert_eq!(m.layout_error_text(), None);
    }

    #[test]
    fn navegacion_entre_pantallas() {
        let mut m = model(true);
        m.error = Some("e".into());
        m.choose_host();
        assert_eq!((m.screen, m.error.clone()), (Screen::Host, None));
        m.error = Some("e".into());
        m.back();
        assert_eq!((m.screen, m.error.clone()), (Screen::Role, None));
        m.error = Some("e".into());
        m.choose_operator();
        assert_eq!((m.screen, m.error.clone()), (Screen::Operator, None));
        m.error = Some("e".into());
        m.back();
        assert_eq!((m.screen, m.error.clone()), (Screen::Role, None));
        m.choose_maintenance();
        assert_eq!(m.screen, Screen::Maintenance);
        m.error = Some("e".into());
        m.back();
        assert_eq!((m.screen, m.error.as_deref()), (Screen::Role, Some("e")));
        m.choose_maintenance();
        m.error = Some("e".into());
        m.reconfigure();
        assert_eq!((m.screen, m.error.as_deref()), (Screen::Role, Some("e")));
    }

    #[test]
    fn reglas_de_habilitado() {
        let m = model(true);
        assert!(m.host_ready() && m.operator_ready() && m.uninstall_enabled());

        let sin_carga = model(false);
        assert!(!sin_carga.host_ready() && !sin_carga.operator_ready());
        assert!(sin_carga.uninstall_enabled());

        let sin_layout = Model::with_env(Err("x".into()), Vec::new(), true);
        assert!(!sin_layout.host_ready() && !sin_layout.operator_ready());
        assert!(!sin_layout.uninstall_enabled());
    }

    #[test]
    fn show_rrs_es_siempre_opcional() {
        let mut m = model(true);
        assert!(!m.show_rrs());
        m.unattended = true;
        assert!(!m.show_rrs(), "desatendido ya no fuerza .rrs");
        m.set_host_source(HostRelaySource::Local);
        assert!(!m.show_rrs(), "relay local ya no fuerza .rrs");
        m.export_rrs = true;
        assert!(m.show_rrs());
    }

    #[test]
    fn importar_rrs_y_volver_al_inicio() {
        let dir = TempDir::new("import");
        let rrs = dir.file(
            "a.rrs",
            ConnectionInfo {
                relay_addr: "203.0.113.10:4433".into(),
                host: Some(HostIdentity {
                    id: Some(123_456_789),
                    key: sample_key(),
                }),
            }
            .to_text()
            .as_bytes(),
        );
        let mut m = model(true);
        m.choose_operator();
        m.conn_path = format!(" {} ", rrs.display());
        m.load_rrs_clicked();
        assert_eq!(m.error, None);
        assert_eq!(m.op_relay, "203.0.113.10:4433");
        assert!(
            m.imported_host_text()
                .unwrap()
                .starts_with("Clave importada del .rrs: ID 123-456-789 |")
        );
        m.error = Some("e".into());
        m.home();
        assert_eq!(m.screen, Screen::Role);
        assert!(m.imported_host.is_none() && m.error.is_none());
    }

    #[test]
    fn instalar_host_valida_relay_y_contrasenas() {
        let mut m = model(true);
        m.choose_host();
        m.ext_relay = "203.0.113.10:4433".into();
        // Contrasena del relay corta
        assert!(
            m.install_host(secret("corta"), secret("corta"), secret(""), secret(""))
                .is_none()
        );
        assert_eq!(
            m.error.as_deref(),
            Some("la contrasena del relay debe tener entre 12 y 128 caracteres")
        );
        // Contrasenas del relay no coinciden
        assert!(
            m.install_host(
                secret("una contrasena larga"),
                secret("otra contrasena larga"),
                secret(""),
                secret("")
            )
            .is_none()
        );
        assert_eq!(
            m.error.as_deref(),
            Some("las contrasenas del relay no coinciden")
        );
        // Desatendido con contrasena corta
        m.unattended = true;
        assert!(
            m.install_host(
                secret(RELAY_PW),
                secret(RELAY_PW),
                secret("corta"),
                secret("corta")
            )
            .is_none()
        );
        assert_eq!(
            m.error.as_deref(),
            Some("la contrasena debe tener entre 12 y 128 caracteres")
        );
        // Desatendido no coincide
        assert!(
            m.install_host(
                secret(RELAY_PW),
                secret(RELAY_PW),
                secret("una contrasena larga"),
                secret("otra contrasena larga")
            )
            .is_none()
        );
        assert_eq!(m.error.as_deref(), Some("las contrasenas no coinciden"));
        assert_eq!(m.screen, Screen::Host);

        m.set_host_source(HostRelaySource::Local);
        m.relay_host = String::new();
        assert!(
            m.install_host(secret(RELAY_PW), secret(RELAY_PW), secret(""), secret(""))
                .is_none()
        );
        assert_eq!(m.error, plan::public_relay_addr("").err());

        let mut sin_layout = Model::with_env(Err("sin carpetas".into()), Vec::new(), true);
        assert!(
            sin_layout
                .install_host(secret(RELAY_PW), secret(RELAY_PW), secret(""), secret(""))
                .is_none()
        );
        assert_eq!(sin_layout.error.as_deref(), Some("sin carpetas"));
    }

    #[test]
    fn instalar_host_externo_arma_el_mismo_plan() {
        let mut m = model(true);
        m.choose_host();
        m.ext_relay = "203.0.113.10".into();
        m.autostart = true;
        let job = m
            .install_host(secret(RELAY_PW), secret(RELAY_PW), secret(""), secret(""))
            .unwrap();
        let esperado = plan::host_plan(
            &Layout::for_tests(),
            &HostOptions {
                unattended: false,
                autostart: true,
                public_relay: "203.0.113.10:4433".into(),
                local_relay: false,
                connection_file: None,
            },
        )
        .unwrap();
        assert_eq!(job.plan, esperado);
        assert_eq!(job.job, "Recibir soporte");
        assert!(job.secrets.password.is_none());
        assert_eq!(
            job.secrets.relay_password.as_deref().map(String::as_str),
            Some(RELAY_PW)
        );
        assert_eq!(m.screen, Screen::Running);
        assert_eq!(m.finished_role, Some(FinishedRole::Host));
        assert_eq!(m.running_heading(), "Recibir soporte: en curso...");
    }

    #[test]
    fn instalar_host_local_desatendido_lleva_ambas_contrasenas_en_secrets() {
        let mut m = model(true);
        m.choose_host();
        m.set_host_source(HostRelaySource::Local);
        m.unattended = true;
        m.export_rrs = true;
        m.out_path = r" C:\Users\Prueba\Desktop\x.rrs ".into();
        let job = m
            .install_host(
                secret(RELAY_PW),
                secret(RELAY_PW),
                secret("contrasena-larga-1"),
                secret("contrasena-larga-1"),
            )
            .unwrap();
        assert_eq!(
            job.secrets.password.as_deref().map(String::as_str),
            Some("contrasena-larga-1")
        );
        assert_eq!(
            job.secrets.relay_password.as_deref().map(String::as_str),
            Some(RELAY_PW)
        );
        let esperado = plan::host_plan(
            &Layout::for_tests(),
            &HostOptions {
                unattended: true,
                autostart: false,
                public_relay: "192.168.1.20:4433".into(),
                local_relay: true,
                connection_file: Some(r"C:\Users\Prueba\Desktop\x.rrs".into()),
            },
        )
        .unwrap();
        assert_eq!(job.plan, esperado);
    }

    #[test]
    fn instalar_operador_y_desinstalar_arman_el_mismo_plan() {
        let mut m = model(true);
        m.choose_operator();
        m.op_relay = "203.0.113.10".into();
        let job = m
            .install_operator(secret(RELAY_PW), secret(RELAY_PW))
            .unwrap();
        let esperado = plan::operator_plan(
            &Layout::for_tests(),
            &OperatorOptions {
                connection: ConnectionInfo {
                    relay_addr: "203.0.113.10:4433".into(),
                    host: None,
                },
            },
        )
        .unwrap();
        assert_eq!(job.plan, esperado);
        assert_eq!(job.job, "Agente de soporte");
        assert_eq!(
            job.secrets.relay_password.as_deref().map(String::as_str),
            Some(RELAY_PW)
        );
        assert_eq!(m.error, None);
        assert_eq!(m.finished_role, Some(FinishedRole::Operator));

        let mut m = model(true);
        m.choose_maintenance();
        m.keep_data = false;
        let job = m.uninstall().unwrap();
        assert_eq!(
            job.plan,
            plan::uninstall_plan(&Layout::for_tests(), UninstallOptions { keep_data: false })
        );
        assert_eq!(job.job, "Desinstalar");
        assert_eq!(m.finished_role, Some(FinishedRole::Uninstall));

        let mut sin_layout = Model::with_env(Err("sin carpetas".into()), Vec::new(), true);
        assert!(sin_layout.uninstall().is_none());
        assert_eq!(sin_layout.error.as_deref(), Some("sin carpetas"));
    }

    #[test]
    fn las_contrasenas_se_borran_en_cada_salida() {
        let mut m = model(true);
        m.choose_host();
        m.ext_relay = "203.0.113.10:4433".into();
        m.unattended = true;
        assert!(!m.take_password_wipe());
        assert!(
            m.install_host(
                secret(RELAY_PW),
                secret(RELAY_PW),
                secret("corta"),
                secret("corta")
            )
            .is_none()
        );
        assert!(
            m.password.is_empty()
                && m.confirm.is_empty()
                && m.relay_password.is_empty()
                && m.relay_confirm.is_empty()
        );
        assert!(m.take_password_wipe());
        assert!(!m.take_password_wipe(), "se pide una vez por salida");
        let job = m
            .install_host(
                secret(RELAY_PW),
                secret(RELAY_PW),
                secret("contrasena-larga-1"),
                secret("contrasena-larga-1"),
            )
            .unwrap();
        assert!(job.secrets.password.is_some());
        assert!(job.secrets.relay_password.is_some());
        assert!(m.password.is_empty() && m.relay_password.is_empty());
        assert!(m.take_password_wipe());
        m.choose_host();
        m.reject_password();
        assert_eq!(m.error.as_deref(), Some(INVALID_PASSWORD));
        assert!(m.take_password_wipe());
        m.back();
        assert!(m.take_password_wipe());
        m.worker_done(Err("x".into()));
        m.home();
        assert!(m.take_password_wipe());
    }

    #[test]
    fn pantalla_final_con_los_textos_de_egui() {
        let mut m = model(true);
        m.choose_host();
        m.ext_relay = "203.0.113.10:4433".into();
        let _job = m
            .install_host(secret(RELAY_PW), secret(RELAY_PW), secret(""), secret(""))
            .unwrap();
        m.worker_line("linea".into());
        assert_eq!(m.log, ["linea"]);
        m.worker_done(Ok(Outcome::default()));
        assert_eq!(m.screen, Screen::Finished);
        assert_eq!(m.finished_heading(), "Recibir soporte: completado");
        assert_eq!(
            m.finished_lines(),
            [
                "Relay: 203.0.113.10:4433",
                "Abra \"Awawa - Este equipo\" y comparta el ID y la contrasena temporal con el agente de soporte."
            ]
        );
        assert!(m.can_launch());
        assert_eq!(m.detail_open, Some(false));
        assert_eq!(m.result_error(), None);

        // Desatendido sin .rrs: muestra relay e ID permanente formateado XXX-XXX-XXX.
        m.result = Some(Ok(Outcome {
            host: Some(HostIdentity {
                id: Some(123_456_789),
                key: sample_key(),
            }),
            connection_file: None,
            connection: None,
        }));
        let lines = m.finished_lines();
        assert_eq!(lines[0], "Relay: 203.0.113.10:4433");
        assert_eq!(lines[1], "ID permanente del equipo: 123-456-789");
        assert!(lines[2].contains("contrasena desatendida"));

        // Con archivo de conexion opcional.
        m.result = Some(Ok(Outcome {
            host: None,
            connection_file: Some(r"C:\x\Awawa-conexion.rrs".into()),
            connection: Some(ConnectionInfo {
                relay_addr: "203.0.113.10:4433".into(),
                host: Some(HostIdentity {
                    id: Some(7),
                    key: sample_key(),
                }),
            }),
        }));
        let lines = m.finished_lines();
        assert_eq!(lines[0], "Archivo de conexion para el otro equipo:");
        assert_eq!(lines[1], r"C:\x\Awawa-conexion.rrs");
        assert_eq!(lines[2], "Relay: 203.0.113.10:4433");
        assert_eq!(
            lines[3],
            format!(
                "ID del equipo: 000-000-007 | huella de la clave: {}",
                connection::host_key_fingerprint(&sample_key())
            )
        );
        assert_eq!(lines.len(), 5);

        // Con error.
        m.worker_done(Err("fallo".into()));
        assert_eq!(m.finished_heading(), "Recibir soporte: con errores");
        assert_eq!(m.result_error(), Some("fallo"));
        assert!(m.finished_lines().is_empty() && !m.can_launch());
        assert_eq!(m.detail_open, Some(false));
        m.toggle_detail();
        assert_eq!(m.detail_open, Some(true));

        // Desinstalar.
        let mut m = model(true);
        m.choose_maintenance();
        let _job = m.uninstall().unwrap();
        m.worker_done(Err("x".into()));
        assert_eq!(m.detail_open, Some(true));
        m.worker_done(Ok(Outcome::default()));
        assert!(!m.can_launch() && m.finished_lines().is_empty());
        assert!(m.log_path_text().starts_with("Registro: "));
    }

    #[test]
    fn abrir_ahora_sin_carpetas_muestra_el_error() {
        let mut m = Model::with_env(Err("sin carpetas".into()), Vec::new(), true);
        m.finished_role = Some(FinishedRole::Host);
        assert!(!m.launch_clicked());
        assert_eq!(m.error.as_deref(), Some("sin carpetas"));
        let mut m = model(true);
        m.finished_role = Some(FinishedRole::Uninstall);
        assert!(m.launch_clicked());
    }

    #[test]
    fn selector_de_ips() {
        let mut m = model(true);
        m.choose_ip(1);
        assert_eq!(m.relay_host, "10.0.0.5");
        m.choose_ip(9);
        assert_eq!(m.relay_host, "10.0.0.5");
    }
}
