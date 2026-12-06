//! Asistente grafico (eframe/egui): elegir rol, seleccionar relay de la lista activa, ejecutar el
//! plan en un hilo aparte y mostrar el resultado.
//!
//! Camino feliz (2-3 clics):
//! - Host: "Recibir soporte" -> relay activo preseleccionado -> "Instalar" -> "Abrir ahora".
//! - Agente: "Dar soporte" -> relay activo preseleccionado -> "Instalar" -> "Abrir ahora".
//!
//! Las opciones tecnicas (relay local, relay personalizado con `.der`, archivo `.rrs` y acceso
//! desatendido) permanecen disponibles bajo "Opciones avanzadas".
//!
//! La contrasena desatendida vive solo en memoria: se mueve a `Secrets` al instalar y los campos se
//! borran (`zeroize`) al enviarla y al cerrar. El historial de deshacer de sus `TextEdit` se vacia
//! en cada cuadro y al enviar.

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};

use awawa_diag::{PlanAction, Stage};
use awawa_protocol::{RelayEntry, embedded_catalog};
use awawa_service::admin_pipe::password_len_ok;
use eframe::egui;
use zeroize::{Zeroize, Zeroizing};

use crate::connection::{self, ConnectionInfo};
use crate::paths::Layout;
use crate::plan::{self, Action, HostOptions, OperatorOptions, UninstallOptions};
use crate::real::RealSystem;
use crate::splash::{self, Splash};
use crate::system::{Outcome, PlanError, Secrets, run_plan};
use crate::{ipv4, payload};

const TITLE: &str = "Awawa - Instalador";

/// Aviso de la primera pantalla: el diagnostico remoto envia datos tecnicos (plan 4.8).
const DIAG_NOTICE: &str = "Awawa envia datos tecnicos de diagnostico al arrancar y al fallar (sin datos personales). Ver README.";

/// Tipo de la accion para el evento `plan_run` y, solo con `Run`, su etiqueta fija. Sin comodin: una
/// variante nueva de `Action` no compila hasta decidir su correspondencia. A `awawa_diag` nunca van
/// argumentos de comandos, rutas ni el contenido de `Secrets`.
fn plan_action_info(action: &Action) -> (PlanAction, Option<&'static str>) {
    match action {
        Action::Run { label, .. } => (PlanAction::Run, Some(*label)),
        Action::CreateInstallDir(_) => (PlanAction::CreateInstallDir, None),
        Action::Extract { .. } => (PlanAction::Extract, None),
        Action::ValidateProgramFiles(_) => (PlanAction::ValidateProgramFiles, None),
        Action::CreateRelayDataDir(_) => (PlanAction::CreateRelayDataDir, None),
        Action::CreateDir(_) => (PlanAction::CreateDir, None),
        Action::WriteFile { .. } => (PlanAction::WriteFile, None),
        Action::RemoveFile(_) => (PlanAction::RemoveFile, None),
        Action::RemoveDir(_) => (PlanAction::RemoveDir, None),
        Action::RemoveDirIfEmpty(_) => (PlanAction::RemoveDirIfEmpty, None),
        Action::WaitForFile { .. } => (PlanAction::WaitForFile, None),
        Action::CreateShortcut(_) => (PlanAction::CreateShortcut, None),
        Action::RemoveService(_) => (PlanAction::RemoveService, None),
        Action::StartService => (PlanAction::StartService, None),
        Action::RestartService => (PlanAction::RestartService, None),
        Action::ConfigurePassword => (PlanAction::ConfigurePassword, None),
        Action::ReadServiceIdentity => (PlanAction::ReadServiceIdentity, None),
        Action::WriteConnectionFile { .. } => (PlanAction::WriteConnectionFile, None),
    }
}

/// Accion, posicion (base 0) y etiqueta del evento `plan_run` de un fallo de `run_plan`.
fn plan_failure_event(
    plan: &[Action],
    error: &PlanError,
) -> Option<(PlanAction, u32, Option<&'static str>)> {
    let (action, label) = plan_action_info(plan.get(error.step)?);
    Some((action, u32::try_from(error.step).unwrap_or(u32::MAX), label))
}

pub fn run() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(TITLE)
            .with_icon(splash::window_icon())
            .with_inner_size([640.0, 560.0])
            .with_min_inner_size([520.0, 440.0]),
        ..Default::default()
    };
    eframe::run_native(
        TITLE,
        options,
        Box::new(|_cc| Ok(Box::new(InstallerApp::new()))),
    )
}

fn diag_notice(ui: &mut egui::Ui) -> egui::Response {
    ui.label(egui::RichText::new(DIAG_NOTICE).small())
}

fn password_id() -> egui::Id {
    egui::Id::unique("installer_password")
}

fn confirm_id() -> egui::Id {
    egui::Id::unique("installer_password_confirm")
}

/// Vacia el historial de deshacer de los dos campos de contrasena (como el formulario del operador).
fn clear_password_undo(ctx: &egui::Context) {
    for id in [password_id(), confirm_id()] {
        if let Some(mut state) = egui::TextEdit::load_state(ctx, id) {
            state.clear_undoer();
            state.store(ctx, id);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Role,
    Host,
    Operator,
    Maintenance,
    Running,
    Finished,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostRelaySource {
    Catalog,
    Local,
    CustomExternal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OperatorRelaySource {
    Catalog,
    File,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FinishedRole {
    Host,
    Operator,
    Uninstall,
}

enum WorkerMsg {
    Line(String),
    Done(Result<Outcome, String>),
}

struct InstallerApp {
    layout: Result<Layout, String>,
    screen: Screen,
    splash: Splash,
    // Catalogo de relays activos
    selected_relay_id: String,
    // Host
    host_source: HostRelaySource,
    unattended: bool,
    autostart: bool,
    export_rrs: bool,
    ips: Vec<String>,
    relay_host: String,
    ext_relay: String,
    ext_pin_path: String,
    ext_info: Option<ConnectionInfo>,
    out_path: String,
    password: String,
    confirm: String,
    // Operador
    operator_source: OperatorRelaySource,
    conn_path: String,
    manual_relay: String,
    manual_pin: String,
    manual_key: String,
    imported: Option<ConnectionInfo>,
    // Mantenimiento
    keep_data: bool,
    // Comun
    error: Option<String>,
    job: &'static str,
    finished_role: Option<FinishedRole>,
    log: Vec<String>,
    rx: Option<Receiver<WorkerMsg>>,
    result: Option<Result<Outcome, String>>,
    log_path: PathBuf,
    /// Cuadros que ya llamaron a `ui` (para registrar `UiReady` una sola vez).
    frames: u8,
}

impl Drop for InstallerApp {
    fn drop(&mut self) {
        self.password.zeroize();
        self.confirm.zeroize();
    }
}

impl InstallerApp {
    fn new() -> Self {
        let layout = Layout::detect();
        let ips: Vec<String> = ipv4::local_ipv4().iter().map(ToString::to_string).collect();
        let out_path = layout
            .as_ref()
            .map(|l| l.default_connection_file().display().to_string())
            .unwrap_or_default();
        let default_relay_id = embedded_catalog().default_relay().id.clone();
        Self {
            layout,
            screen: Screen::Role,
            splash: Splash::default(),
            selected_relay_id: default_relay_id,
            host_source: HostRelaySource::Catalog,
            unattended: false,
            autostart: false,
            export_rrs: false,
            relay_host: ips.first().cloned().unwrap_or_default(),
            ips,
            ext_relay: String::new(),
            ext_pin_path: String::new(),
            ext_info: None,
            out_path,
            password: String::new(),
            confirm: String::new(),
            operator_source: OperatorRelaySource::Catalog,
            conn_path: String::new(),
            manual_relay: String::new(),
            manual_pin: String::new(),
            manual_key: String::new(),
            imported: None,
            keep_data: true,
            error: None,
            job: "",
            finished_role: None,
            log: Vec::new(),
            rx: None,
            result: None,
            log_path: PathBuf::new(),
            frames: 0,
        }
    }

    /// `UiReady` y la recaptura de modulos, una sola vez: cuando ya se pinto el primer cuadro (la
    /// segunda llamada a `ui`; en la primera se pide un segundo cuadro).
    fn report_ui_ready(&mut self, ctx: &egui::Context) {
        match self.frames {
            0 => ctx.request_repaint(),
            1 => {
                awawa_diag::stage(Stage::UiReady);
                awawa_diag::recapture_modules();
            }
            _ => {}
        }
        self.frames = self.frames.saturating_add(1);
    }

    fn selected_catalog_relay(&self) -> &'static RelayEntry {
        let cat = embedded_catalog();
        cat.find(&self.selected_relay_id)
            .filter(|r| r.active)
            .unwrap_or_else(|| cat.default_relay())
    }

    fn render_catalog_selector(&mut self, ui: &mut egui::Ui, combo_id: &str) {
        let active = embedded_catalog().active_relays();
        let current = self.selected_catalog_relay();
        ui.horizontal(|ui| {
            ui.label("Servidor relay:");
            if active.len() <= 1 {
                ui.strong(current.display_label());
            } else {
                egui::ComboBox::from_id_salt(combo_id)
                    .selected_text(current.display_label())
                    .show_ui(ui, |ui| {
                        for entry in &active {
                            ui.selectable_value(
                                &mut self.selected_relay_id,
                                entry.id.clone(),
                                entry.display_label(),
                            );
                        }
                    });
            }
        });
    }

    fn start(
        &mut self,
        ctx: &egui::Context,
        job: &'static str,
        role: FinishedRole,
        plan: Vec<Action>,
        secrets: Secrets,
    ) {
        let Ok(layout) = self.layout.clone() else {
            return;
        };
        let log_path = layout.new_log_file();
        self.log_path = log_path.clone();
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&log_path)
                .ok();
            let stamp = || {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            };
            let mut log = |line: &str| {
                if let Some(f) = file.as_mut() {
                    let _ = writeln!(f, "{} {line}", stamp());
                }
                let _ = tx.send(WorkerMsg::Line(line.to_owned()));
                ctx.request_repaint();
            };
            log(&format!(
                "=== Awawa-Setup {} - {job} ===",
                env!("CARGO_PKG_VERSION")
            ));
            let mut sys = RealSystem::new(&layout);
            awawa_diag::stage(Stage::PlanStart);
            let result = run_plan(&plan, &mut sys, &secrets, &mut log);
            drop(secrets);
            let result = match result {
                Ok(outcome) => {
                    awawa_diag::stage(Stage::PlanDone);
                    Ok(outcome)
                }
                Err(e) => {
                    // Sin dialogo: la interfaz ya muestra el fallo.
                    if let Some((action, step, label)) = plan_failure_event(&plan, &e) {
                        awawa_diag::fatal_plan_run(action, step, label, &e.message);
                    }
                    Err(e.message)
                }
            };
            let _ = tx.send(WorkerMsg::Done(result));
            ctx.request_repaint();
        });
        self.job = job;
        self.finished_role = Some(role);
        self.log.clear();
        self.result = None;
        self.error = None;
        self.rx = Some(rx);
        self.screen = Screen::Running;
    }

    fn poll_worker(&mut self) {
        let Some(rx) = &self.rx else { return };
        while let Ok(msg) = rx.try_recv() {
            match msg {
                WorkerMsg::Line(line) => self.log.push(line),
                WorkerMsg::Done(result) => {
                    self.result = Some(result);
                    self.screen = Screen::Finished;
                }
            }
        }
        if self.screen == Screen::Finished {
            self.rx = None;
        }
    }

    fn install_host(&mut self, ctx: &egui::Context) -> Result<(), String> {
        let layout = self.layout.clone()?;
        let (public_relay, external_relay_pin) = match self.host_source {
            HostRelaySource::Catalog => {
                let entry = self.selected_catalog_relay();
                (entry.addr.clone(), Some(entry.primary_pin().to_vec()))
            }
            HostRelaySource::CustomExternal => {
                let info = self
                    .ext_info
                    .clone()
                    .ok_or("primero cargue y valide el pin del relay publico")?;
                (info.relay_addr, Some(info.relay_pin))
            }
            HostRelaySource::Local => (plan::public_relay_addr(&self.relay_host)?, None),
        };
        let needs_rrs =
            self.host_source != HostRelaySource::Catalog || self.unattended || self.export_rrs;
        let connection_file = if needs_rrs {
            let mut path = PathBuf::from(self.out_path.trim());
            if path.is_dir() {
                path.push(connection::DEFAULT_FILE_NAME);
            }
            Some(path)
        } else {
            None
        };
        if self.unattended {
            if !password_len_ok(&self.password) {
                return Err("la contrasena debe tener entre 12 y 128 caracteres".into());
            }
            if self.password != self.confirm {
                return Err("las contrasenas no coinciden".into());
            }
        }
        let opts = HostOptions {
            unattended: self.unattended,
            autostart: self.autostart,
            public_relay,
            external_relay_pin,
            connection_file,
        };
        let plan = plan::host_plan(&layout, &opts)?;
        let secrets = Secrets {
            password: self
                .unattended
                .then(|| Zeroizing::new(std::mem::take(&mut self.password))),
        };
        self.password.zeroize();
        self.confirm.zeroize();
        clear_password_undo(ctx);
        self.start(ctx, "Recibir soporte", FinishedRole::Host, plan, secrets);
        Ok(())
    }

    fn import(&mut self) -> Result<(), String> {
        let info = match self.operator_source {
            OperatorRelaySource::File => {
                connection::load_file(&PathBuf::from(self.conn_path.trim()))?
            }
            OperatorRelaySource::Manual => {
                let key = self.manual_key.trim();
                connection::from_files(
                    &self.manual_relay,
                    &PathBuf::from(self.manual_pin.trim()),
                    (!key.is_empty()).then(|| PathBuf::from(key)).as_deref(),
                )?
            }
            OperatorRelaySource::Catalog => return Ok(()),
        };
        self.imported = Some(info);
        Ok(())
    }

    /// Lee y valida la direccion y el `relay-cert.der` del relay publico (para mostrar su huella).
    fn load_external_relay(&mut self) -> Result<(), String> {
        let addr = plan::public_relay_addr(&self.ext_relay)?;
        let pin = PathBuf::from(self.ext_pin_path.trim());
        self.ext_info = Some(connection::from_files(&addr, &pin, None)?);
        Ok(())
    }

    fn install_operator(&mut self, ctx: &egui::Context) -> Result<(), String> {
        let layout = self.layout.clone()?;
        let connection = match self.operator_source {
            OperatorRelaySource::Catalog => {
                let entry = self.selected_catalog_relay();
                let info = ConnectionInfo {
                    relay_addr: entry.addr.clone(),
                    relay_pin: entry.primary_pin().to_vec(),
                    host: None,
                };
                info.validate()?;
                info
            }
            OperatorRelaySource::File | OperatorRelaySource::Manual => self
                .imported
                .clone()
                .ok_or("primero cargue el archivo de conexion o los datos manuales")?,
        };
        let plan = plan::operator_plan(&layout, &OperatorOptions { connection })?;
        self.start(
            ctx,
            "Agente de soporte",
            FinishedRole::Operator,
            plan,
            Secrets::default(),
        );
        Ok(())
    }

    fn uninstall(&mut self, ctx: &egui::Context) -> Result<(), String> {
        let layout = self.layout.clone()?;
        let plan = plan::uninstall_plan(
            &layout,
            UninstallOptions {
                keep_data: self.keep_data,
            },
        );
        self.start(
            ctx,
            "Desinstalar",
            FinishedRole::Uninstall,
            plan,
            Secrets::default(),
        );
        Ok(())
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

    fn can_install(&self) -> bool {
        payload::is_present() && self.layout.is_ok()
    }

    fn show_error(&self, ui: &mut egui::Ui) {
        if let Some(e) = &self.error {
            ui.colored_label(egui::Color32::from_rgb(200, 40, 40), e);
        }
    }

    fn role_screen(&mut self, ui: &mut egui::Ui) {
        ui.heading("Que desea hacer en este equipo?");
        ui.add_space(12.0);
        if ui
            .add_sized([320.0, 36.0], egui::Button::new("Recibir soporte (Host)"))
            .clicked()
        {
            self.error = None;
            self.screen = Screen::Host;
        }
        ui.label(
            "Para que un tecnico pueda ayudarte. Solo compartiras un ID y una contrasena temporal.",
        );
        ui.add_space(12.0);
        if ui
            .add_sized(
                [320.0, 36.0],
                egui::Button::new("Dar soporte (Agente de soporte)"),
            )
            .clicked()
        {
            self.error = None;
            self.screen = Screen::Operator;
        }
        ui.label("Para conectarte al equipo de un usuario usando su ID y contrasena temporal.");
        ui.add_space(18.0);
        ui.separator();
        ui.add_space(6.0);
        if ui
            .button("Mantenimiento (reconfigurar o desinstalar)")
            .clicked()
        {
            self.error = None;
            self.screen = Screen::Maintenance;
        }
        ui.add_space(10.0);
        diag_notice(ui);
    }

    fn host_screen(&mut self, ui: &mut egui::Ui) {
        ui.heading("Recibir soporte (Host)");
        ui.label(
            "Instala Awawa en este equipo para recibir asistencia remota con aprobacion local.",
        );
        ui.add_space(8.0);

        if self.host_source == HostRelaySource::Catalog {
            self.render_catalog_selector(ui, "host_catalog_relay");
            ui.add_space(4.0);
        }

        ui.checkbox(&mut self.autostart, "Abrir Awawa al iniciar sesion");
        ui.add_space(6.0);

        egui::CollapsingHeader::new("Opciones avanzadas")
            .default_open(self.host_source != HostRelaySource::Catalog || self.unattended)
            .show(ui, |ui| {
                ui.label("Modo de conexion:");
                ui.radio_value(
                    &mut self.host_source,
                    HostRelaySource::Catalog,
                    "Servidor de la lista activa (recomendado)",
                );
                ui.radio_value(
                    &mut self.host_source,
                    HostRelaySource::Local,
                    "Relay en este equipo (solo red local)",
                );
                ui.radio_value(
                    &mut self.host_source,
                    HostRelaySource::CustomExternal,
                    "Relay personalizado (IP y archivo relay-cert.der propios)",
                );
                ui.add_space(4.0);

                match self.host_source {
                    HostRelaySource::Catalog => {
                        ui.checkbox(&mut self.export_rrs, "Exportar archivo de conexion (.rrs)");
                    }
                    HostRelaySource::Local => {
                        ui.label("Direccion de este equipo para el otro equipo (IPv4 o nombre):");
                        ui.horizontal(|ui| {
                            egui::ComboBox::from_id_salt("ips")
                                .selected_text("IPv4 detectadas")
                                .show_ui(ui, |ui| {
                                    for ip in &self.ips {
                                        ui.selectable_value(&mut self.relay_host, ip.clone(), ip);
                                    }
                                });
                            ui.add(
                                egui::TextEdit::singleline(&mut self.relay_host)
                                    .desired_width(200.0),
                            );
                            ui.label(":4433");
                        });
                    }
                    HostRelaySource::CustomExternal => {
                        ui.label("Direccion del relay (IP o nombre[:puerto]):");
                        let addr_changed = ui
                            .add(
                                egui::TextEdit::singleline(&mut self.ext_relay)
                                    .desired_width(f32::INFINITY),
                            )
                            .changed();
                        ui.label("Pin (ruta de relay-cert.der):");
                        let pin_changed = ui
                            .add(
                                egui::TextEdit::singleline(&mut self.ext_pin_path)
                                    .desired_width(f32::INFINITY),
                            )
                            .changed();
                        if addr_changed || pin_changed {
                            self.ext_info = None;
                        }
                        if ui.button("Cargar y validar").clicked() {
                            self.ext_info = None;
                            self.error = self.load_external_relay().err();
                        }
                        if let Some(info) = &self.ext_info {
                            ui.label(format!("Relay: {}", info.relay_addr));
                            ui.label(format!(
                                "Huella del pin: {}",
                                connection::pin_fingerprint(&info.relay_pin)
                            ));
                        }
                    }
                }

                ui.add_space(4.0);
                ui.checkbox(
                    &mut self.unattended,
                    "Acceso desatendido (servicio de Windows con contrasena persistente)",
                );
                if self.unattended {
                    egui::Grid::new("pw").num_columns(2).show(ui, |ui| {
                        ui.label("Contrasena (12-128):");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.password)
                                .id(password_id())
                                .password(true)
                                .desired_width(260.0),
                        );
                        ui.end_row();
                        ui.label("Confirmar:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.confirm)
                                .id(confirm_id())
                                .password(true)
                                .desired_width(260.0),
                        );
                        ui.end_row();
                    });
                    clear_password_undo(ui.ctx());
                }

                let show_rrs = self.host_source != HostRelaySource::Catalog
                    || self.unattended
                    || self.export_rrs;
                if show_rrs {
                    ui.add_space(4.0);
                    ui.label("Archivo de conexion (.rrs) a generar:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.out_path).desired_width(f32::INFINITY),
                    );
                }
            });

        ui.add_space(10.0);
        self.show_error(ui);
        ui.horizontal(|ui| {
            if ui.button("Atras").clicked() {
                self.error = None;
                self.screen = Screen::Role;
            }
            let ready = self.can_install()
                && (self.host_source != HostRelaySource::CustomExternal || self.ext_info.is_some());
            if ui
                .add_enabled(ready, egui::Button::new("Instalar"))
                .clicked()
            {
                let ctx = ui.ctx().clone();
                if let Err(e) = self.install_host(&ctx) {
                    self.error = Some(e);
                }
            }
        });
    }

    fn operator_screen(&mut self, ui: &mut egui::Ui) {
        ui.heading("Dar soporte (Agente de soporte)");
        ui.label("Instala la consola para conectarte a equipos asistidos usando su ID y contrasena temporal.");
        ui.add_space(8.0);

        if self.operator_source == OperatorRelaySource::Catalog {
            self.render_catalog_selector(ui, "operator_catalog_relay");
            ui.add_space(6.0);
        }

        egui::CollapsingHeader::new("Opciones avanzadas")
            .default_open(self.operator_source != OperatorRelaySource::Catalog)
            .show(ui, |ui| {
                ui.label("Origen de la configuracion:");
                ui.radio_value(
                    &mut self.operator_source,
                    OperatorRelaySource::Catalog,
                    "Servidor de la lista activa (recomendado)",
                );
                ui.radio_value(
                    &mut self.operator_source,
                    OperatorRelaySource::File,
                    "Importar archivo de conexion del Host (.rrs)",
                );
                ui.radio_value(
                    &mut self.operator_source,
                    OperatorRelaySource::Manual,
                    "Introducir los datos a mano",
                );
                ui.add_space(4.0);

                match self.operator_source {
                    OperatorRelaySource::Catalog => {}
                    OperatorRelaySource::File => {
                        ui.label("Ruta del archivo .rrs:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.conn_path)
                                .desired_width(f32::INFINITY),
                        );
                    }
                    OperatorRelaySource::Manual => {
                        egui::Grid::new("manual").num_columns(2).show(ui, |ui| {
                            ui.label("Relay (ip:4433):");
                            ui.text_edit_singleline(&mut self.manual_relay);
                            ui.end_row();
                            ui.label("Pin (relay-cert.der):");
                            ui.text_edit_singleline(&mut self.manual_pin);
                            ui.end_row();
                            ui.label("Clave del host (opcional, 32 bytes):");
                            ui.text_edit_singleline(&mut self.manual_key);
                            ui.end_row();
                        });
                    }
                }

                if self.operator_source != OperatorRelaySource::Catalog {
                    if ui.button("Cargar y validar").clicked() {
                        self.imported = None;
                        self.error = self.import().err();
                    }
                    if let Some(info) = &self.imported {
                        ui.separator();
                        ui.label(format!("Relay: {}", info.relay_addr));
                        ui.label(format!(
                            "Huella del pin: {}",
                            connection::pin_fingerprint(&info.relay_pin)
                        ));
                        match &info.host {
                            Some(host) => ui.label(format!(
                                "Equipo desatendido: ID {} | huella de la clave {}",
                                host.id
                                    .map(|id| id.to_string())
                                    .unwrap_or_else(|| "(sin ID)".into()),
                                connection::host_key_fingerprint(&host.key)
                            )),
                            None => {
                                ui.label("Sin clave de equipo desatendido (solo bajo demanda).")
                            }
                        };
                    }
                }
            });

        ui.add_space(10.0);
        self.show_error(ui);
        ui.horizontal(|ui| {
            if ui.button("Atras").clicked() {
                self.error = None;
                self.screen = Screen::Role;
            }
            let ready = self.can_install()
                && (self.operator_source == OperatorRelaySource::Catalog
                    || self.imported.is_some());
            if ui
                .add_enabled(ready, egui::Button::new("Instalar"))
                .clicked()
            {
                let ctx = ui.ctx().clone();
                if let Err(e) = self.install_operator(&ctx) {
                    self.error = Some(e);
                }
            }
        });
    }

    fn maintenance_screen(&mut self, ui: &mut egui::Ui) {
        ui.heading("Mantenimiento");
        ui.label("Reconfigurar: vuelva a elegir un rol o servidor; la instalacion existente se actualiza.");
        if ui.button("Reconfigurar").clicked() {
            self.screen = Screen::Role;
        }
        ui.separator();
        ui.label("Desinstalar: quita accesos directos, la tarea del relay, el servicio, la regla de firewall y los archivos de Program Files.");
        ui.checkbox(
            &mut self.keep_data,
            "Conservar %ProgramData%\\Awawa y Awawa-Relay (verificador, identidad y clave del relay)",
        );
        self.show_error(ui);
        ui.horizontal(|ui| {
            if ui.button("Atras").clicked() {
                self.screen = Screen::Role;
            }
            if ui
                .add_enabled(self.layout.is_ok(), egui::Button::new("Desinstalar"))
                .clicked()
            {
                let ctx = ui.ctx().clone();
                if let Err(e) = self.uninstall(&ctx) {
                    self.error = Some(e);
                }
            }
        });
    }

    fn log_view(&self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .stick_to_bottom(true)
            .max_height(240.0)
            .show(ui, |ui| {
                for line in &self.log {
                    ui.monospace(line);
                }
            });
    }

    fn finished_screen(&mut self, ui: &mut egui::Ui) {
        let mut can_launch = false;
        match &self.result {
            Some(Ok(outcome)) => {
                ui.heading(format!("{}: completado", self.job));
                if let (Some(path), Some(info)) = (&outcome.connection_file, &outcome.connection) {
                    ui.label("Archivo de conexion para el otro equipo:");
                    ui.monospace(path.display().to_string());
                    ui.label(format!("Relay: {}", info.relay_addr));
                    ui.label(format!(
                        "Huella del pin: {}",
                        connection::pin_fingerprint(&info.relay_pin)
                    ));
                    if let Some(host) = &info.host {
                        ui.label(format!(
                            "ID del equipo: {} | huella de la clave: {}",
                            host.id.map(|id| id.to_string()).unwrap_or_default(),
                            connection::host_key_fingerprint(&host.key)
                        ));
                    }
                    ui.label("Copie el archivo al otro equipo y ejecute alli este instalador con el rol Agente de soporte.");
                } else {
                    match self.finished_role {
                        Some(FinishedRole::Host) => {
                            ui.label("Abra \"Awawa - Este equipo\" y comparta el ID y la contrasena temporal con el agente de soporte.");
                        }
                        Some(FinishedRole::Operator) => {
                            ui.label("Abra \"Agente de soporte\" e ingrese el ID y la contrasena temporal que le compartio el usuario.");
                        }
                        _ => {}
                    }
                }
                can_launch = matches!(
                    self.finished_role,
                    Some(FinishedRole::Host | FinishedRole::Operator)
                );
            }
            Some(Err(e)) => {
                ui.heading(format!("{}: con errores", self.job));
                ui.colored_label(egui::Color32::from_rgb(200, 40, 40), e);
            }
            None => {}
        }
        ui.add_space(6.0);
        self.show_error(ui);
        egui::CollapsingHeader::new("Ver detalle tecnico")
            .default_open(matches!(self.result, Some(Err(_))))
            .show(ui, |ui| {
                ui.label(format!("Registro: {}", self.log_path.display()));
                self.log_view(ui);
            });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if can_launch && ui.button("Abrir ahora").clicked() {
                if let Err(e) = self.launch_installed_app() {
                    self.error = Some(e);
                } else {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
            if ui.button("Volver al inicio").clicked() {
                self.imported = None;
                self.error = None;
                self.screen = Screen::Role;
            }
            if ui.button("Cerrar").clicked() {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            }
        });
    }
}

impl eframe::App for InstallerApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.report_ui_ready(ui.ctx());
        self.poll_worker();
        if self.splash.show(ui) {
            return;
        }
        egui::CentralPanel::default().show(ui, |ui| {
            if let Err(e) = &self.layout {
                ui.colored_label(
                    egui::Color32::from_rgb(200, 40, 40),
                    format!("No se pudieron leer las carpetas del sistema: {e}"),
                );
            }
            if !payload::is_present() {
                ui.colored_label(
                    egui::Color32::from_rgb(200, 120, 0),
                    "Instalador de desarrollo sin carga: no puede instalar. Use dist\\Awawa-Setup-<version>.exe (scripts\\package.ps1).",
                );
                ui.separator();
            }
            match self.screen {
                Screen::Role => self.role_screen(ui),
                Screen::Host => self.host_screen(ui),
                Screen::Operator => self.operator_screen(ui),
                Screen::Maintenance => self.maintenance_screen(ui),
                Screen::Running => {
                    ui.heading(format!("{}: en curso...", self.job));
                    ui.label("No cierre esta ventana.");
                    self.log_view(ui);
                }
                Screen::Finished => self.finished_screen(ui),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmdline::CommandSpec;
    use crate::plan::HostOptions;
    use crate::system::fake::FakeSystem;

    fn run_headless(size: egui::Vec2, mut f: impl FnMut(&mut egui::Ui)) {
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            ..Default::default()
        };
        // Dos pasadas: la primera inicializa las fuentes.
        for _ in 0..2 {
            let mut output = ctx.run_ui(input.clone(), |ui| f(ui));
            output.textures_delta.clear();
        }
    }

    #[test]
    fn el_fallo_del_plan_lleva_accion_y_posicion() {
        let layout = Layout::for_tests();
        let opts = HostOptions {
            unattended: false,
            autostart: false,
            public_relay: "192.168.1.20:4433".into(),
            external_relay_pin: None,
            connection_file: Some(r"C:\Users\Prueba\Desktop\Awawa-conexion.rrs".into()),
        };
        let plan = plan::host_plan(&layout, &opts).unwrap();
        let mut sys = FakeSystem::new();
        sys.fail_validation = true;
        let err = run_plan(&plan, &mut sys, &Secrets::default(), &mut |_| {}).unwrap_err();
        let (action, step, label) = plan_failure_event(&plan, &err).unwrap();
        assert_eq!(action, PlanAction::ValidateProgramFiles);
        assert_eq!(step as usize, err.step);
        assert!(step > 0, "falla en una accion intermedia");
        assert_eq!(label, None);
        // Una posicion fuera del plan no inventa un evento.
        let out_of_range = PlanError {
            step: plan.len(),
            message: String::new(),
        };
        assert_eq!(plan_failure_event(&plan, &out_of_range), None);
    }

    #[test]
    fn solo_run_lleva_etiqueta() {
        let run = Action::Run {
            label: "Crear regla de firewall",
            cmd: CommandSpec::new("netsh.exe".into(), &["advfirewall"]),
            allow_fail: false,
        };
        assert_eq!(
            plan_action_info(&run),
            (PlanAction::Run, Some("Crear regla de firewall"))
        );
        // `WriteFile` tiene etiqueta en el plan, pero no viaja en el evento.
        let write = Action::WriteFile {
            path: PathBuf::from(r"C:\x"),
            bytes: Vec::new(),
            label: "Escribir pin",
        };
        assert_eq!(plan_action_info(&write), (PlanAction::WriteFile, None));
        assert_eq!(
            plan_action_info(&Action::ConfigurePassword),
            (PlanAction::ConfigurePassword, None)
        );
        let at_two = PlanError {
            step: 1,
            message: "x".into(),
        };
        assert_eq!(
            plan_failure_event(&[Action::StartService, run], &at_two),
            Some((PlanAction::Run, 1, Some("Crear regla de firewall")))
        );
    }

    #[test]
    fn el_aviso_cabe_en_la_primera_pantalla() {
        for size in [[640.0, 560.0], [520.0, 440.0]] {
            let size = egui::Vec2::from(size);
            let mut app = InstallerApp::new();
            let mut used = egui::Rect::NOTHING;
            run_headless(size, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    app.role_screen(ui);
                    used = ui.min_rect();
                });
            });
            assert!(
                used.right() <= size.x && used.bottom() <= size.y,
                "la pantalla de rol desborda la ventana {size:?}: {used:?}"
            );
        }
        // En el tamano inicial el aviso ocupa una sola linea.
        let mut height = 0.0;
        let mut line = 0.0;
        run_headless(egui::Vec2::new(640.0, 560.0), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                height = diag_notice(ui).rect.height();
                line = ui.text_style_height(&egui::TextStyle::Small);
            });
        });
        assert!(
            height < line * 1.5,
            "el aviso ocupa mas de una linea: {height}"
        );
    }
}
