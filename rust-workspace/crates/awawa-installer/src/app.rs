//! Asistente grafico (eframe/egui): elegir rol, introducir direccion y contrasena del relay,
//! ejecutar el plan en un hilo aparte y mostrar el resultado.
//!
//! Las opciones tecnicas (relay local en este equipo, archivo `.rrs`, clave publica de host y
//! acceso desatendido) permanecen disponibles bajo "Opciones avanzadas".
//!
//! Las contrasenas (del relay y desatendida) viven solo en memoria: se mueven a `Secrets` al
//! instalar y los campos se borran (`zeroize`) al enviarlas y al cerrar. El historial de deshacer
//! de sus `TextEdit` se vacia en cada cuadro y al enviar.

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};

use awawa_diag::{PlanAction, Stage};
use awawa_service::admin_pipe::password_len_ok;
use eframe::egui;
use zeroize::{Zeroize, Zeroizing};

use crate::connection::{self, ConnectionInfo, HostIdentity};
use crate::paths::Layout;
use crate::plan::{self, Action, HostOptions, OperatorOptions, UninstallOptions};
use crate::real::RealSystem;
use crate::splash::{self, Splash};
use crate::system::{Outcome, PlanError, Secrets, run_plan};
use crate::{ipv4, payload};

// Vulkan fuera del binario: su driver puede terminar el proceso al enumerar adaptadores.
const _: () = {
    let compiled = eframe::wgpu::Instance::enabled_backend_features();
    assert!(!compiled.contains(eframe::wgpu::Backends::VULKAN));
    assert!(compiled.contains(eframe::wgpu::Backends::DX12));
};

pub(crate) const TITLE: &str = "Awawa - Instalador";

/// Aviso de la primera pantalla: el diagnostico remoto envia datos tecnicos (plan 4.8).
pub(crate) const DIAG_NOTICE: &str = "Awawa envia datos tecnicos de diagnostico al arrancar y al fallar (sin datos personales). Ver README.";

/// Tipo de la accion para el evento `plan_run` y, solo con `Run`, su etiqueta fija. Sin comodin: una
/// variante nueva de `Action` no compila hasta decidir su correspondencia. A `awawa_diag` nunca van
/// argumentos de comandos, rutas ni el contenido de `Secrets`.
pub(crate) fn plan_action_info(action: &Action) -> (PlanAction, Option<&'static str>) {
    match action {
        Action::Run { label, .. } => (PlanAction::Run, Some(*label)),
        Action::CreateInstallDir(_) => (PlanAction::CreateInstallDir, None),
        Action::Extract { .. } => (PlanAction::Extract, None),
        Action::ValidateProgramFiles(_) => (PlanAction::ValidateProgramFiles, None),
        Action::CreateRelayDataDir(_) => (PlanAction::CreateRelayDataDir, None),
        Action::CreateDir(_) => (PlanAction::CreateDir, None),
        Action::WriteFile { .. }
        | Action::WriteRelaySecret { .. }
        | Action::WriteRelayAuthVerifier { .. } => (PlanAction::WriteFile, None),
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
pub(crate) fn plan_failure_event(
    plan: &[Action],
    error: &PlanError,
) -> Option<(PlanAction, u32, Option<&'static str>)> {
    let (action, label) = plan_action_info(plan.get(error.step)?);
    Some((action, u32::try_from(error.step).unwrap_or(u32::MAX), label))
}

/// Fallo de la interfaz grafica del instalador.
#[derive(Debug)]
pub enum GuiFailure {
    /// Ni wgpu ni OpenGL llegaron a crear la aplicacion (no hay adaptador grafico utilizable).
    Init { wgpu: String, glow: String },
    /// Fallo con la aplicacion ya creada en alguno de los intentos: no se reintenta.
    Runtime(eframe::Error),
}

impl std::fmt::Display for GuiFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Init { wgpu, glow } => f.write_str(&init_cause_text(wgpu, glow)),
            Self::Runtime(e) => e.fmt(f),
        }
    }
}

/// Texto de causa de un fallo de inicializacion: la causa mas reciente (OpenGL) primero, porque
/// `awawa_diag` trunca el campo de error.
fn init_cause_text(wgpu: &str, glow: &str) -> String {
    format!("OpenGL: {glow}; wgpu: {wgpu}")
}

/// Resultado de un intento de `eframe::run_native`, reducido a lo que decide el reintento.
#[derive(Debug)]
enum Attempt {
    Done,
    /// Fallo antes de crear la aplicacion (texto de la causa).
    Init(String),
    /// Fallo con la aplicacion ya creada.
    Runtime(eframe::Error),
}

/// Clasifica el resultado de `run_native`: cualquier error con la aplicacion ya creada es de
/// ejecucion; antes de crearla es de inicializacion y habilita el reintento.
fn classify(result: eframe::Result, created: bool) -> Attempt {
    match result {
        Ok(()) => Attempt::Done,
        Err(e) if created => Attempt::Runtime(e),
        Err(e) => Attempt::Init(e.to_string()),
    }
}

/// Cadena de intentos: wgpu primero; OpenGL solo si wgpu fallo sin crear la aplicacion.
fn run_chain(mut attempt: impl FnMut(eframe::Renderer) -> Attempt) -> Result<(), GuiFailure> {
    let wgpu = match attempt(eframe::Renderer::Wgpu) {
        Attempt::Done => return Ok(()),
        Attempt::Runtime(e) => return Err(GuiFailure::Runtime(e)),
        Attempt::Init(cause) => cause,
    };
    match attempt(eframe::Renderer::Glow) {
        Attempt::Done => Ok(()),
        Attempt::Runtime(e) => Err(GuiFailure::Runtime(e)),
        Attempt::Init(glow) => Err(GuiFailure::Init { wgpu, glow }),
    }
}

/// Solo depuracion: `AWAWA_INSTALLER_UI=fail-glow` trata el intento OpenGL como fallido de
/// inicializacion sin saltarse el intento real de wgpu. No existe en release.
#[cfg(debug_assertions)]
fn forced_glow_failure(renderer: eframe::Renderer) -> Option<Attempt> {
    (renderer == eframe::Renderer::Glow
        && std::env::var("AWAWA_INSTALLER_UI").is_ok_and(|v| v == "fail-glow"))
    .then(|| Attempt::Init("forzado por AWAWA_INSTALLER_UI=fail-glow (solo debug)".to_string()))
}

#[cfg(not(debug_assertions))]
fn forced_glow_failure(_renderer: eframe::Renderer) -> Option<Attempt> {
    None
}

pub fn run() -> Result<(), GuiFailure> {
    run_chain(|renderer| {
        if let Some(forced) = forced_glow_failure(renderer) {
            return forced;
        }
        let options = eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_title(TITLE)
                .with_icon(splash::window_icon())
                .with_inner_size([640.0, 560.0])
                .with_min_inner_size([520.0, 440.0]),
            renderer,
            ..Default::default()
        };
        // Se marca al entrar en el creador: desde ahi el fallo ya no es de inicializacion.
        let created = std::cell::Cell::new(false);
        let result = eframe::run_native(
            TITLE,
            options,
            Box::new(|_cc| {
                created.set(true);
                Ok(Box::new(InstallerApp::new()))
            }),
        );
        classify(result, created.get())
    })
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

fn relay_password_id() -> egui::Id {
    egui::Id::unique("installer_relay_password")
}

fn relay_confirm_id() -> egui::Id {
    egui::Id::unique("installer_relay_password_confirm")
}

/// Vacia el historial de deshacer de todos los campos de contrasena.
fn clear_password_undo(ctx: &egui::Context) {
    for id in [
        password_id(),
        confirm_id(),
        relay_password_id(),
        relay_confirm_id(),
    ] {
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
    External,
    Local,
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
    // Relay compartido (Host y Operador)
    relay_password: String,
    relay_confirm: String,
    // Host
    host_source: HostRelaySource,
    unattended: bool,
    autostart: bool,
    export_rrs: bool,
    ips: Vec<String>,
    relay_host: String,
    ext_relay: String,
    out_path: String,
    password: String,
    confirm: String,
    // Operador
    op_relay: String,
    conn_path: String,
    manual_key: String,
    imported_host: Option<HostIdentity>,
    // Mantenimiento
    keep_data: bool,
    // Comun
    error: Option<String>,
    job: &'static str,
    finished_role: Option<FinishedRole>,
    finished_relay: Option<String>,
    log: Vec<String>,
    rx: Option<Receiver<WorkerMsg>>,
    result: Option<Result<Outcome, String>>,
    log_path: PathBuf,
    /// Cuadros que ya llamaron a `ui` (para registrar `UiReady` una sola vez).
    frames: u8,
}

impl Drop for InstallerApp {
    fn drop(&mut self) {
        self.relay_password.zeroize();
        self.relay_confirm.zeroize();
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
        Self {
            layout,
            screen: Screen::Role,
            splash: Splash::default(),
            relay_password: String::new(),
            relay_confirm: String::new(),
            host_source: HostRelaySource::External,
            unattended: false,
            autostart: false,
            export_rrs: false,
            relay_host: ips.first().cloned().unwrap_or_default(),
            ips,
            ext_relay: String::new(),
            out_path,
            password: String::new(),
            confirm: String::new(),
            op_relay: String::new(),
            conn_path: String::new(),
            manual_key: String::new(),
            imported_host: None,
            keep_data: true,
            error: None,
            job: "",
            finished_role: None,
            finished_relay: None,
            log: Vec::new(),
            rx: None,
            result: None,
            log_path: PathBuf::new(),
            frames: 0,
        }
    }

    fn wipe_passwords(&mut self, ctx: &egui::Context) {
        self.relay_password.zeroize();
        self.relay_confirm.zeroize();
        self.password.zeroize();
        self.confirm.zeroize();
        clear_password_undo(ctx);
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
        let (local_relay, public_relay) = match self.host_source {
            HostRelaySource::External => (false, plan::public_relay_addr(&self.ext_relay)?),
            HostRelaySource::Local => (true, plan::public_relay_addr(&self.relay_host)?),
        };
        if !password_len_ok(&self.relay_password) {
            return Err("la contrasena del relay debe tener entre 12 y 128 caracteres".into());
        }
        if self.relay_password != self.relay_confirm {
            return Err("las contrasenas del relay no coinciden".into());
        }
        if self.unattended {
            if !password_len_ok(&self.password) {
                return Err("la contrasena debe tener entre 12 y 128 caracteres".into());
            }
            if self.password != self.confirm {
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
                .then(|| Zeroizing::new(std::mem::take(&mut self.password))),
            relay_password: Some(Zeroizing::new(std::mem::take(&mut self.relay_password))),
        };
        self.wipe_passwords(ctx);
        self.finished_relay = Some(public_relay);
        self.start(ctx, "Recibir soporte", FinishedRole::Host, plan, secrets);
        Ok(())
    }

    fn load_rrs(&mut self) -> Result<(), String> {
        let info = connection::load_file(&PathBuf::from(self.conn_path.trim()))?;
        self.op_relay = info.relay_addr;
        self.imported_host = info.host;
        Ok(())
    }

    fn install_operator(&mut self, ctx: &egui::Context) -> Result<(), String> {
        let layout = self.layout.clone()?;
        let relay_addr = plan::public_relay_addr(&self.op_relay)?;
        if !password_len_ok(&self.relay_password) {
            return Err("la contrasena del relay debe tener entre 12 y 128 caracteres".into());
        }
        if self.relay_password != self.relay_confirm {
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
            relay_password: Some(Zeroizing::new(std::mem::take(&mut self.relay_password))),
        };
        self.wipe_passwords(ctx);
        self.finished_relay = Some(relay_addr);
        self.start(
            ctx,
            "Agente de soporte",
            FinishedRole::Operator,
            plan,
            secrets,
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

        match self.host_source {
            HostRelaySource::External => {
                ui.label("Direccion del relay (IP o nombre[:puerto]):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.ext_relay).desired_width(f32::INFINITY),
                );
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
                    ui.add(egui::TextEdit::singleline(&mut self.relay_host).desired_width(200.0));
                    ui.label(":4433");
                });
            }
        }
        ui.add_space(4.0);
        egui::Grid::new("host_relay_pw")
            .num_columns(2)
            .show(ui, |ui| {
                ui.label("Contrasena del relay (12-128):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.relay_password)
                        .id(relay_password_id())
                        .password(true)
                        .desired_width(260.0),
                );
                ui.end_row();
                ui.label("Confirmar contrasena del relay:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.relay_confirm)
                        .id(relay_confirm_id())
                        .password(true)
                        .desired_width(260.0),
                );
                ui.end_row();
            });
        clear_password_undo(ui.ctx());

        ui.add_space(4.0);
        ui.checkbox(&mut self.autostart, "Abrir Awawa al iniciar sesion");
        ui.add_space(6.0);

        egui::CollapsingHeader::new("Opciones avanzadas")
            .default_open(self.host_source != HostRelaySource::External || self.unattended)
            .show(ui, |ui| {
                ui.label("Modo de conexion:");
                ui.radio_value(
                    &mut self.host_source,
                    HostRelaySource::External,
                    "Relay externo (direccion y contrasena compartida)",
                );
                ui.radio_value(
                    &mut self.host_source,
                    HostRelaySource::Local,
                    "Relay en este equipo (solo red local)",
                );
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

                ui.add_space(4.0);
                ui.checkbox(&mut self.export_rrs, "Exportar archivo de conexion (.rrs)");
                if self.export_rrs {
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
                self.wipe_passwords(ui.ctx());
                self.screen = Screen::Role;
            }
            let ready = self.can_install();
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
        ui.label(
            "Instala la consola para conectarte a equipos asistidos usando su ID y contrasena.",
        );
        ui.add_space(8.0);

        ui.label("Direccion del relay (IP o nombre[:puerto]):");
        ui.add(egui::TextEdit::singleline(&mut self.op_relay).desired_width(f32::INFINITY));
        ui.add_space(4.0);
        egui::Grid::new("op_relay_pw")
            .num_columns(2)
            .show(ui, |ui| {
                ui.label("Contrasena del relay (12-128):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.relay_password)
                        .id(relay_password_id())
                        .password(true)
                        .desired_width(260.0),
                );
                ui.end_row();
                ui.label("Confirmar contrasena del relay:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.relay_confirm)
                        .id(relay_confirm_id())
                        .password(true)
                        .desired_width(260.0),
                );
                ui.end_row();
            });
        clear_password_undo(ui.ctx());
        ui.add_space(6.0);

        egui::CollapsingHeader::new("Opciones avanzadas")
            .default_open(self.imported_host.is_some() || !self.manual_key.is_empty())
            .show(ui, |ui| {
                ui.label("Importar archivo de conexion (.rrs) opcional:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.conn_path).desired_width(360.0));
                    if ui.button("Cargar .rrs").clicked() {
                        self.error = self.load_rrs().err();
                    }
                });
                if let Some(host) = &self.imported_host {
                    ui.label(format!(
                        "Clave importada del .rrs: ID {} | huella {}",
                        host.id
                            .map(connection::format_host_id)
                            .unwrap_or_else(|| "(sin ID)".into()),
                        connection::host_key_fingerprint(&host.key)
                    ));
                }
                ui.add_space(4.0);
                ui.label("Clave publica del host opcional (solo desatendido v1, 32 bytes):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.manual_key).desired_width(f32::INFINITY),
                );
            });

        ui.add_space(10.0);
        self.show_error(ui);
        ui.horizontal(|ui| {
            if ui.button("Atras").clicked() {
                self.error = None;
                self.wipe_passwords(ui.ctx());
                self.screen = Screen::Role;
            }
            let ready = self.can_install();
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
                    if let Some(host) = &info.host {
                        ui.label(format!(
                            "ID del equipo: {} | huella de la clave: {}",
                            host.id.map(connection::format_host_id).unwrap_or_default(),
                            connection::host_key_fingerprint(&host.key)
                        ));
                    }
                    ui.label("Comparta la direccion y contrasena del relay por un canal seguro; el archivo .rrs es opcional.");
                } else {
                    match self.finished_role {
                        Some(FinishedRole::Host) => {
                            if let Some(relay) = &self.finished_relay {
                                ui.label(format!("Relay: {relay}"));
                            }
                            if let Some(host) = &outcome.host {
                                if let Some(id) = host.id {
                                    ui.label(format!(
                                        "ID permanente del equipo: {}",
                                        connection::format_host_id(id)
                                    ));
                                }
                                ui.label("Comparta de forma segura con el tecnico: direccion del relay, contrasena del relay, ID del equipo y contrasena desatendida.");
                            } else {
                                ui.label("Abra \"Awawa - Este equipo\" y comparta el ID y la contrasena temporal con el agente de soporte.");
                            }
                        }
                        Some(FinishedRole::Operator) => {
                            ui.label("Abra \"Agente de soporte\" e ingrese el ID del equipo y su contrasena (temporal o desatendida).");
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
                self.imported_host = None;
                self.error = None;
                self.wipe_passwords(ui.ctx());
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
            local_relay: true,
            connection_file: Some(r"C:\Users\Prueba\Desktop\Awawa-conexion.rrs".into()),
        };
        let plan = plan::host_plan(&layout, &opts).unwrap();
        let mut sys = FakeSystem::new();
        sys.fail_validation = true;
        let secrets = Secrets {
            password: None,
            relay_password: Some(Zeroizing::new("relay-password-segura-2026".into())),
        };
        let err = run_plan(&plan, &mut sys, &secrets, &mut |_| {}).unwrap_err();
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
        // `WriteFile`, `WriteRelaySecret` y `WriteRelayAuthVerifier` van como `PlanAction::WriteFile`.
        let write = Action::WriteFile {
            path: PathBuf::from(r"C:\x"),
            bytes: Vec::new(),
            label: "Escribir archivo",
        };
        assert_eq!(plan_action_info(&write), (PlanAction::WriteFile, None));
        assert_eq!(
            plan_action_info(&Action::WriteRelaySecret {
                path: PathBuf::from(r"C:\x"),
                label: "secreto del relay",
            }),
            (PlanAction::WriteFile, None)
        );
        assert_eq!(
            plan_action_info(&Action::WriteRelayAuthVerifier {
                path: PathBuf::from(r"C:\x"),
            }),
            (PlanAction::WriteFile, None)
        );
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

    fn error_de_creacion(texto: &str) -> eframe::Error {
        eframe::Error::AppCreation(texto.into())
    }

    #[test]
    fn el_fallo_antes_de_crear_la_app_es_de_inicializacion() {
        let intento = classify(Err(error_de_creacion("sin adaptador")), false);
        assert!(matches!(intento, Attempt::Init(texto) if texto.contains("sin adaptador")));
    }

    #[test]
    fn el_fallo_con_la_app_creada_es_de_ejecucion() {
        let intento = classify(Err(error_de_creacion("se cayo")), true);
        assert!(matches!(intento, Attempt::Runtime(_)));
    }

    #[test]
    fn un_resultado_ok_termina_el_intento() {
        assert!(matches!(classify(Ok(()), true), Attempt::Done));
        assert!(matches!(classify(Ok(()), false), Attempt::Done));
    }

    #[test]
    fn con_wgpu_correcto_no_se_intenta_glow() {
        let mut usados = Vec::new();
        let resultado = run_chain(|renderer| {
            usados.push(renderer);
            Attempt::Done
        });
        assert!(resultado.is_ok());
        assert_eq!(usados, [eframe::Renderer::Wgpu]);
    }

    #[test]
    fn si_wgpu_falla_al_iniciar_se_intenta_glow() {
        let mut usados = Vec::new();
        let resultado = run_chain(|renderer| {
            usados.push(renderer);
            match renderer {
                eframe::Renderer::Wgpu => Attempt::Init("sin adaptador".into()),
                eframe::Renderer::Glow => Attempt::Done,
            }
        });
        assert!(resultado.is_ok());
        assert_eq!(usados, [eframe::Renderer::Wgpu, eframe::Renderer::Glow]);
    }

    #[test]
    fn si_wgpu_falla_con_la_app_creada_no_se_intenta_glow() {
        let mut usados = Vec::new();
        let resultado = run_chain(|renderer| {
            usados.push(renderer);
            Attempt::Runtime(error_de_creacion("se cayo"))
        });
        assert!(matches!(resultado, Err(GuiFailure::Runtime(_))));
        assert_eq!(usados, [eframe::Renderer::Wgpu]);
    }

    #[test]
    fn si_glow_falla_con_la_app_creada_es_de_ejecucion() {
        let resultado = run_chain(|renderer| match renderer {
            eframe::Renderer::Wgpu => Attempt::Init("sin adaptador".into()),
            eframe::Renderer::Glow => Attempt::Runtime(error_de_creacion("se cayo")),
        });
        assert!(matches!(resultado, Err(GuiFailure::Runtime(_))));
    }

    #[test]
    fn si_ambos_fallan_al_iniciar_se_reportan_las_dos_causas() {
        let resultado = run_chain(|renderer| match renderer {
            eframe::Renderer::Wgpu => Attempt::Init("sin adaptador wgpu".into()),
            eframe::Renderer::Glow => Attempt::Init("sin OpenGL".into()),
        });
        match resultado {
            Err(GuiFailure::Init { wgpu, glow }) => {
                assert_eq!(wgpu, "sin adaptador wgpu");
                assert_eq!(glow, "sin OpenGL");
            }
            otro => panic!("resultado inesperado: {otro:?}"),
        }
    }

    #[test]
    fn el_texto_de_causa_combinado_pone_la_mas_reciente_primero() {
        let texto = GuiFailure::Init {
            wgpu: "sin adaptador wgpu".into(),
            glow: "sin OpenGL".into(),
        }
        .to_string();
        assert_eq!(texto, "OpenGL: sin OpenGL; wgpu: sin adaptador wgpu");
    }

    #[test]
    fn el_texto_de_un_fallo_de_ejecucion_es_el_del_error() {
        let error = error_de_creacion("se cayo");
        let esperado = error.to_string();
        assert_eq!(GuiFailure::Runtime(error).to_string(), esperado);
    }
}
