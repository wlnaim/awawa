//! Estado, reglas y textos de la interfaz nativa del host, sin manejadores Win32 (probado aparte).
//!
//! Reproduce el pegamento de `app.rs` (`step`, `apply_revocation`, `collect_notice`, acciones del
//! modal y del banner) sobre las mismas piezas: `HostController`, `ConsentModalTimer`,
//! `RevocationSignals`, `relay_text`, `capabilities_text` y `on_kill_switch_pressed`. Tambien
//! traduce los mensajes Win32 de las ventanas a acciones y calcula su diseno en DIP.

use std::time::{Duration, Instant};

use awawa_protocol::ProtectedRect;
use windows::Win32::UI::WindowsAndMessaging::{
    BN_CLICKED, SC_CLOSE, SC_MINIMIZE, WM_CLOSE, WM_COMMAND, WM_SYSCOMMAND,
};

use super::banner::{
    BannerEvents, BannerState, Bar, Dip, FontKind, TextItem, WARNING_RED, Wake, hiword, loword,
};
use crate::app::{
    MODAL_SIZE, capabilities_text, kill_switch_on_press, on_kill_switch_pressed, relay_text,
};
use crate::consent_timer::{AcceptAvailability, ModalPhase};
use crate::controller::{HostController, HostView};
use crate::gate::SessionGate;
use crate::revocation::RevocationSignals;
use crate::session_clock::format_elapsed;
use crate::transport::HostTransport;

/// Area cliente de la ventana principal en DIP (la de `app::main_viewport`).
pub(super) const MAIN_DIP: (i32, i32) = (420, 300);
/// Area cliente del modal en DIP (`app::MODAL_SIZE`).
pub(super) const MODAL_DIP: (i32, i32) = (MODAL_SIZE[0] as i32, MODAL_SIZE[1] as i32);

/// Identificadores de los botones (ninguno es IDOK=1 ni IDCANCEL=2).
pub(super) const COPY_ID: u16 = 101;
pub(super) const REGENERATE_ID: u16 = 102;
pub(super) const REJECT_ID: u16 = 201;
pub(super) const ACCEPT_ID: u16 = 202;

pub(super) const COPY_BUTTON: Dip = Dip::new(312, 34, 100, 28);
pub(super) const REGENERATE_BUTTON: Dip = Dip::new(312, 98, 100, 28);
pub(super) const REJECT_BUTTON: Dip = Dip::new(8, 270, 110, 30);
pub(super) const ACCEPT_BUTTON: Dip = Dip::new(126, 270, 170, 30);

pub(super) const COPY_TEXT: &str = "Copiar";
pub(super) const COPIED_TEXT: &str = "Copiado";
pub(super) const REGENERATE_TEXT: &str = "Regenerar";
pub(super) const REJECT_TEXT: &str = "Rechazar";
pub(super) const ACCEPT_TEXT: &str = "Aceptar";

// Textos de la interfaz egui (`app.rs`), sin cambios.
const ID_LABEL: &str = "ID de sesión";
const PASSWORD_LABEL: &str = "Contraseña";
const WAITING_HELP: &str = "Comparta el ID y la contraseña con el agente de soporte. Ninguna conexión inicia el control sin su aprobación en este equipo.";
const AUTHENTICATING_HEADING: &str = "Verificando solicitud";
const AUTHENTICATING_BODY: &str = "Un operador se está identificando.";
const PENDING_HEADING: &str = "Solicitud pendiente";
const PENDING_BODY: &str = "Responda en la ventana de consentimiento.";
const ACTIVE_HEADING: &str = "Control remoto activo";
const MODAL_HEADING: &str = "Un operador solicita control de este equipo";
const SAS_CAPTION: &str = "Código de verificación (debe coincidir con el que ve el operador):";
const KILL_SWITCH_UNAVAILABLE: &str =
    "No se pudo registrar el atajo global de revocación: no se puede aceptar.";

/// Solicitud mostrada por el modal: huella y codigo SAS.
pub(super) type ModalKey = (String, String);

/// Mensaje del modal que se traduce en una accion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ModalMsg {
    Close,
    Minimize,
    Reject,
    Accept,
}

/// Traduce un mensaje Win32 del modal. Intro y Esc no producen nada (el modal no usa el gestor de
/// dialogos) e IDOK/IDCANCEL (sin control de origen) tampoco.
pub(super) fn modal_message(msg: u32, wparam: usize, lparam: isize) -> Option<ModalMsg> {
    match msg {
        WM_CLOSE => Some(ModalMsg::Close),
        WM_SYSCOMMAND => match (wparam & 0xFFF0) as u32 {
            SC_CLOSE => Some(ModalMsg::Close),
            SC_MINIMIZE => Some(ModalMsg::Minimize),
            _ => None,
        },
        WM_COMMAND if lparam != 0 && u32::from(hiword(wparam)) == BN_CLICKED => {
            match loword(wparam) {
                REJECT_ID => Some(ModalMsg::Reject),
                ACCEPT_ID => Some(ModalMsg::Accept),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Acciones del modal acumuladas desde el ultimo ciclo.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct ModalInput {
    /// Rechazar, o cerrar el modal (Alt+F4 / SC_CLOSE).
    pub reject: bool,
    /// Clic en Aceptar con la solicitud que mostraba el modal en ese momento.
    pub accept_key: Option<ModalKey>,
}

impl ModalInput {
    /// Anota el mensaje. Minimizar no hace nada: el modal no se minimiza.
    pub fn record(&mut self, msg: ModalMsg, shown: Option<&ModalKey>) {
        match msg {
            ModalMsg::Close | ModalMsg::Reject => self.reject = true,
            ModalMsg::Minimize => {}
            ModalMsg::Accept => {
                if let Some(key) = shown {
                    self.accept_key = Some(key.clone());
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ModalDecision {
    None,
    Reject,
    Accept,
}

/// Unico punto de decision del modal: el rechazo (boton o cierre) gana sobre Aceptar, y un clic en
/// Aceptar sobre otra solicitud que la vigente se ignora.
pub(super) fn decide_modal(input: &ModalInput, current: Option<&ModalKey>) -> ModalDecision {
    if input.reject {
        return ModalDecision::Reject;
    }
    match (&input.accept_key, current) {
        (Some(clicked), Some(current)) if clicked == current => ModalDecision::Accept,
        _ => ModalDecision::None,
    }
}

/// Mensaje de la ventana principal que se traduce en una accion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MainMsg {
    Close,
    Copy,
    Regenerate,
}

pub(super) fn main_message(msg: u32, wparam: usize, lparam: isize) -> Option<MainMsg> {
    match msg {
        WM_CLOSE => Some(MainMsg::Close),
        WM_COMMAND if lparam != 0 && u32::from(hiword(wparam)) == BN_CLICKED => {
            match loword(wparam) {
                COPY_ID => Some(MainMsg::Copy),
                REGENERATE_ID => Some(MainMsg::Regenerate),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Acciones de la ventana principal acumuladas desde el ultimo ciclo.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct MainInput {
    pub close: bool,
    pub copy: bool,
    pub regenerate: bool,
}

impl MainInput {
    pub fn record(&mut self, msg: MainMsg) {
        match msg {
            MainMsg::Close => self.close = true,
            MainMsg::Copy => self.copy = true,
            MainMsg::Regenerate => self.regenerate = true,
        }
    }
}

/// Eventos del banner como senales de revocacion.
pub(super) fn banner_signals(events: BannerEvents) -> RevocationSignals {
    RevocationSignals {
        button_clicked: events.button_clicked,
        hotkey_pressed: false,
        banner_close_requested: events.close_requested,
        banner_minimized: events.minimize_requested,
    }
}

/// Vigilancia del banner con la sesion activa: sin ventana se revoca siempre; una vez mostrado,
/// tambien si deja de ser visible o queda minimizado.
pub(super) fn banner_watch(state: Option<BannerState>, shown: bool) -> RevocationSignals {
    let mut signals = RevocationSignals::default();
    match state {
        None => signals.banner_close_requested = true,
        Some(state) if !state.exists => signals.banner_close_requested = true,
        Some(state) if shown && state.iconic => signals.banner_minimized = true,
        Some(state) if shown && !state.visible => signals.banner_close_requested = true,
        Some(_) => {}
    }
    signals
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Credentials {
    pub id: String,
    pub password: String,
    pub copy_label: &'static str,
}

/// Lo que muestra la ventana principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MainTexts {
    /// ID y contrasena con sus botones (solo en la espera).
    pub credentials: Option<Credentials>,
    pub heading: String,
    pub body: String,
    pub faulted: bool,
    pub notice: Option<String>,
    pub relay: String,
}

/// Lo que muestra el modal de consentimiento.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct ModalTexts {
    pub key: ModalKey,
    pub name: String,
    pub origin: String,
    pub fingerprint: String,
    pub permissions: String,
    pub sas: String,
    pub countdown: String,
    pub progress: f32,
    pub accept_label: String,
    pub accept_enabled: bool,
    pub footer: Option<String>,
    pub footer_warning: bool,
}

pub(super) struct HostModel {
    controller: HostController,
    transport: Box<dyn HostTransport>,
    gate: SessionGate,
    signals: RevocationSignals,
    notice: Option<String>,
    copy_feedback: Option<Instant>,
}

impl HostModel {
    pub fn new(
        transport: Box<dyn HostTransport>,
        gate: SessionGate,
        notice: Option<String>,
    ) -> Self {
        Self {
            controller: HostController::new(gate.clone()),
            transport,
            gate,
            signals: RevocationSignals::default(),
            notice,
            copy_feedback: None,
        }
    }

    pub fn is_pending(&self) -> bool {
        self.controller.is_pending()
    }

    pub fn is_active(&self) -> bool {
        self.controller.is_active()
    }

    /// Eventos del transporte y el ID que debe quedar registrado en el relay.
    pub fn poll_transport(&mut self, now: Instant) {
        while let Some(event) = self.transport.poll_event() {
            self.controller.on_event(event, now);
        }
        if let Some(id) = self.controller.session_id() {
            self.transport.set_session_id(id);
        }
    }

    /// El atajo solo existe mientras hay una solicitud pendiente o una sesion activa.
    pub fn needs_hotkey(&self) -> bool {
        self.controller.is_pending() || self.controller.is_active()
    }

    pub fn hotkey_on_press(&self) -> Wake {
        kill_switch_on_press(&self.gate)
    }

    /// Pulsacion del atajo (se consume siempre, aunque no haya sesion).
    pub fn kill_switch_pressed(&mut self) {
        on_kill_switch_pressed(&mut self.controller, &mut self.signals);
    }

    /// Cierre de la aplicacion: rechaza el modal o revoca la sesion.
    pub fn shutdown(&mut self, now: Instant) {
        self.controller.shutdown(now);
    }

    /// Temporizadores, revocacion y avisos del ciclo.
    pub fn advance(&mut self, now: Instant) {
        self.controller.tick(now);
        self.apply_revocation(now);
        self.collect_notice();
    }

    pub fn add_signals(&mut self, signals: RevocationSignals) {
        self.signals.button_clicked |= signals.button_clicked;
        self.signals.hotkey_pressed |= signals.hotkey_pressed;
        self.signals.banner_close_requested |= signals.banner_close_requested;
        self.signals.banner_minimized |= signals.banner_minimized;
    }

    pub fn apply_revocation(&mut self, now: Instant) {
        let signals = std::mem::take(&mut self.signals);
        if !self.controller.is_active() {
            return;
        }
        if let Some(trigger) = signals.decide() {
            self.controller.revoke(trigger, now);
        }
    }

    pub fn collect_notice(&mut self) {
        if let Some(notice) = self.controller.take_notice() {
            self.notice = Some(notice);
        }
        if let Some(revocation) = self.controller.take_revocation() {
            self.notice = Some(format!(
                "Control remoto terminado tras {}: {}",
                format_elapsed(revocation.duration),
                revocation.reason
            ));
        }
    }

    /// Cadencia del ciclo: 250 ms esperando, 100 ms en otro caso.
    pub fn delay(&self) -> Duration {
        if self.controller.is_waiting() {
            Duration::from_millis(250)
        } else {
            Duration::from_millis(100)
        }
    }

    /// ID a copiar (solo en la espera).
    pub fn copy_target(&self) -> Option<String> {
        match self.controller.view() {
            HostView::Waiting { id, .. } => Some(id),
            _ => None,
        }
    }

    pub fn copied(&mut self, now: Instant) {
        self.copy_feedback = Some(now);
    }

    pub fn regenerate(&mut self) {
        self.controller.regenerate_credentials();
        self.notice = None;
    }

    /// Solicitud vigente (huella y SAS), si la hay.
    pub fn modal_key(&self) -> Option<ModalKey> {
        match self.controller.view() {
            HostView::Pending {
                fingerprint, sas, ..
            } => Some((fingerprint, sas)),
            _ => None,
        }
    }

    /// El modal se pinto en `at` mostrando `key`: solo cuenta si es la solicitud vigente.
    pub fn mark_modal_painted(&mut self, key: &ModalKey, at: Instant) {
        if self.modal_key().as_ref() == Some(key) {
            self.controller.mark_modal_painted(at);
        }
    }

    /// Aplica las acciones del modal. Devuelve `true` si la sesion quedo activa.
    pub fn resolve_modal(
        &mut self,
        input: &ModalInput,
        armed: bool,
        banner_rect: ProtectedRect,
        now: Instant,
    ) -> bool {
        let accepted = match decide_modal(input, self.modal_key().as_ref()) {
            ModalDecision::Reject => {
                self.controller.reject("Solicitud rechazada");
                false
            }
            ModalDecision::Accept => self.accept(now, armed, banner_rect),
            ModalDecision::None => false,
        };
        self.collect_notice();
        accepted
    }

    fn accept(&mut self, now: Instant, armed: bool, banner_rect: ProtectedRect) -> bool {
        if !self.controller.accept(now, armed, banner_rect) {
            return false;
        }
        self.signals = RevocationSignals::default();
        self.notice = None;
        true
    }

    /// Sin modal visible no puede quedar una solicitud pendiente.
    pub fn reject_without_modal(&mut self) {
        self.controller.reject("Solicitud rechazada");
        self.collect_notice();
    }

    pub fn update_banner_rect(&mut self, rect: ProtectedRect) {
        self.controller.update_banner_rect(rect);
    }

    pub fn main_texts(&self, now: Instant, hotkey: &str) -> MainTexts {
        let copied_recently = self
            .copy_feedback
            .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_secs(2));
        let (credentials, heading, body, faulted) = match self.controller.view() {
            HostView::Waiting { id, password } => (
                Some(Credentials {
                    id,
                    password,
                    copy_label: if copied_recently {
                        COPIED_TEXT
                    } else {
                        COPY_TEXT
                    },
                }),
                String::new(),
                WAITING_HELP.to_string(),
                false,
            ),
            HostView::Authenticating => (
                None,
                AUTHENTICATING_HEADING.to_string(),
                AUTHENTICATING_BODY.to_string(),
                false,
            ),
            HostView::Pending { .. } => (
                None,
                PENDING_HEADING.to_string(),
                PENDING_BODY.to_string(),
                false,
            ),
            HostView::Active { name, .. } => (
                None,
                ACTIVE_HEADING.to_string(),
                format!(
                    "Controla este equipo: {name}\nPara terminar use el botón rojo del banner superior o el atajo {hotkey}."
                ),
                false,
            ),
            HostView::Faulted(message) => (None, String::new(), message.to_string(), true),
        };
        MainTexts {
            credentials,
            heading,
            body,
            faulted,
            notice: self.notice.clone(),
            relay: relay_text(
                self.controller.relay_status(),
                self.transport.is_simulated(),
            ),
        }
    }

    pub fn modal_texts(&self, now: Instant, armed: bool, hotkey: &str) -> Option<ModalTexts> {
        let HostView::Pending {
            name,
            origin,
            fingerprint,
            sas,
            capabilities,
            timer,
        } = self.controller.view()
        else {
            return None;
        };
        let left = timer.seconds_left(now);
        let availability = timer.accept_availability(now, armed);
        let accept_label = match timer.phase(now) {
            ModalPhase::Locked { remaining } => {
                format!("{ACCEPT_TEXT} (en {:.1} s)", remaining.as_secs_f32())
            }
            _ => ACCEPT_TEXT.to_string(),
        };
        let (footer, footer_warning) = if availability == AcceptAvailability::KillSwitchUnavailable
        {
            (Some(KILL_SWITCH_UNAVAILABLE.to_string()), true)
        } else if !hotkey.is_empty() {
            (
                Some(format!(
                    "Podrá revocar el control en cualquier momento con el banner o con {hotkey}."
                )),
                false,
            )
        } else {
            (None, false)
        };
        Some(ModalTexts {
            key: (fingerprint.clone(), sas.clone()),
            name: name.to_string(),
            origin: origin.to_string(),
            fingerprint,
            permissions: capabilities_text(capabilities),
            sas,
            countdown: format!("Se rechazará automáticamente en {left} s"),
            progress: left as f32 / 60.0,
            accept_label,
            accept_enabled: availability == AcceptAvailability::Enabled,
            footer,
            footer_warning,
        })
    }

    /// Texto principal ("Controla: nombre") y reloj del banner con la sesion activa.
    pub fn banner_texts(&self, now: Instant) -> Option<(String, String)> {
        match self.controller.view() {
            HostView::Active { name, clock } => {
                Some((format!("Controla: {name}"), clock.label(now)))
            }
            _ => None,
        }
    }
}

/// Diseno de la ventana principal en DIP.
pub(super) fn main_items(texts: &MainTexts) -> Vec<TextItem> {
    let width = MAIN_DIP.0 - 16;
    let mut items = Vec::new();
    match &texts.credentials {
        Some(c) => {
            items.push(TextItem::line(
                Dip::new(8, 8, width, 20),
                ID_LABEL,
                FontKind::Body,
            ));
            items.push(TextItem::line(
                Dip::new(8, 30, 296, 36),
                &c.id,
                FontKind::MonoLarge,
            ));
            items.push(TextItem::line(
                Dip::new(8, 72, width, 20),
                PASSWORD_LABEL,
                FontKind::Body,
            ));
            items.push(TextItem::line(
                Dip::new(8, 94, 296, 36),
                &c.password,
                FontKind::MonoLarge,
            ));
            items.push(TextItem::paragraph(
                Dip::new(8, 138, width, 60),
                &texts.body,
                FontKind::Body,
            ));
        }
        None => {
            if !texts.heading.is_empty() {
                items.push(TextItem::line(
                    Dip::new(8, 8, width, 28),
                    &texts.heading,
                    FontKind::Heading,
                ));
            }
            let body =
                TextItem::paragraph(Dip::new(8, 42, width, 120), &texts.body, FontKind::Body);
            items.push(if texts.faulted {
                body.colored(WARNING_RED)
            } else {
                body
            });
        }
    }
    if let Some(notice) = &texts.notice {
        items.push(TextItem::paragraph(
            Dip::new(8, 226, width, 44),
            notice,
            FontKind::Italic,
        ));
    }
    items.push(TextItem::line(
        Dip::new(8, 272, width, 20),
        &texts.relay,
        FontKind::Body,
    ));
    items
}

/// Diseno del modal en DIP: textos y barra de la cuenta regresiva (los botones van aparte).
pub(super) fn modal_items(texts: &ModalTexts) -> (Vec<TextItem>, Bar) {
    let width = MODAL_DIP.0 - 16;
    let mut items = vec![TextItem::line(
        Dip::new(8, 8, width, 28),
        MODAL_HEADING,
        FontKind::Heading,
    )];
    let rows = [
        ("Operador:", &texts.name, FontKind::Bold),
        ("Origen:", &texts.origin, FontKind::Body),
        ("Huella:", &texts.fingerprint, FontKind::Mono),
        ("Permisos:", &texts.permissions, FontKind::Body),
    ];
    for (i, (label, value, font)) in rows.into_iter().enumerate() {
        let y = 42 + 22 * i as i32;
        items.push(TextItem::line(
            Dip::new(8, y, 76, 22),
            label,
            FontKind::Body,
        ));
        items.push(TextItem::line(Dip::new(88, y, width - 80, 22), value, font));
    }
    items.push(TextItem::paragraph(
        Dip::new(8, 136, width, 34),
        SAS_CAPTION,
        FontKind::Body,
    ));
    items.push(TextItem::line(
        Dip::new(8, 172, width, 46),
        &texts.sas,
        FontKind::Sas,
    ));
    items.push(TextItem::line(
        Dip::new(8, 224, width, 20),
        &texts.countdown,
        FontKind::Body,
    ));
    if let Some(footer) = &texts.footer {
        let item = TextItem::paragraph(Dip::new(8, 310, width, 54), footer, FontKind::Body);
        items.push(if texts.footer_warning {
            item.colored(WARNING_RED)
        } else {
            item
        });
    }
    let bar = Bar {
        rect: Dip::new(8, 248, width, 12),
        fraction: texts.progress,
    };
    (items, bar)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::banner_geometry::banner_layout;
    use crate::controller::tests::test_gate;
    use crate::display_name::{sanitize_operator_name, sanitize_origin};
    use crate::transport::{SimulatedTransport, SimulationHandle};
    use windows::Win32::UI::WindowsAndMessaging::{WM_KEYDOWN, WM_PAINT};

    const DPIS: [u32; 7] = [96, 120, 144, 168, 192, 240, 288];

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn rect() -> ProtectedRect {
        banner_layout(1920, 1.0).protected_rect
    }

    fn command(id: u16) -> usize {
        usize::from(id) | ((BN_CLICKED as usize) << 16)
    }

    fn waiting_model() -> (HostModel, SimulationHandle) {
        let (transport, handle) = SimulatedTransport::new();
        let mut model = HostModel::new(Box::new(transport), test_gate(), None);
        model.poll_transport(Instant::now());
        (model, handle)
    }

    fn password(model: &HostModel) -> String {
        match model.controller.view() {
            HostView::Waiting { password, .. } => password,
            _ => panic!("se esperaba la fase Waiting"),
        }
    }

    /// Modelo con una solicitud autenticada abierta en `t0` (modal aun sin pintar).
    fn pending_model(t0: Instant) -> (HostModel, SimulationHandle) {
        let (mut model, handle) = waiting_model();
        handle.request_operator("Operador de prueba", &password(&model));
        model.poll_transport(t0);
        model.controller.wait_authentication(t0);
        assert!(model.is_pending());
        (model, handle)
    }

    /// Modelo con la sesion ya aceptada en `t0 + 1500 ms`.
    fn active_model(t0: Instant) -> (HostModel, SimulationHandle) {
        let (mut model, handle) = pending_model(t0);
        let key = model.modal_key().unwrap();
        model.mark_modal_painted(&key, t0);
        let input = ModalInput {
            reject: false,
            accept_key: Some(key),
        };
        assert!(model.resolve_modal(&input, true, rect(), t0 + ms(1500)));
        assert!(model.is_active());
        (model, handle)
    }

    #[test]
    fn textos_iguales_a_la_interfaz_egui() {
        let app = include_str!("../app.rs");
        for text in [
            ID_LABEL,
            PASSWORD_LABEL,
            WAITING_HELP,
            AUTHENTICATING_HEADING,
            AUTHENTICATING_BODY,
            PENDING_HEADING,
            PENDING_BODY,
            ACTIVE_HEADING,
            "Controla este equipo: {name}",
            "Para terminar use el botón rojo del banner superior o el atajo {}.",
            MODAL_HEADING,
            "\"Operador:\"",
            "\"Origen:\"",
            "\"Huella:\"",
            "\"Permisos:\"",
            SAS_CAPTION,
            "Se rechazará automáticamente en {left} s",
            "\"Rechazar\"",
            "\"Aceptar\"",
            "\"Aceptar (en {:.1} s)\"",
            "\"Copiar\"",
            "\"Copiado\"",
            "\"Regenerar\"",
            KILL_SWITCH_UNAVAILABLE,
            "Podrá revocar el control en cualquier momento con el banner o con {}.",
            "Control remoto terminado tras {}: {}",
            "\"Solicitud rechazada\"",
            "\"Revocar control ahora\"",
            "Atajo global para revocar: {hotkey_text}",
            "format!(\"Controla: {name}\")",
        ] {
            assert!(app.contains(text), "la interfaz egui ya no dice {text:?}");
        }
    }

    #[test]
    fn textos_de_la_ventana_principal_por_fase() {
        let t0 = Instant::now();
        let (mut model, _handle) = waiting_model();
        let texts = model.main_texts(t0, "");
        let HostView::Waiting { id, password } = model.controller.view() else {
            panic!("se esperaba la fase Waiting");
        };
        assert_eq!(
            texts.credentials,
            Some(Credentials {
                id,
                password,
                copy_label: COPY_TEXT,
            })
        );
        assert_eq!(texts.body, WAITING_HELP);
        assert_eq!(texts.relay, "Relay: registrado (transporte simulado)");

        model.copied(t0);
        let label = |m: &HostModel, at| m.main_texts(at, "").credentials.unwrap().copy_label;
        assert_eq!(label(&model, t0 + ms(1999)), COPIED_TEXT);
        assert_eq!(label(&model, t0 + ms(2000)), COPY_TEXT);

        let (model, _handle) = pending_model(t0);
        let texts = model.main_texts(t0, "Pausa");
        assert!(texts.credentials.is_none());
        assert_eq!(
            (texts.heading.as_str(), texts.body.as_str()),
            (PENDING_HEADING, PENDING_BODY)
        );

        let (model, _handle) = active_model(t0);
        let texts = model.main_texts(t0, "Pausa / Ctrl+Alt+Fin");
        assert_eq!(texts.heading, ACTIVE_HEADING);
        assert!(
            texts
                .body
                .contains("Controla este equipo: Operador de prueba")
        );
        assert!(texts.body.ends_with("o el atajo Pausa / Ctrl+Alt+Fin."));
    }

    #[test]
    fn verificando_solicitud_mientras_corre_el_handshake() {
        let (mut model, handle) = waiting_model();
        handle.request_operator("Operador de prueba", &password(&model));
        model.poll_transport(Instant::now());
        let texts = model.main_texts(Instant::now(), "");
        assert_eq!(
            (texts.heading.as_str(), texts.body.as_str()),
            (AUTHENTICATING_HEADING, AUTHENTICATING_BODY)
        );
    }

    #[test]
    fn regenerar_cambia_la_contrasena_y_borra_el_aviso() {
        let (transport, _handle) = SimulatedTransport::new();
        let mut model = HostModel::new(Box::new(transport), test_gate(), Some("aviso".into()));
        let before = password(&model);
        model.regenerate();
        assert_ne!(password(&model), before);
        assert_eq!(model.main_texts(Instant::now(), "").notice, None);
    }

    #[test]
    fn aceptar_bloqueado_hasta_pintar_y_sin_atajo_no_se_puede_aceptar() {
        let t0 = Instant::now();
        let (mut model, _handle) = pending_model(t0);
        let texts = model.modal_texts(t0, true, "Pausa").unwrap();
        assert!(!texts.accept_enabled);
        assert_eq!(texts.accept_label, "Aceptar (en 1.5 s)");
        assert_eq!(texts.countdown, "Se rechazará automáticamente en 60 s");
        assert_eq!(texts.name, "Operador de prueba");
        assert_eq!(
            texts.footer.as_deref(),
            Some("Podrá revocar el control en cualquier momento con el banner o con Pausa.")
        );
        // Sin pintar no corre la inhabilitacion: sigue bloqueado.
        assert!(
            !model
                .modal_texts(t0 + ms(5000), true, "Pausa")
                .unwrap()
                .accept_enabled
        );

        let key = texts.key.clone();
        model.mark_modal_painted(&key, t0 + ms(100));
        assert!(
            !model
                .modal_texts(t0 + ms(1599), true, "Pausa")
                .unwrap()
                .accept_enabled
        );
        let ready = model.modal_texts(t0 + ms(1600), true, "Pausa").unwrap();
        assert!(ready.accept_enabled);
        assert_eq!(ready.accept_label, ACCEPT_TEXT);

        let unarmed = model.modal_texts(t0 + ms(1600), false, "").unwrap();
        assert!(!unarmed.accept_enabled);
        assert!(unarmed.footer_warning);
        assert_eq!(unarmed.footer.as_deref(), Some(KILL_SWITCH_UNAVAILABLE));
        // Aunque llegue el clic, sin atajo armado no se acepta.
        let input = ModalInput {
            reject: false,
            accept_key: Some(key),
        };
        assert!(!model.resolve_modal(&input, false, rect(), t0 + ms(1600)));
        assert!(model.is_pending());
    }

    #[test]
    fn un_pintado_de_otra_solicitud_no_cuenta() {
        let t0 = Instant::now();
        let (mut model, _handle) = pending_model(t0);
        let stale = ("00".to_string(), "ZZZZZZ".to_string());
        model.mark_modal_painted(&stale, t0);
        assert!(
            !model
                .modal_texts(t0 + ms(5000), true, "Pausa")
                .unwrap()
                .accept_enabled
        );
    }

    #[test]
    fn un_clic_en_aceptar_sobre_otra_solicitud_se_ignora() {
        let t0 = Instant::now();
        let (mut model, _handle) = pending_model(t0);
        let key = model.modal_key().unwrap();
        model.mark_modal_painted(&key, t0);
        let input = ModalInput {
            reject: false,
            accept_key: Some((key.0.clone(), "OTRO00".to_string())),
        };
        assert!(!model.resolve_modal(&input, true, rect(), t0 + ms(2000)));
        assert!(model.is_pending());
    }

    #[test]
    fn cerrar_el_modal_rechaza_y_gana_sobre_un_clic_en_aceptar() {
        let t0 = Instant::now();
        let (mut model, _handle) = pending_model(t0);
        let key = model.modal_key().unwrap();
        model.mark_modal_painted(&key, t0);
        let mut input = ModalInput::default();
        input.record(ModalMsg::Accept, Some(&key));
        input.record(ModalMsg::Close, Some(&key));
        assert!(!model.resolve_modal(&input, true, rect(), t0 + ms(2000)));
        assert!(!model.is_pending() && !model.is_active());
        let notice = model.main_texts(t0, "").notice.unwrap();
        assert!(notice.starts_with("Solicitud rechazada"), "{notice}");
    }

    #[test]
    fn decision_del_modal() {
        let key = ("AA".to_string(), "123456".to_string());
        let mut input = ModalInput::default();
        assert_eq!(decide_modal(&input, Some(&key)), ModalDecision::None);
        input.record(ModalMsg::Accept, Some(&key));
        assert_eq!(decide_modal(&input, Some(&key)), ModalDecision::Accept);
        assert_eq!(decide_modal(&input, None), ModalDecision::None);
        input.record(ModalMsg::Minimize, Some(&key));
        assert_eq!(decide_modal(&input, Some(&key)), ModalDecision::Accept);
        input.record(ModalMsg::Reject, Some(&key));
        assert_eq!(decide_modal(&input, Some(&key)), ModalDecision::Reject);
        // Clic en Aceptar sin solicitud mostrada: nada.
        let mut input = ModalInput::default();
        input.record(ModalMsg::Accept, None);
        assert_eq!(input, ModalInput::default());
    }

    #[test]
    fn mensajes_del_modal() {
        assert_eq!(modal_message(WM_CLOSE, 0, 0), Some(ModalMsg::Close));
        assert_eq!(
            modal_message(WM_SYSCOMMAND, SC_CLOSE as usize | 0x2, 0),
            Some(ModalMsg::Close)
        );
        assert_eq!(
            modal_message(WM_SYSCOMMAND, SC_MINIMIZE as usize, 0),
            Some(ModalMsg::Minimize)
        );
        assert_eq!(modal_message(WM_SYSCOMMAND, 0xF010, 0), None, "SC_MOVE");
        assert_eq!(
            modal_message(WM_COMMAND, command(ACCEPT_ID), 0x10),
            Some(ModalMsg::Accept)
        );
        assert_eq!(
            modal_message(WM_COMMAND, command(REJECT_ID), 0x10),
            Some(ModalMsg::Reject)
        );
        // IDOK/IDCANCEL (Intro/Esc del gestor de dialogos) y teclas: nada.
        assert_eq!(modal_message(WM_COMMAND, 1, 0), None);
        assert_eq!(modal_message(WM_COMMAND, 2, 0), None);
        assert_eq!(modal_message(WM_COMMAND, command(ACCEPT_ID), 0), None);
        assert_eq!(modal_message(WM_KEYDOWN, 0x0D, 0), None);
        assert_eq!(modal_message(WM_KEYDOWN, 0x1B, 0), None);
        assert_eq!(modal_message(WM_PAINT, 0, 0), None);
        const { assert!(ACCEPT_ID > 2 && REJECT_ID > 2 && COPY_ID > 2 && REGENERATE_ID > 2) };
    }

    #[test]
    fn mensajes_de_la_ventana_principal() {
        assert_eq!(main_message(WM_CLOSE, 0, 0), Some(MainMsg::Close));
        assert_eq!(
            main_message(WM_COMMAND, command(COPY_ID), 7),
            Some(MainMsg::Copy)
        );
        assert_eq!(
            main_message(WM_COMMAND, command(REGENERATE_ID), 7),
            Some(MainMsg::Regenerate)
        );
        assert_eq!(main_message(WM_COMMAND, 1, 0), None);
        let mut input = MainInput::default();
        input.record(MainMsg::Copy);
        input.record(MainMsg::Close);
        assert!(input.copy && input.close && !input.regenerate);
    }

    #[test]
    fn senales_del_banner_revocan_en_el_mismo_ciclo() {
        let cases = [
            (
                BannerEvents {
                    button_clicked: true,
                    ..Default::default()
                },
                "Revocado por el usuario local (boton)",
            ),
            (
                BannerEvents {
                    close_requested: true,
                    ..Default::default()
                },
                "Revocado: intento de cerrar el banner",
            ),
            (
                BannerEvents {
                    minimize_requested: true,
                    ..Default::default()
                },
                "Revocado: intento de minimizar el banner",
            ),
        ];
        for (events, reason) in cases {
            let t0 = Instant::now();
            let (mut model, _handle) = active_model(t0);
            model.add_signals(banner_signals(events));
            model.apply_revocation(t0 + ms(3000));
            model.collect_notice();
            assert!(!model.is_active());
            let notice = model.main_texts(t0, "").notice.unwrap();
            assert!(notice.ends_with(reason), "{notice}");
        }
    }

    #[test]
    fn el_atajo_se_consume_siempre_rechaza_el_modal_y_revoca_la_sesion() {
        let t0 = Instant::now();
        let (mut model, _handle) = waiting_model();
        model.kill_switch_pressed();
        model.advance(t0);
        assert!(!model.is_pending() && !model.is_active());

        let (mut model, _handle) = pending_model(t0);
        model.kill_switch_pressed();
        model.advance(t0);
        assert!(!model.is_pending());
        assert!(
            model
                .main_texts(t0, "")
                .notice
                .unwrap()
                .contains("atajo de revocacion")
        );

        let (mut model, _handle) = active_model(t0);
        model.kill_switch_pressed();
        model.advance(t0 + ms(2000));
        assert!(!model.is_active());
        assert!(
            model
                .main_texts(t0, "")
                .notice
                .unwrap()
                .ends_with("Revocado por el usuario local (atajo global)")
        );
    }

    #[test]
    fn tras_aceptar_la_sesion_sigue_activa_hasta_que_el_banner_se_muestra() {
        let t0 = Instant::now();
        let (mut model, _handle) = active_model(t0);
        // Banner recien creado: aun sin pintar (no se considera mostrado).
        let fresh = BannerState {
            exists: true,
            visible: false,
            iconic: false,
        };
        model.add_signals(banner_watch(Some(fresh), false));
        model.advance(t0 + ms(1600));
        assert!(
            model.is_active(),
            "un ciclo despues de aceptar sigue activa"
        );
        model.add_signals(banner_watch(
            Some(BannerState {
                visible: true,
                ..fresh
            }),
            true,
        ));
        model.advance(t0 + ms(1700));
        assert!(model.is_active());
        // Mostrado y despues minimizado desde fuera: se revoca.
        model.add_signals(banner_watch(
            Some(BannerState {
                visible: true,
                iconic: true,
                exists: true,
            }),
            true,
        ));
        model.advance(t0 + ms(1800));
        assert!(!model.is_active());
    }

    #[test]
    fn vigilancia_del_banner() {
        let ok = BannerState {
            exists: true,
            visible: true,
            iconic: false,
        };
        let none = RevocationSignals::default();
        assert!(banner_watch(None, false).banner_close_requested);
        assert!(
            banner_watch(
                Some(BannerState {
                    exists: false,
                    ..ok
                }),
                false
            )
            .banner_close_requested
        );
        assert_eq!(banner_watch(Some(ok), true), none);
        assert_eq!(
            banner_watch(
                Some(BannerState {
                    visible: false,
                    ..ok
                }),
                false
            ),
            none
        );
        assert!(
            banner_watch(
                Some(BannerState {
                    visible: false,
                    ..ok
                }),
                true
            )
            .banner_close_requested
        );
        assert!(banner_watch(Some(BannerState { iconic: true, ..ok }), true).banner_minimized);
    }

    #[test]
    fn cerrar_la_aplicacion_rechaza_el_modal_y_revoca_la_sesion() {
        let t0 = Instant::now();
        let (mut model, _handle) = pending_model(t0);
        model.shutdown(t0);
        model.collect_notice();
        assert!(!model.is_pending());
        assert!(
            model
                .main_texts(t0, "")
                .notice
                .unwrap()
                .starts_with("Aplicacion cerrada")
        );

        let (mut model, _handle) = active_model(t0);
        model.shutdown(t0 + ms(2000));
        model.collect_notice();
        assert!(!model.is_active());
        assert!(
            model
                .main_texts(t0, "")
                .notice
                .unwrap()
                .ends_with("Revocado: cierre de la aplicacion")
        );
    }

    #[test]
    fn sin_modal_la_solicitud_se_rechaza() {
        let t0 = Instant::now();
        let (mut model, _handle) = pending_model(t0);
        model.reject_without_modal();
        assert!(!model.is_pending() && !model.is_active());
    }

    #[test]
    fn cadencia_del_ciclo() {
        let t0 = Instant::now();
        assert_eq!(waiting_model().0.delay(), ms(250));
        assert_eq!(pending_model(t0).0.delay(), ms(100));
    }

    fn inside(rect: Dip, (w, h): (i32, i32)) -> bool {
        rect.x >= 0 && rect.y >= 0 && rect.right() <= w && rect.bottom() <= h
    }

    fn sample_modal(name: &str, origin: &str) -> ModalTexts {
        ModalTexts {
            key: ("4A:91".into(), "ABCDEF".into()),
            name: name.into(),
            origin: origin.into(),
            fingerprint: "4A:91:C2:08:7F:E3:11:5B".into(),
            permissions: "ver la pantalla, controlar el mouse, controlar el teclado".into(),
            sas: "ABCDEF".into(),
            countdown: "Se rechazará automáticamente en 60 s".into(),
            progress: 1.0,
            accept_label: "Aceptar (en 1.5 s)".into(),
            accept_enabled: false,
            footer: Some(KILL_SWITCH_UNAVAILABLE.into()),
            footer_warning: true,
        }
    }

    #[test]
    fn el_modal_no_desborda_con_nombre_y_origen_largos() {
        for c in ["W", "M", "\u{FF37}", "@", "\u{4E2D}"] {
            let name = sanitize_operator_name(&c.repeat(60));
            let origin = sanitize_origin(&"W".repeat(100));
            let (items, bar) = modal_items(&sample_modal(&name, &origin));
            for item in &items {
                assert!(inside(item.rect, MODAL_DIP), "{item:?}");
            }
            // Nombre y origen van en una linea recortada: no empujan nada.
            for value in [&name, &origin] {
                let item = items.iter().find(|i| &i.text == value).unwrap();
                assert!(!item.wrap);
            }
            assert!(inside(bar.rect, MODAL_DIP));
        }
        for button in [REJECT_BUTTON, ACCEPT_BUTTON] {
            assert!(inside(button, MODAL_DIP));
        }
        assert!(REJECT_BUTTON.right() <= ACCEPT_BUTTON.x);
        let (items, bar) = modal_items(&sample_modal("a", "b"));
        let footer = items.last().unwrap();
        assert!(bar.rect.bottom() <= REJECT_BUTTON.y && ACCEPT_BUTTON.bottom() <= footer.rect.y);
    }

    #[test]
    fn la_ventana_principal_no_desborda() {
        let t0 = Instant::now();
        let (mut model, _handle) = waiting_model();
        model.notice = Some("x".repeat(200));
        let texts = model.main_texts(t0, "");
        for item in main_items(&texts) {
            assert!(inside(item.rect, MAIN_DIP), "{item:?}");
        }
        for button in [COPY_BUTTON, REGENERATE_BUTTON] {
            assert!(inside(button, MAIN_DIP));
        }
        let (model, _handle) = active_model(t0);
        for item in main_items(&model.main_texts(t0, "Pausa")) {
            assert!(inside(item.rect, MAIN_DIP), "{item:?}");
        }
    }

    #[test]
    fn los_textos_de_los_botones_caben_en_todas_las_escalas() {
        use super::super::banner::{scale, text_width};
        let cases = [
            (ACCEPT_BUTTON, "Aceptar (en 1.5 s)"),
            (REJECT_BUTTON, REJECT_TEXT),
            (COPY_BUTTON, COPIED_TEXT),
            (REGENERATE_BUTTON, REGENERATE_TEXT),
        ];
        for dpi in DPIS {
            for (button, text) in cases {
                let width = button.px(dpi).right - button.px(dpi).left;
                assert!(
                    text_width(dpi, FontKind::Body, text) + scale(dpi, 8) <= width,
                    "{text:?} a {dpi} PPP"
                );
            }
        }
    }
}
