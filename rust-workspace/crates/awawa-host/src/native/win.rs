//! Ventanas Win32 de la interfaz nativa del host y su bucle de mensajes.
//!
//! El ciclo de trabajo (el `step` de la interfaz egui) corre en WM_TIMER y en `WM_HOST_WAKE` de la
//! ventana principal, de modo que sigue vivo durante los bucles modales de mover o del menu del
//! sistema. El temporizador esta siempre activo; los hilos de red y del atajo solo adelantan el
//! ciclo publicando `WM_HOST_WAKE` con `PostMessageW`.
//!
//! Los procedimientos del modal y del banner no toman el estado: anotan sus acciones (cierre,
//! minimizado, clics, pintado) en banderas del hilo y el ciclo las evalua en un unico punto, donde
//! el rechazo precede a Aceptar. El modal no usa el gestor de dialogos: Intro y Esc no hacen nada
//! y no hay Tab entre sus botones.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use input_win::{ProtectedWindowGuard, windows_input_dispatcher};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::UpdateWindow;
use windows::Win32::UI::HiDpi::AdjustWindowRectExForDpi;
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows::Win32::UI::WindowsAndMessaging::{
    CW_USEDEFAULT, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
    GetSystemMetrics, HICON, HWND_TOPMOST, IsDialogMessageW, IsIconic, IsWindow, IsWindowVisible,
    LoadIconW, MSG, PostMessageW, PostQuitMessage, SM_CXSCREEN, SM_CYSCREEN, SW_HIDE, SW_RESTORE,
    SW_SHOW, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER, SetForegroundWindow, SetTimer, SetWindowPos,
    SetWindowTextW, ShowWindow, TranslateMessage, WINDOW_EX_STYLE, WM_APP, WM_COMMAND, WM_DESTROY,
    WM_DPICHANGED, WM_ERASEBKGND, WM_PAINT, WM_TIMER, WS_CAPTION, WS_CLIPCHILDREN, WS_EX_TOPMOST,
    WS_MINIMIZEBOX, WS_OVERLAPPED, WS_POPUP, WS_SYSMENU,
};
use windows::core::PCWSTR;

use super::banner::{
    BASE_DPI, Child, FontKind, NativeBanner, Surface, Wake, create_button, hwnd, invalidate,
    module_instance, on_dpi_changed, paint_window, place_children, register_class,
    remove_raw_input, scale, wide, window_dpi,
};
use super::model::{
    ACCEPT_BUTTON, ACCEPT_ID, COPY_BUTTON, COPY_ID, COPY_TEXT, HostModel, MAIN_DIP, MODAL_DIP,
    MainInput, ModalInput, ModalKey, ModalTexts, REGENERATE_BUTTON, REGENERATE_ID, REGENERATE_TEXT,
    REJECT_BUTTON, REJECT_ID, REJECT_TEXT, banner_signals, banner_watch, main_items, main_message,
    modal_items, modal_message,
};
use crate::app::{BANNER_TITLE, MAIN_TITLE, MODAL_TITLE, RAISE_INTERVAL};
use crate::banner_geometry::banner_layout;
use crate::gate::SessionGate;
use crate::win::{self, KillSwitchHotkey};
use crate::window_registry::WindowRegistry;

const MAIN_CLASS: &str = "AwawaHostNativeMain";
const MODAL_CLASS: &str = "AwawaHostNativeModal";
/// Despierta el ciclo de trabajo (publicado por la red, el atajo, el modal y el banner).
const WM_HOST_WAKE: u32 = WM_APP + 1;
const CYCLE_TIMER: usize = 1;
/// Icono del ejecutable (`1 ICON` de build.rs).
const ICON_RESOURCE: usize = 1;

thread_local! {
    static HOST: RefCell<Option<Host>> = const { RefCell::new(None) };
    /// Ventana principal mientras el bucle de mensajes esta activo (0 antes y despues).
    static MAIN: Cell<isize> = const { Cell::new(0) };
    static MAIN_SURFACE: RefCell<Option<Surface>> = const { RefCell::new(None) };
    static MODAL_SURFACE: RefCell<Option<Surface>> = const { RefCell::new(None) };
    /// Solicitud cuyo contenido tiene puesto el modal.
    static MODAL_SHOWN: RefCell<Option<ModalKey>> = const { RefCell::new(None) };
    /// Primer pintado del modal con esa solicitud.
    static MODAL_PAINTED: RefCell<Option<(ModalKey, Instant)>> = const { RefCell::new(None) };
    static MODAL_INPUT: RefCell<ModalInput> = const {
        RefCell::new(ModalInput {
            reject: false,
            accept_key: None,
        })
    };
    static MAIN_INPUT: Cell<MainInput> = const {
        Cell::new(MainInput {
            close: false,
            copy: false,
            regenerate: false,
        })
    };
    static PANIC: RefCell<Option<Box<dyn Any + Send>>> = const { RefCell::new(None) };
}

fn exists(raw: isize) -> bool {
    // SAFETY: consulta sin punteros; con un HWND invalido devuelve FALSE.
    unsafe { IsWindow(Some(hwnd(raw))) }.as_bool()
}

/// Despierta el ciclo desde el hilo de la UI.
fn post_wake() {
    let main = MAIN.get();
    if main != 0 {
        // SAFETY: llamada sin punteros; con la ventana ya destruida solo devuelve error.
        let _ = unsafe { PostMessageW(Some(hwnd(main)), WM_HOST_WAKE, WPARAM(0), LPARAM(0)) };
    }
}

/// Despertar para otros hilos: solo `PostMessageW` con el HWND como entero, mientras la ventana
/// viva (`alive`) y sin acumular mensajes (`pending`, que limpia el ciclo).
fn host_wake(main: isize, alive: &Arc<AtomicBool>, pending: &Arc<AtomicBool>) -> Wake {
    let (alive, pending) = (Arc::clone(alive), Arc::clone(pending));
    Arc::new(move || {
        if alive.load(Ordering::SeqCst) && !pending.swap(true, Ordering::SeqCst) {
            // SAFETY: PostMessageW es seguro entre hilos; con la ventana ya destruida solo falla.
            let posted =
                unsafe { PostMessageW(Some(hwnd(main)), WM_HOST_WAKE, WPARAM(0), LPARAM(0)) };
            if posted.is_err() {
                pending.store(false, Ordering::SeqCst);
            }
        }
    })
}

/// Modal de consentimiento abierto: se destruye al soltarlo.
struct Modal {
    hwnd: isize,
    accept: isize,
    key: ModalKey,
    accept_label: String,
    accept_enabled: bool,
}

impl Modal {
    /// Crea el modal (siempre encima, sin propietario, sin minimizar) con el contenido de la
    /// solicitud ya puesto, lo muestra y le da el foco. Aceptar empieza deshabilitado.
    fn create(texts: &ModalTexts) -> Result<Self, String> {
        let class = wide(MODAL_CLASS);
        let title = wide(MODAL_TITLE);
        let style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
        // SAFETY: cadenas anchas terminadas en NUL que viven durante la llamada; clase registrada.
        let window = unsafe {
            CreateWindowExW(
                WS_EX_TOPMOST,
                PCWSTR(class.as_ptr()),
                PCWSTR(title.as_ptr()),
                style,
                0,
                0,
                1,
                1,
                None,
                None,
                Some(module_instance()),
                None,
            )
        }
        .map_err(|e| format!("CreateWindowExW (modal) fallo: {e}"))?;
        let raw = window.0 as isize;
        let dpi = window_dpi(raw);
        let mut frame = RECT {
            left: 0,
            top: 0,
            right: scale(dpi, MODAL_DIP.0),
            bottom: scale(dpi, MODAL_DIP.1),
        };
        // SAFETY: ventana viva de este hilo; `frame` es un RECT valido.
        unsafe {
            let _ = AdjustWindowRectExForDpi(&mut frame, style, false, WS_EX_TOPMOST, dpi);
            let (width, height) = (frame.right - frame.left, frame.bottom - frame.top);
            let x = ((GetSystemMetrics(SM_CXSCREEN) - width) / 2).max(0);
            let y = ((GetSystemMetrics(SM_CYSCREEN) - height) / 2).max(0);
            let _ = SetWindowPos(
                window,
                Some(HWND_TOPMOST),
                x,
                y,
                width,
                height,
                SWP_NOACTIVATE,
            );
        }
        let buttons = create_button(window, REJECT_ID, REJECT_TEXT, true).and_then(|reject| {
            create_button(window, ACCEPT_ID, &texts.accept_label, false).map(|a| (reject, a))
        });
        let (reject, accept) = match buttons {
            Ok(buttons) => buttons,
            Err(e) => {
                // SAFETY: ventana recien creada en este hilo.
                let _ = unsafe { DestroyWindow(window) };
                return Err(e);
            }
        };
        let mut surface = Surface::new(dpi, None);
        let (items, bar) = modal_items(texts);
        surface.items = items;
        surface.bar = Some(bar);
        surface.children = vec![
            Child {
                hwnd: reject,
                rect: REJECT_BUTTON,
                font: FontKind::Body,
            },
            Child {
                hwnd: accept,
                rect: ACCEPT_BUTTON,
                font: FontKind::Body,
            },
        ];
        let placements = surface.placements();
        MODAL_SURFACE.with(|cell| *cell.borrow_mut() = Some(surface));
        MODAL_SHOWN.with(|cell| *cell.borrow_mut() = Some(texts.key.clone()));
        place_children(&placements);
        // SAFETY: ventana viva de este hilo. El foco queda en la propia ventana (nunca en Aceptar).
        unsafe {
            let _ = ShowWindow(window, SW_SHOW);
            let _ = SetForegroundWindow(window);
            let _ = SetFocus(Some(window));
        }
        Ok(Self {
            hwnd: raw,
            accept,
            key: texts.key.clone(),
            accept_label: texts.accept_label.clone(),
            accept_enabled: false,
        })
    }

    /// Refresca el contenido desde la vista del controlador (repinta solo si cambio).
    fn update(&mut self, texts: &ModalTexts) {
        let (items, bar) = modal_items(texts);
        let changed = MODAL_SURFACE.with(|cell| {
            let mut surface = cell.borrow_mut();
            let surface = surface.as_mut()?;
            if surface.items == items && surface.bar == Some(bar) {
                return Some(false);
            }
            surface.items = items;
            surface.bar = Some(bar);
            Some(true)
        });
        if changed == Some(true) {
            invalidate(hwnd(self.hwnd));
        }
        if self.accept_label != texts.accept_label {
            let label = wide(&texts.accept_label);
            // SAFETY: boton vivo; cadena ancha terminada en NUL.
            let _ = unsafe { SetWindowTextW(hwnd(self.accept), PCWSTR(label.as_ptr())) };
            self.accept_label.clone_from(&texts.accept_label);
        }
        if self.accept_enabled != texts.accept_enabled {
            // SAFETY: boton vivo. El estado del boton es solo visual: la decision es del controlador.
            let _ = unsafe { EnableWindow(hwnd(self.accept), texts.accept_enabled) };
            self.accept_enabled = texts.accept_enabled;
        }
    }

    /// Minimizar se revierte y una ventana oculta se vuelve a mostrar.
    fn keep_visible(&self) {
        let window = hwnd(self.hwnd);
        // SAFETY: ventana de este hilo; consultas y cambios sin punteros.
        unsafe {
            if IsIconic(window).as_bool() {
                let _ = ShowWindow(window, SW_RESTORE);
            } else if !IsWindowVisible(window).as_bool() {
                let _ = ShowWindow(window, SW_SHOW);
            }
        }
    }
}

impl Drop for Modal {
    fn drop(&mut self) {
        // SAFETY: ventana de este hilo; si ya no existe, el error se ignora.
        let _ = unsafe { DestroyWindow(hwnd(self.hwnd)) };
        MODAL_SURFACE.with(|cell| cell.borrow_mut().take());
        MODAL_SHOWN.with(|cell| cell.borrow_mut().take());
        // Lo anotado sobre este modal no pasa a la solicitud siguiente.
        MODAL_INPUT.with(|cell| *cell.borrow_mut() = ModalInput::default());
    }
}

struct Host {
    model: HostModel,
    guard: ProtectedWindowGuard,
    registry: WindowRegistry,
    hotkey: Option<KillSwitchHotkey>,
    wake: Wake,
    alive: Arc<AtomicBool>,
    wake_pending: Arc<AtomicBool>,
    main: isize,
    copy_button: isize,
    regenerate_button: isize,
    credentials_shown: Option<bool>,
    copy_label: &'static str,
    modal: Option<Modal>,
    banner: Option<NativeBanner>,
    /// El banner de la sesion actual ya se pinto y estuvo visible.
    banner_shown: bool,
    last_raise: Instant,
}

impl Host {
    fn armed(&self) -> bool {
        self.hotkey.as_ref().is_some_and(KillSwitchHotkey::is_armed)
    }

    fn hotkey_text(&self) -> String {
        self.hotkey
            .as_ref()
            .map(KillSwitchHotkey::description)
            .unwrap_or_default()
    }

    /// Ciclo de trabajo. Devuelve `true` si hay que destruir la ventana principal.
    fn cycle(&mut self) -> bool {
        self.wake_pending.store(false, Ordering::SeqCst);
        let now = Instant::now();
        self.model.poll_transport(now);
        let needs_hotkey = self.model.needs_hotkey();
        if needs_hotkey && self.hotkey.is_none() {
            self.hotkey = Some(KillSwitchHotkey::arm(
                Arc::clone(&self.wake),
                self.model.hotkey_on_press(),
            ));
        } else if !needs_hotkey {
            self.hotkey = None;
        }
        // Se consume siempre: una pulsacion durante el modal no revoca la sesion que nazca despues.
        if self
            .hotkey
            .as_ref()
            .is_some_and(KillSwitchHotkey::take_pressed)
        {
            self.model.kill_switch_pressed();
        }
        let input = MAIN_INPUT.replace(MainInput::default());
        if input.close {
            self.close(now);
            return true;
        }
        self.model.advance(now);
        if input.copy
            && let Some(id) = self.model.copy_target()
            && win::copy_to_clipboard(&id)
        {
            self.model.copied(now);
        }
        if input.regenerate {
            self.model.regenerate();
        }

        self.resolve_modal();
        self.watch_banner();
        self.sync_modal(now);
        self.sync_banner(now);
        self.update_main(now);
        self.sync_windows();

        let delay = u32::try_from(self.model.delay().as_millis()).unwrap_or(250);
        // SAFETY: ventana principal viva de este hilo; reprograma el mismo temporizador.
        unsafe { SetTimer(Some(hwnd(self.main)), CYCLE_TIMER, delay, None) };
        false
    }

    /// Cierre de la ventana principal: rechaza el modal o revoca la sesion antes de salir.
    fn close(&mut self, now: Instant) {
        self.model.shutdown(now);
        self.model.collect_notice();
        self.registry.clear(&self.guard);
        self.alive.store(false, Ordering::SeqCst);
        self.hotkey = None;
        self.modal = None;
        self.banner = None;
    }

    /// Punto unico de decision del modal: pintado, rechazo (gana) y Aceptar.
    fn resolve_modal(&mut self) {
        if let Some((key, at)) = MODAL_PAINTED.with(|cell| cell.borrow_mut().take()) {
            self.model.mark_modal_painted(&key, at);
        }
        let input = MODAL_INPUT.with(|cell| std::mem::take(&mut *cell.borrow_mut()));
        let scale = window_dpi(self.main) as f32 / BASE_DPI as f32;
        let rect = banner_layout(win::primary_screen_width(), scale).protected_rect;
        let armed = self.armed();
        if self
            .model
            .resolve_modal(&input, armed, rect, Instant::now())
        {
            self.modal = None;
            self.open_banner();
        }
    }

    /// Tras aceptar: banner, registro de ventanas y rectangulo protegido en el mismo manejador.
    fn open_banner(&mut self) {
        self.banner = None;
        self.banner_shown = false;
        // Sin banner la vigilancia revoca la sesion en este mismo ciclo.
        let Ok(banner) = NativeBanner::create(BANNER_TITLE, Arc::clone(&self.wake)) else {
            return;
        };
        if let Some((primary, clock)) = self.model.banner_texts(Instant::now()) {
            banner.set_content(&primary, Some(&clock), &self.hotkey_text());
        }
        self.registry.sync(&win::thread_windows(), &self.guard);
        if let Some(rect) = banner.raise() {
            self.model.update_banner_rect(rect);
        }
        self.banner = Some(banner);
    }

    /// Eventos del banner y vigilancia: se revoca en este ciclo.
    fn watch_banner(&mut self) {
        self.model
            .add_signals(banner_signals(NativeBanner::take_events()));
        if self.model.is_active() {
            let state = self.banner.as_ref().map(NativeBanner::state);
            if let (Some(banner), Some(state)) = (&self.banner, state)
                && banner.paints() > 0
                && state.visible
                && !state.iconic
            {
                self.banner_shown = true;
            }
            self.model
                .add_signals(banner_watch(state, self.banner_shown));
        }
        self.model.apply_revocation(Instant::now());
        self.model.collect_notice();
    }

    /// Con una solicitud pendiente siempre hay un modal visible con su contenido; si no se puede
    /// crear, se rechaza. Sin solicitud (por cualquier via) el modal se destruye.
    fn sync_modal(&mut self, now: Instant) {
        let hotkey = self.hotkey_text();
        let Some(texts) = self.model.modal_texts(now, self.armed(), &hotkey) else {
            self.modal = None;
            return;
        };
        if self
            .modal
            .as_ref()
            .is_some_and(|m| m.key != texts.key || !exists(m.hwnd))
        {
            self.modal = None;
        }
        if self.modal.is_none() {
            match Modal::create(&texts) {
                Ok(modal) => {
                    self.modal = Some(modal);
                    self.registry.sync(&win::thread_windows(), &self.guard);
                }
                Err(_) => {
                    self.model.reject_without_modal();
                    return;
                }
            }
        }
        if let Some(modal) = self.modal.as_mut() {
            modal.update(&texts);
            modal.keep_visible();
        }
    }

    fn sync_banner(&mut self, now: Instant) {
        let Some((primary, clock)) = self.model.banner_texts(now) else {
            self.banner = None;
            return;
        };
        if let Some(banner) = &self.banner {
            banner.set_content(&primary, Some(&clock), &self.hotkey_text());
        }
    }

    fn update_main(&mut self, now: Instant) {
        let texts = self.model.main_texts(now, &self.hotkey_text());
        let items = main_items(&texts);
        let changed = MAIN_SURFACE.with(|cell| {
            let mut surface = cell.borrow_mut();
            let surface = surface.as_mut()?;
            if surface.items == items {
                return Some(false);
            }
            surface.items = items;
            Some(true)
        });
        if changed == Some(true) {
            invalidate(hwnd(self.main));
        }
        let show = texts.credentials.is_some();
        if self.credentials_shown != Some(show) {
            let cmd = if show { SW_SHOW } else { SW_HIDE };
            // SAFETY: botones vivos de la ventana principal.
            unsafe {
                let _ = ShowWindow(hwnd(self.copy_button), cmd);
                let _ = ShowWindow(hwnd(self.regenerate_button), cmd);
            }
            self.credentials_shown = Some(show);
        }
        if let Some(credentials) = &texts.credentials
            && credentials.copy_label != self.copy_label
        {
            let label = wide(credentials.copy_label);
            // SAFETY: boton vivo; cadena ancha terminada en NUL.
            let _ = unsafe { SetWindowTextW(hwnd(self.copy_button), PCWSTR(label.as_ptr())) };
            self.copy_label = credentials.copy_label;
        }
    }

    /// Registra todas las ventanas del hilo en la guardia, reafirma el modal encima y, con la
    /// sesion activa, recentra el banner y publica su rectangulo real.
    fn sync_windows(&mut self) {
        let windows = win::thread_windows();
        self.registry.sync(&windows, &self.guard);
        let raise = self.last_raise.elapsed() >= RAISE_INTERVAL;
        if raise {
            self.last_raise = Instant::now();
        }
        if raise
            && self.model.is_pending()
            && let Some(modal) = &self.modal
        {
            win::place_topmost(modal.hwnd, None);
        }
        if self.model.is_active()
            && let Some(banner) = &self.banner
        {
            let rect = if raise { banner.raise() } else { banner.rect() };
            if let Some(rect) = rect {
                self.model.update_banner_rect(rect);
            }
        }
    }
}

fn store_panic(payload: Box<dyn Any + Send>) {
    PANIC.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            *slot = Some(payload);
        }
    });
    // SAFETY: sin argumentos de puntero; termina el bucle de este hilo.
    unsafe { PostQuitMessage(1) };
}

unsafe extern "system" fn main_wndproc(
    window: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let call = std::panic::AssertUnwindSafe(|| main_dispatch(window, msg, wparam, lparam));
    std::panic::catch_unwind(call).unwrap_or_else(|payload| {
        store_panic(payload);
        LRESULT(0)
    })
}

unsafe extern "system" fn modal_wndproc(
    window: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let call = std::panic::AssertUnwindSafe(|| modal_dispatch(window, msg, wparam, lparam));
    std::panic::catch_unwind(call).unwrap_or_else(|payload| {
        store_panic(payload);
        LRESULT(0)
    })
}

/// Ejecuta el ciclo si el estado esta libre (un mensaje reentrante lo deja para el siguiente
/// temporizador) y destruye la ventana principal si el ciclo cerro la aplicacion.
fn run_cycle(window: HWND) {
    if PANIC.with(|slot| slot.borrow().is_some()) {
        return;
    }
    let close = HOST.with(|cell| {
        let mut host = cell.try_borrow_mut().ok()?;
        Some(host.as_mut()?.cycle())
    });
    if close == Some(true) {
        // SAFETY: ventana principal viva de este hilo; el estado ya no esta tomado.
        let _ = unsafe { DestroyWindow(window) };
    }
}

fn main_dispatch(window: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // Cerrar, Copiar y Regenerar: banderas que atiende el ciclo (cerrar nunca llega a
    // `DefWindowProcW`, que destruiria la ventana sin rechazar ni revocar).
    if let Some(action) = main_message(msg, wparam.0, lparam.0) {
        let mut input = MAIN_INPUT.get();
        input.record(action);
        MAIN_INPUT.set(input);
        post_wake();
        return LRESULT(0);
    }
    match msg {
        // IDOK/IDCANCEL del gestor de dialogos (Intro/Esc) y otras notificaciones: sin accion.
        WM_COMMAND => LRESULT(0),
        WM_TIMER if wparam.0 == CYCLE_TIMER => {
            run_cycle(window);
            LRESULT(0)
        }
        WM_HOST_WAKE => {
            run_cycle(window);
            LRESULT(0)
        }
        WM_PAINT => {
            paint_window(&MAIN_SURFACE, window);
            LRESULT(0)
        }
        WM_ERASEBKGND => LRESULT(1),
        WM_DPICHANGED => {
            on_dpi_changed(&MAIN_SURFACE, window, wparam, lparam);
            LRESULT(0)
        }
        WM_DESTROY => {
            if MAIN.get() == window.0 as isize {
                MAIN.set(0);
                // SAFETY: sin argumentos de puntero.
                unsafe { PostQuitMessage(0) };
            }
            LRESULT(0)
        }
        // SAFETY: argumentos recibidos del sistema para esta ventana.
        _ => unsafe { DefWindowProcW(window, msg, wparam, lparam) },
    }
}

/// Anota una accion del modal sin tomar el estado de la interfaz.
fn record_modal(action: super::model::ModalMsg) {
    let shown = MODAL_SHOWN.with(|cell| cell.borrow().clone());
    // Nunca se toma prestado a la vez que se llama a Win32: el prestamo no puede fallar.
    MODAL_INPUT.with(|cell| cell.borrow_mut().record(action, shown.as_ref()));
}

fn modal_dispatch(window: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // Cierre, minimizado y botones: banderas, sin `DefWindowProcW` (cerrar = rechazar; minimizar
    // no hace nada).
    if let Some(action) = modal_message(msg, wparam.0, lparam.0) {
        record_modal(action);
        post_wake();
        return LRESULT(0);
    }
    match msg {
        WM_PAINT => {
            if paint_window(&MODAL_SURFACE, window) {
                // El modal se pinto con el contenido de esta solicitud: desde aqui cuenta la
                // inhabilitacion de Aceptar.
                let shown = MODAL_SHOWN.with(|cell| cell.borrow().clone());
                let first = shown.is_some_and(|key| {
                    MODAL_PAINTED.with(|cell| {
                        let mut painted = cell.borrow_mut();
                        if painted.as_ref().is_some_and(|(k, _)| *k == key) {
                            return false;
                        }
                        *painted = Some((key, Instant::now()));
                        true
                    })
                });
                if first {
                    post_wake();
                }
            }
            LRESULT(0)
        }
        WM_ERASEBKGND => LRESULT(1),
        WM_DPICHANGED => {
            on_dpi_changed(&MODAL_SURFACE, window, wparam, lparam);
            LRESULT(0)
        }
        WM_COMMAND => LRESULT(0),
        // SAFETY: argumentos recibidos del sistema para esta ventana.
        _ => unsafe { DefWindowProcW(window, msg, wparam, lparam) },
    }
}

/// Ventana principal oculta con sus botones; su `Surface` queda en `MAIN_SURFACE`.
fn create_main() -> Result<(isize, isize, isize), String> {
    let class = wide(MAIN_CLASS);
    let title = wide(MAIN_TITLE);
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    // SAFETY: cadenas anchas terminadas en NUL que viven durante la llamada; clase registrada.
    let window = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class.as_ptr()),
            PCWSTR(title.as_ptr()),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            None,
            None,
            Some(module_instance()),
            None,
        )
    }
    .map_err(|e| format!("CreateWindowExW (ventana) fallo: {e}"))?;
    let raw = window.0 as isize;
    let dpi = window_dpi(raw);
    let mut frame = RECT {
        left: 0,
        top: 0,
        right: scale(dpi, MAIN_DIP.0),
        bottom: scale(dpi, MAIN_DIP.1),
    };
    // SAFETY: ventana viva de este hilo; `frame` es un RECT valido.
    unsafe {
        let _ = AdjustWindowRectExForDpi(&mut frame, style, false, WINDOW_EX_STYLE(0), dpi);
        let _ = SetWindowPos(
            window,
            None,
            0,
            0,
            frame.right - frame.left,
            frame.bottom - frame.top,
            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
    let buttons = create_button(window, COPY_ID, COPY_TEXT, true).and_then(|copy| {
        create_button(window, REGENERATE_ID, REGENERATE_TEXT, true).map(|r| (copy, r))
    });
    let (copy, regenerate) = match buttons {
        Ok(buttons) => buttons,
        Err(e) => {
            // SAFETY: ventana recien creada en este hilo.
            let _ = unsafe { DestroyWindow(window) };
            return Err(e);
        }
    };
    let mut surface = Surface::new(dpi, None);
    surface.children = vec![
        Child {
            hwnd: copy,
            rect: COPY_BUTTON,
            font: FontKind::Body,
        },
        Child {
            hwnd: regenerate,
            rect: REGENERATE_BUTTON,
            font: FontKind::Body,
        },
    ];
    let placements = surface.placements();
    MAIN_SURFACE.with(|cell| *cell.borrow_mut() = Some(surface));
    place_children(&placements);
    Ok((raw, copy, regenerate))
}

/// Abre la interfaz nativa y atiende su bucle de mensajes hasta cerrarla. `Err` si no se pudo
/// crear (el llamador sigue con el flujo fatal).
pub(super) fn run(args: &[String]) -> Result<(), String> {
    remove_raw_input()?;
    // SAFETY: recurso de icono del propio ejecutable (MAKEINTRESOURCE).
    let icon = unsafe {
        LoadIconW(
            Some(module_instance()),
            PCWSTR(std::ptr::without_provenance(ICON_RESOURCE)),
        )
    }
    .unwrap_or(HICON::default());
    register_class(MAIN_CLASS, Some(main_wndproc), icon)?;
    register_class(MODAL_CLASS, Some(modal_wndproc), icon)?;
    // La ventana principal existe antes de arrancar la red: el despertar necesita su HWND.
    let (main, copy_button, regenerate_button) = create_main()?;
    let alive = Arc::new(AtomicBool::new(true));
    let wake_pending = Arc::new(AtomicBool::new(false));
    let wake = host_wake(main, &alive, &wake_pending);
    let guard = ProtectedWindowGuard::new();
    // Unica via de inyeccion real: el despachador con consentimiento, guardia y heartbeat.
    let gate = SessionGate::new(Box::new(windows_input_dispatcher(guard.clone())));
    let (transport, notice) = crate::relay_transport(args, &gate, &guard, Arc::clone(&wake));
    let host = Host {
        model: HostModel::new(transport, gate, notice),
        guard,
        registry: WindowRegistry::new(),
        hotkey: None,
        wake,
        alive,
        wake_pending,
        main,
        copy_button,
        regenerate_button,
        credentials_shown: None,
        copy_label: COPY_TEXT,
        modal: None,
        banner: None,
        banner_shown: false,
        last_raise: Instant::now(),
    };
    HOST.with(|cell| *cell.borrow_mut() = Some(host));
    MAIN.set(main);
    // Primer ciclo antes de mostrar: textos, botones y registro de la ventana en la guardia.
    run_cycle(hwnd(main));
    // SAFETY: ventana principal viva de este hilo.
    unsafe {
        let _ = ShowWindow(hwnd(main), SW_SHOW);
        let _ = UpdateWindow(hwnd(main));
    }
    awawa_diag::stage(awawa_diag::Stage::UiReady);
    awawa_diag::recapture_modules();

    // Se despachan todos los mensajes del hilo (tambien los de ventanas de winit que queden de los
    // intentos fallidos); el gestor de dialogos solo atiende la ventana principal y sus botones.
    let mut msg = MSG::default();
    // SAFETY: `msg` es un MSG valido y exclusivo durante cada llamada.
    unsafe {
        while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
            let main = MAIN.get();
            if main != 0 && IsDialogMessageW(hwnd(main), &msg).as_bool() {
                continue;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    finish(main)
}

/// Tras el bucle (cierre normal o panico): rechaza o revoca, retira las ventanas de la guardia,
/// suelta atajo y transporte, destruye las ventanas y relanza el panico si lo hubo.
fn finish(main: isize) -> Result<(), String> {
    // Sin ventana principal registrada, su destruccion ya no pide WM_QUIT (un WM_QUIT pendiente
    // cerraria el dialogo de error que muestra `main`).
    MAIN.set(0);
    if let Some(mut host) = HOST.with(|cell| cell.borrow_mut().take()) {
        host.alive.store(false, Ordering::SeqCst);
        host.model.shutdown(Instant::now());
        host.registry.clear(&host.guard);
        host.hotkey = None;
        host.modal = None;
        host.banner = None;
        drop(host);
    }
    if exists(main) {
        // SAFETY: ventana principal de este hilo.
        let _ = unsafe { DestroyWindow(hwnd(main)) };
    }
    MAIN_SURFACE.with(|cell| cell.borrow_mut().take());
    MODAL_PAINTED.with(|cell| cell.borrow_mut().take());
    MAIN_INPUT.set(MainInput::default());
    let panic = PANIC
        .with(|slot| slot.borrow_mut().take())
        .or_else(NativeBanner::take_panic);
    if let Some(payload) = panic {
        std::panic::resume_unwind(payload);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::WindowsAndMessaging::{SC_CLOSE, SC_MINIMIZE, WM_CLOSE, WM_SYSCOMMAND};

    #[test]
    fn cierre_y_minimizado_del_modal_se_anotan_aunque_el_estado_este_tomado() {
        HOST.with(|cell| {
            // Estado tomado, como durante un ciclo (mensaje reentrante).
            let _held = cell.borrow_mut();
            MODAL_SHOWN.with(|s| *s.borrow_mut() = Some(("AA".into(), "123456".into())));
            let window = HWND::default();
            modal_dispatch(
                window,
                WM_SYSCOMMAND,
                WPARAM(SC_MINIMIZE as usize),
                LPARAM(0),
            );
            modal_dispatch(window, WM_SYSCOMMAND, WPARAM(SC_CLOSE as usize), LPARAM(0));
            modal_dispatch(window, WM_CLOSE, WPARAM(0), LPARAM(0));
        });
        let input = MODAL_INPUT.with(|cell| std::mem::take(&mut *cell.borrow_mut()));
        assert!(input.reject);
        assert_eq!(input.accept_key, None);
        MODAL_SHOWN.with(|s| s.borrow_mut().take());
    }

    #[test]
    fn el_cierre_de_la_principal_se_anota_y_no_destruye_la_ventana() {
        let result = main_dispatch(HWND::default(), WM_CLOSE, WPARAM(0), LPARAM(0));
        assert_eq!(result, LRESULT(0));
        assert!(MAIN_INPUT.replace(MainInput::default()).close);
    }

    #[test]
    fn el_despertar_no_acumula_mensajes_y_calla_tras_cerrar() {
        let alive = Arc::new(AtomicBool::new(true));
        let pending = Arc::new(AtomicBool::new(false));
        // Con un mensaje ya pendiente no se publica otro.
        pending.store(true, Ordering::SeqCst);
        let wake = host_wake(0, &alive, &pending);
        wake();
        assert!(pending.load(Ordering::SeqCst));
        // Con la ventana cerrada no se publica nada.
        pending.store(false, Ordering::SeqCst);
        alive.store(false, Ordering::SeqCst);
        wake();
        assert!(!pending.load(Ordering::SeqCst));
    }
}
