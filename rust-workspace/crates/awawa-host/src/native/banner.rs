//! Banner nativo Win32 de revocacion y utilidades de dibujo de la interfaz nativa.
//!
//! Lo usan la interfaz nativa del host y la del agente de sesion, que incluye este archivo por
//! `#[path]`. Por eso solo depende de `crate::banner_geometry` y `crate::win` (presentes en ambos
//! binarios) y no conoce controlador, consentimiento ni transporte: el banner informa sus eventos
//! (boton, intento de cerrar, intento de minimizar) y cada interfaz decide que revocar.
//!
//! Cerrar (WM_CLOSE, SC_CLOSE/Alt+F4) o minimizar (SC_MINIMIZE) el banner se anota en banderas del
//! hilo sin tomar ningun estado y nunca llega a `DefWindowProcW`: el banner no se cierra ni se
//! minimiza por esa via. Un minimizado u ocultado desde fuera lo detecta quien lo usa con `state`.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::sync::Arc;
use std::thread::LocalKey;

use awawa_protocol::ProtectedRect;
use windows::Win32::Foundation::{
    COLORREF, ERROR_CLASS_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, GetLastError, HINSTANCE, HWND,
    LPARAM, LRESULT, RECT, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, COLOR_BTNFACE, COLOR_BTNSHADOW, COLOR_HIGHLIGHT, COLOR_WINDOWTEXT,
    CreateFontIndirectW, CreateSolidBrush, DEFAULT_GUI_FONT, DT_EDITCONTROL, DT_END_ELLIPSIS,
    DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, DeleteObject, DrawTextW, EndPaint,
    FillRect, FrameRect, GetStockObject, GetSysColor, GetSysColorBrush, HDC, HFONT, InvalidateRect,
    LOGFONTW, PAINTSTRUCT, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{GetDpiForWindow, SystemParametersInfoForDpi};
use windows::Win32::UI::Input::{
    GetRegisteredRawInputDevices, RAWINPUTDEVICE, RIDEV_REMOVE, RegisterRawInputDevices,
};
use windows::Win32::UI::WindowsAndMessaging::{
    BN_CLICKED, BS_PUSHBUTTON, CreateWindowExW, DefWindowProcW, DestroyWindow, GetClientRect,
    HICON, HMENU, HWND_TOPMOST, IDC_ARROW, IsIconic, IsWindow, IsWindowVisible, LoadCursorW,
    NONCLIENTMETRICSW, PostQuitMessage, RegisterClassExW, SC_CLOSE, SC_MINIMIZE,
    SPI_GETNONCLIENTMETRICS, SW_SHOWNOACTIVATE, SWP_NOACTIVATE, SWP_NOZORDER, SendMessageW,
    SetWindowPos, ShowWindow, WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WM_COMMAND, WM_DPICHANGED,
    WM_ERASEBKGND, WM_PAINT, WM_SETFONT, WM_SYSCOMMAND, WNDCLASSEXW, WNDPROC, WS_CHILD,
    WS_CLIPCHILDREN, WS_DISABLED, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP, WS_TABSTOP,
    WS_VISIBLE,
};
use windows::core::PCWSTR;

use crate::banner_geometry::{BANNER_SAFETY_MARGIN_PX, BANNER_SIZE_POINTS, banner_origin_px};
use crate::win;

/// Funcion para despertar la interfaz desde otro hilo o desde un procedimiento de ventana. Solo
/// debe publicar un mensaje (`PostMessageW`), nunca despachar ni esperar.
pub type Wake = Arc<dyn Fn() + Send + Sync>;

pub const BASE_DPI: u32 = 96;
/// Rojo del banner de la interfaz egui (150, 25, 25).
pub const BANNER_RED: u32 = rgb(150, 25, 25);
pub const WHITE: u32 = rgb(255, 255, 255);
/// Rojo de los avisos (legible sobre el fondo gris del sistema).
pub const WARNING_RED: u32 = rgb(200, 40, 40);

/// Usage page "Generic Desktop" con raton (2) y teclado (6): los que registra winit.
const RAW_PAGE_GENERIC: u16 = 1;
const RAW_USAGES: [u16; 2] = [2, 6];

const BANNER_CLASS: &str = "AwawaNativeBanner";
/// Identificador del boton de revocar (distinto de IDOK/IDCANCEL).
pub const BANNER_BUTTON_ID: u16 = 301;
pub const REVOKE_BUTTON_TEXT: &str = "Revocar control ahora";

/// COLORREF (0x00BBGGRR).
pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    r as u32 | (g as u32) << 8 | (b as u32) << 16
}

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

pub fn loword(value: usize) -> u16 {
    (value & 0xFFFF) as u16
}

pub fn hiword(value: usize) -> u16 {
    ((value >> 16) & 0xFFFF) as u16
}

/// Puntos logicos (DIP) a pixeles para `dpi`.
pub fn scale(dpi: u32, dip: i32) -> i32 {
    (i64::from(dip) * i64::from(dpi) / i64::from(BASE_DPI)) as i32
}

pub fn hwnd(raw: isize) -> HWND {
    HWND(raw as *mut c_void)
}

/// PPP de la ventana (minimo 96).
pub fn window_dpi(raw: isize) -> u32 {
    // SAFETY: llamada sin punteros; con un HWND invalido devuelve 0.
    unsafe { GetDpiForWindow(hwnd(raw)) }.max(BASE_DPI)
}

/// Rectangulo en puntos logicos dentro del area cliente.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dip {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Dip {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    pub const fn right(self) -> i32 {
        self.x + self.w
    }

    pub const fn bottom(self) -> i32 {
        self.y + self.h
    }

    /// Pixeles para `dpi`; cada borde se escala por separado, de modo que un rectangulo contenido
    /// en el area cliente en DIP sigue contenido a cualquier escala.
    pub fn px(self, dpi: u32) -> RECT {
        RECT {
            left: scale(dpi, self.x),
            top: scale(dpi, self.y),
            right: scale(dpi, self.right()),
            bottom: scale(dpi, self.bottom()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FontKind {
    Body,
    Bold,
    Heading,
    Italic,
    Small,
    Mono,
    MonoLarge,
    Sas,
}

const FONT_KINDS: [FontKind; 8] = [
    FontKind::Body,
    FontKind::Bold,
    FontKind::Heading,
    FontKind::Italic,
    FontKind::Small,
    FontKind::Mono,
    FontKind::MonoLarge,
    FontKind::Sas,
];

fn face(name: &str) -> [u16; 32] {
    let mut face = [0u16; 32];
    for (slot, unit) in face.iter_mut().zip(name.encode_utf16().take(31)) {
        *slot = unit;
    }
    face
}

/// Variante de la fuente base del sistema para cada uso.
fn variant(base: &LOGFONTW, kind: FontKind, dpi: u32) -> LOGFONTW {
    let mut font = *base;
    match kind {
        FontKind::Body => {}
        FontKind::Bold => font.lfWeight = 700,
        FontKind::Heading => {
            font.lfHeight = font.lfHeight * 13 / 10;
            font.lfWeight = 700;
        }
        FontKind::Italic => font.lfItalic = 1,
        FontKind::Small => font.lfHeight = font.lfHeight * 85 / 100,
        FontKind::Mono => font.lfFaceName = face("Consolas"),
        FontKind::MonoLarge => {
            font.lfFaceName = face("Consolas");
            font.lfHeight = -scale(dpi, 24);
            font.lfWeight = 700;
        }
        FontKind::Sas => {
            font.lfFaceName = face("Consolas");
            font.lfHeight = -scale(dpi, 32);
            font.lfWeight = 700;
        }
    }
    font
}

/// Fuentes de una ventana: la de mensajes del sistema (NONCLIENTMETRICS a la escala del monitor) y
/// sus variantes; `DEFAULT_GUI_FONT` para la que no se pueda crear.
pub struct Fonts {
    fonts: [HFONT; 8],
    owned: [bool; 8],
}

impl Fonts {
    pub fn new(dpi: u32) -> Self {
        let mut metrics = NONCLIENTMETRICSW {
            cbSize: size_of::<NONCLIENTMETRICSW>() as u32,
            ..Default::default()
        };
        // SAFETY: estructura del tamano que declara `cbSize`; la API solo escribe en ella.
        let base = match unsafe {
            SystemParametersInfoForDpi(
                SPI_GETNONCLIENTMETRICS.0,
                metrics.cbSize,
                Some((&raw mut metrics).cast()),
                0,
                dpi,
            )
        } {
            Ok(()) => metrics.lfMessageFont,
            Err(_) => LOGFONTW {
                lfHeight: -scale(dpi, 12),
                lfWeight: 400,
                lfFaceName: face("Segoe UI"),
                ..Default::default()
            },
        };
        // SAFETY: objeto de stock; no se libera.
        let stock = HFONT(unsafe { GetStockObject(DEFAULT_GUI_FONT) }.0);
        let mut fonts = [stock; 8];
        let mut owned = [false; 8];
        for (i, kind) in FONT_KINDS.iter().enumerate() {
            let logfont = variant(&base, *kind, dpi);
            // SAFETY: LOGFONTW valido durante la llamada.
            let font = unsafe { CreateFontIndirectW(&logfont) };
            if !font.is_invalid() {
                fonts[i] = font;
                owned[i] = true;
            }
        }
        Self { fonts, owned }
    }

    pub fn get(&self, kind: FontKind) -> HFONT {
        let index = FONT_KINDS.iter().position(|k| *k == kind).unwrap_or(0);
        self.fonts[index]
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        for (font, owned) in self.fonts.iter().zip(self.owned) {
            if owned {
                // SAFETY: fuente creada por `Fonts::new`; ningun control la usa ya.
                let _ = unsafe { DeleteObject((*font).into()) };
            }
        }
    }
}

/// Texto dibujado por la ventana: una linea recortada con puntos suspensivos o un parrafo.
#[derive(Debug, Clone, PartialEq)]
pub struct TextItem {
    pub rect: Dip,
    pub text: String,
    pub font: FontKind,
    /// `None`: color de texto del sistema.
    pub color: Option<u32>,
    pub wrap: bool,
}

impl TextItem {
    pub fn line(rect: Dip, text: impl Into<String>, font: FontKind) -> Self {
        Self {
            rect,
            text: text.into(),
            font,
            color: None,
            wrap: false,
        }
    }

    pub fn paragraph(rect: Dip, text: impl Into<String>, font: FontKind) -> Self {
        Self {
            wrap: true,
            ..Self::line(rect, text, font)
        }
    }

    pub fn colored(mut self, color: u32) -> Self {
        self.color = Some(color);
        self
    }
}

/// Barra de progreso dibujada (fraccion 0..=1).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bar {
    pub rect: Dip,
    pub fraction: f32,
}

/// Control hijo (boton) colocado en DIP.
#[derive(Debug, Clone, Copy)]
pub struct Child {
    pub hwnd: isize,
    pub rect: Dip,
    pub font: FontKind,
}

/// Lo que pinta una ventana y sus controles hijos, a la escala de su monitor.
pub struct Surface {
    pub dpi: u32,
    fonts: Fonts,
    /// `None`: color de fondo de dialogo del sistema.
    pub background: Option<u32>,
    pub items: Vec<TextItem>,
    pub bar: Option<Bar>,
    pub children: Vec<Child>,
}

impl Surface {
    pub fn new(dpi: u32, background: Option<u32>) -> Self {
        Self {
            dpi,
            fonts: Fonts::new(dpi),
            background,
            items: Vec::new(),
            bar: None,
            children: Vec::new(),
        }
    }

    /// Cambia de escala y devuelve las fuentes anteriores, que se liberan despues de aplicar las
    /// nuevas a los controles.
    pub fn rescale(&mut self, dpi: u32) -> Fonts {
        self.dpi = dpi;
        std::mem::replace(&mut self.fonts, Fonts::new(dpi))
    }

    /// Posicion en pixeles y fuente de cada control hijo.
    pub fn placements(&self) -> Vec<(isize, RECT, HFONT)> {
        self.children
            .iter()
            .map(|c| (c.hwnd, c.rect.px(self.dpi), self.fonts.get(c.font)))
            .collect()
    }

    fn draw(&self, window: HWND, dc: HDC) {
        // SAFETY: DC de BeginPaint de `window`; pinceles y fuentes validos durante el dibujo; las
        // cadenas se pasan con su longitud.
        unsafe {
            let mut client = RECT::default();
            let _ = GetClientRect(window, &mut client);
            match self.background {
                Some(color) => {
                    let brush = CreateSolidBrush(COLORREF(color));
                    FillRect(dc, &client, brush);
                    let _ = DeleteObject(brush.into());
                }
                None => {
                    FillRect(dc, &client, GetSysColorBrush(COLOR_BTNFACE));
                }
            }
            SetBkMode(dc, TRANSPARENT);
            let original = SelectObject(dc, self.fonts.get(FontKind::Body).into());
            for item in &self.items {
                SelectObject(dc, self.fonts.get(item.font).into());
                let color = item.color.unwrap_or_else(|| GetSysColor(COLOR_WINDOWTEXT));
                SetTextColor(dc, COLORREF(color));
                let mut text: Vec<u16> = item.text.encode_utf16().collect();
                let mut rect = item.rect.px(self.dpi);
                let format = if item.wrap {
                    DT_WORDBREAK | DT_EDITCONTROL | DT_END_ELLIPSIS
                } else {
                    DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS
                };
                DrawTextW(dc, &mut text, &mut rect, format | DT_NOPREFIX);
            }
            if let Some(bar) = self.bar {
                let outer = bar.rect.px(self.dpi);
                FrameRect(dc, &outer, GetSysColorBrush(COLOR_BTNSHADOW));
                let inner_width = (outer.right - outer.left - 2).max(0);
                let filled = (inner_width as f32 * bar.fraction.clamp(0.0, 1.0)).round() as i32;
                let fill = RECT {
                    left: outer.left + 1,
                    top: outer.top + 1,
                    right: outer.left + 1 + filled,
                    bottom: outer.bottom - 1,
                };
                FillRect(dc, &fill, GetSysColorBrush(COLOR_HIGHLIGHT));
            }
            SelectObject(dc, original);
        }
    }
}

/// Coloca los controles hijos y les asigna su fuente.
pub fn place_children(placements: &[(isize, RECT, HFONT)]) {
    for (child, r, font) in placements {
        // SAFETY: controles de este hilo (un HWND ya destruido solo devuelve error); la fuente vive
        // en la `Surface` de la ventana.
        unsafe {
            let _ = SetWindowPos(
                hwnd(*child),
                None,
                r.left,
                r.top,
                r.right - r.left,
                r.bottom - r.top,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
            SendMessageW(
                hwnd(*child),
                WM_SETFONT,
                Some(WPARAM(font.0 as usize)),
                Some(LPARAM(1)),
            );
        }
    }
}

/// Celda del hilo con la `Surface` de una ventana.
pub type SurfaceCell = LocalKey<RefCell<Option<Surface>>>;

/// Atiende WM_PAINT con la `Surface` de la ventana. Devuelve `true` si se pinto su contenido.
/// El prestamo es breve y nunca coincide con otra llamada Win32 que despache mensajes.
pub fn paint_window(cell: &'static SurfaceCell, window: HWND) -> bool {
    let mut ps = PAINTSTRUCT::default();
    // SAFETY: WM_PAINT de `window` en su hilo; BeginPaint/EndPaint emparejados.
    let dc = unsafe { BeginPaint(window, &mut ps) };
    let painted = cell
        .with(|surface| {
            let surface = surface.try_borrow().ok()?;
            surface.as_ref()?.draw(window, dc);
            Some(())
        })
        .is_some();
    if !painted {
        // SAFETY: DC de BeginPaint; pincel del sistema.
        unsafe { FillRect(dc, &ps.rcPaint, GetSysColorBrush(COLOR_BTNFACE)) };
    }
    // SAFETY: cierra el BeginPaint anterior.
    let _ = unsafe { EndPaint(window, &ps) };
    painted
}

/// WM_DPICHANGED: fuentes a la nueva escala, ventana en el rectangulo sugerido y controles
/// recolocados.
pub fn on_dpi_changed(cell: &'static SurfaceCell, window: HWND, wparam: WPARAM, lparam: LPARAM) {
    let dpi = u32::from(hiword(wparam.0)).max(BASE_DPI);
    let rescaled = cell.with(|surface| {
        let mut surface = surface.try_borrow_mut().ok()?;
        let surface = surface.as_mut()?;
        let old = surface.rescale(dpi);
        Some((old, surface.placements()))
    });
    // SAFETY: con WM_DPICHANGED, `lparam` apunta al RECT sugerido por el sistema.
    let r = unsafe { *(lparam.0 as *const RECT) };
    // SAFETY: ventana viva de este hilo.
    unsafe {
        let _ = SetWindowPos(
            window,
            None,
            r.left,
            r.top,
            r.right - r.left,
            r.bottom - r.top,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
    if let Some((old, placements)) = rescaled {
        place_children(&placements);
        drop(old);
    }
    invalidate(window);
}

pub fn invalidate(window: HWND) {
    // SAFETY: llamada sin punteros de entrada; con un HWND invalido solo devuelve error.
    let _ = unsafe { InvalidateRect(Some(window), None, false) };
}

pub fn module_instance() -> HINSTANCE {
    // SAFETY: modulo del propio ejecutable.
    unsafe { GetModuleHandleW(None) }
        .map(Into::into)
        .unwrap_or_default()
}

/// Registra una clase de ventana (si ya existe, la reutiliza).
pub fn register_class(name: &str, proc: WNDPROC, icon: HICON) -> Result<(), String> {
    let class = wide(name);
    let window_class = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: proc,
        hInstance: module_instance(),
        hIcon: icon,
        // SAFETY: cursor del sistema.
        hCursor: unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default(),
        lpszClassName: PCWSTR(class.as_ptr()),
        ..Default::default()
    };
    // SAFETY: estructura valida; el nombre vive durante la llamada (el sistema lo copia).
    if unsafe { RegisterClassExW(&window_class) } == 0 {
        // SAFETY: sin argumentos.
        let error = unsafe { GetLastError() };
        if error != ERROR_CLASS_ALREADY_EXISTS {
            return Err(format!("RegisterClassExW fallo (Win32={})", error.0));
        }
    }
    Ok(())
}

/// Crea un boton (sin estilo por defecto ni mnemonicos) hijo de `parent`. `WS_TABSTOP` solo tiene
/// efecto en ventanas que usan el gestor de dialogos (la principal del host).
pub fn create_button(parent: HWND, id: u16, text: &str, enabled: bool) -> Result<isize, String> {
    let label = wide(text);
    let mut style = WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON as u32;
    if !enabled {
        style |= WS_DISABLED.0;
    }
    // SAFETY: cadenas anchas terminadas en NUL que viven durante la llamada; `parent` es una
    // ventana viva de este hilo.
    let button = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            windows::core::w!("BUTTON"),
            PCWSTR(label.as_ptr()),
            WINDOW_STYLE(style),
            0,
            0,
            0,
            0,
            Some(parent),
            Some(HMENU(std::ptr::without_provenance_mut(usize::from(id)))),
            Some(module_instance()),
            None,
        )
    }
    .map_err(|e| format!("CreateWindowExW (boton {id}) fallo: {e}"))?;
    Ok(button.0 as isize)
}

/// `None` si la consulta del numero de registros funciono (devuelve -1 con
/// ERROR_INSUFFICIENT_BUFFER, que no indica que queden registros); `Some(error)` si fallo.
fn count_query_failed(result: u32, error: impl FnOnce() -> u32) -> Option<u32> {
    if result != u32::MAX {
        return None;
    }
    let error = error();
    (error != ERROR_INSUFFICIENT_BUFFER.0).then_some(error)
}

/// Quita los registros de entrada sin procesar (raton y teclado) que pudo dejar la ventana de winit
/// de un intento fallido y comprueba despues que no quede ninguno.
pub fn remove_raw_input() -> Result<(), String> {
    let size = size_of::<RAWINPUTDEVICE>() as u32;
    for usage in RAW_USAGES {
        let remove = RAWINPUTDEVICE {
            usUsagePage: RAW_PAGE_GENERIC,
            usUsage: usage,
            dwFlags: RIDEV_REMOVE,
            hwndTarget: HWND::default(),
        };
        // SAFETY: un elemento valido con su tamano; RIDEV_REMOVE exige destino nulo. El resultado
        // lo decide la consulta posterior (quitar algo no registrado puede fallar sin importar).
        let _ = unsafe { RegisterRawInputDevices(&[remove], size) };
    }
    let mut count = 0u32;
    // SAFETY: sin bufer la API solo escribe el numero de registros en `count`.
    let first = unsafe { GetRegisteredRawInputDevices(None, &mut count, size) };
    // SAFETY: sin argumentos; solo se consulta si la llamada anterior devolvio -1.
    if let Some(error) = count_query_failed(first, || unsafe { GetLastError() }.0) {
        return Err(format!(
            "GetRegisteredRawInputDevices fallo (Win32={error})"
        ));
    }
    if count == 0 {
        return Ok(());
    }
    let mut devices = vec![RAWINPUTDEVICE::default(); count as usize];
    let mut capacity = count;
    // SAFETY: bufer de `capacity` elementos del tamano declarado.
    let written =
        unsafe { GetRegisteredRawInputDevices(Some(devices.as_mut_ptr()), &mut capacity, size) };
    if written == u32::MAX {
        // SAFETY: sin argumentos.
        let error = unsafe { GetLastError() }.0;
        return Err(format!(
            "GetRegisteredRawInputDevices fallo (Win32={error})"
        ));
    }
    devices.truncate(written as usize);
    let left = devices
        .iter()
        .filter(|d| d.usUsagePage == RAW_PAGE_GENERIC && RAW_USAGES.contains(&d.usUsage))
        .count();
    if left > 0 {
        return Err(format!(
            "quedan {left} registros de entrada sin procesar de la ventana anterior"
        ));
    }
    Ok(())
}

// --- Banner -----------------------------------------------------------------------------------

/// Eventos del banner acumulados desde la ultima lectura.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BannerEvents {
    pub button_clicked: bool,
    pub close_requested: bool,
    pub minimize_requested: bool,
}

impl BannerEvents {
    fn record(&mut self, msg: BannerMsg) {
        match msg {
            BannerMsg::Button => self.button_clicked = true,
            BannerMsg::Close => self.close_requested = true,
            BannerMsg::Minimize => self.minimize_requested = true,
        }
    }
}

/// Mensaje del banner que se traduce en un evento.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerMsg {
    Button,
    Close,
    Minimize,
}

/// Traduce un mensaje Win32 del banner: clic del boton, WM_CLOSE/SC_CLOSE o SC_MINIMIZE.
pub fn banner_message(msg: u32, wparam: usize, lparam: isize) -> Option<BannerMsg> {
    match msg {
        WM_CLOSE => Some(BannerMsg::Close),
        WM_SYSCOMMAND => match (wparam & 0xFFF0) as u32 {
            SC_CLOSE => Some(BannerMsg::Close),
            SC_MINIMIZE => Some(BannerMsg::Minimize),
            _ => None,
        },
        WM_COMMAND
            if lparam != 0
                && loword(wparam) == BANNER_BUTTON_ID
                && u32::from(hiword(wparam)) == BN_CLICKED =>
        {
            Some(BannerMsg::Button)
        }
        _ => None,
    }
}

/// Estado de la ventana del banner visto por el sistema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BannerState {
    pub exists: bool,
    pub visible: bool,
    pub iconic: bool,
}

/// Rectangulos del banner en DIP (tamano `BANNER_SIZE_POINTS`): el boton anclado a la derecha y el
/// texto principal recortado al ancho restante, de modo que ningun nombre lo desplaza.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BannerRects {
    pub primary: Dip,
    pub clock: Dip,
    pub button: Dip,
    pub hotkey: Dip,
}

pub const BANNER_DIP: (i32, i32) = (BANNER_SIZE_POINTS.0 as i32, BANNER_SIZE_POINTS.1 as i32);

pub const fn banner_rects() -> BannerRects {
    let margin = 8;
    let (width, _) = BANNER_DIP;
    let button = Dip::new(width - margin - 176, margin, 176, 28);
    let clock = Dip::new(button.x - 8 - 76, margin, 76, 28);
    BannerRects {
        primary: Dip::new(margin, margin, clock.x - 8 - margin, 28),
        clock,
        button,
        hotkey: Dip::new(margin, 40, width - 2 * margin, 18),
    }
}

/// Texto de la linea del atajo, igual que en la interfaz egui.
pub fn hotkey_line(hotkey: &str) -> String {
    format!("Atajo global para revocar: {hotkey}")
}

/// Elementos del banner: texto principal, reloj (si lo hay) y linea del atajo, en blanco.
pub fn banner_items(primary: &str, clock: Option<&str>, hotkey: &str) -> Vec<TextItem> {
    let rects = banner_rects();
    let mut items = vec![TextItem::line(rects.primary, primary, FontKind::Bold).colored(WHITE)];
    if let Some(clock) = clock {
        items.push(TextItem::line(rects.clock, clock, FontKind::Mono).colored(WHITE));
    }
    items.push(TextItem::line(rects.hotkey, hotkey_line(hotkey), FontKind::Small).colored(WHITE));
    items
}

thread_local! {
    static BANNER_SURFACE: RefCell<Option<Surface>> = const { RefCell::new(None) };
    static BANNER_EVENTS: Cell<BannerEvents> = const {
        Cell::new(BannerEvents {
            button_clicked: false,
            close_requested: false,
            minimize_requested: false,
        })
    };
    static BANNER_PAINTS: Cell<u32> = const { Cell::new(0) };
    static BANNER_WAKE: RefCell<Option<Wake>> = const { RefCell::new(None) };
    static BANNER_PANIC: RefCell<Option<Box<dyn Any + Send>>> = const { RefCell::new(None) };
}

/// Ventana del banner: sin decoraciones, siempre encima, sin barra de tareas, centrada arriba del
/// monitor principal. Se destruye al soltarla. Una sola por hilo.
pub struct NativeBanner {
    hwnd: isize,
}

impl NativeBanner {
    /// Crea y muestra (sin activarlo) el banner. `wake` se llama tras cada evento.
    pub fn create(title: &str, wake: Wake) -> Result<Self, String> {
        register_class(BANNER_CLASS, Some(banner_wndproc), HICON::default())?;
        let class = wide(BANNER_CLASS);
        let title = wide(title);
        // SAFETY: cadenas anchas terminadas en NUL que viven durante la llamada; clase registrada.
        let window = unsafe {
            CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
                PCWSTR(class.as_ptr()),
                PCWSTR(title.as_ptr()),
                WS_POPUP | WS_CLIPCHILDREN,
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
        .map_err(|e| format!("CreateWindowExW (banner) fallo: {e}"))?;
        let raw = window.0 as isize;
        // En (0, 0) la ventana esta en el monitor principal: su escala es la de ese monitor.
        let dpi = window_dpi(raw);
        let button = match create_button(window, BANNER_BUTTON_ID, REVOKE_BUTTON_TEXT, true) {
            Ok(button) => button,
            Err(e) => {
                // SAFETY: ventana recien creada en este hilo.
                let _ = unsafe { DestroyWindow(window) };
                return Err(e);
            }
        };
        let mut surface = Surface::new(dpi, Some(BANNER_RED));
        surface.children.push(Child {
            hwnd: button,
            rect: banner_rects().button,
            font: FontKind::Bold,
        });
        let placements = surface.placements();
        BANNER_SURFACE.with(|cell| *cell.borrow_mut() = Some(surface));
        BANNER_WAKE.with(|cell| *cell.borrow_mut() = Some(wake));
        BANNER_EVENTS.set(BannerEvents::default());
        BANNER_PAINTS.set(0);
        place_children(&placements);
        let (width, height) = (scale(dpi, BANNER_DIP.0), scale(dpi, BANNER_DIP.1));
        let (x, y) = banner_origin_px(win::primary_screen_width(), width);
        // SAFETY: ventana viva de este hilo.
        unsafe {
            let _ = SetWindowPos(
                window,
                Some(HWND_TOPMOST),
                x,
                y,
                width,
                height,
                SWP_NOACTIVATE,
            );
            let _ = ShowWindow(window, SW_SHOWNOACTIVATE);
        }
        Ok(Self { hwnd: raw })
    }

    /// Ventana del banner (el agente de sesion, que no tiene otra ventana, puede programar sobre
    /// ella su temporizador o su despertar).
    #[allow(dead_code)]
    pub fn hwnd(&self) -> isize {
        self.hwnd
    }

    /// Actualiza los textos; solo repinta si cambiaron.
    pub fn set_content(&self, primary: &str, clock: Option<&str>, hotkey: &str) {
        let items = banner_items(primary, clock, hotkey);
        let changed = BANNER_SURFACE.with(|cell| {
            let mut surface = cell.try_borrow_mut().ok()?;
            let surface = surface.as_mut()?;
            if surface.items == items {
                return Some(false);
            }
            surface.items = items;
            Some(true)
        });
        if changed == Some(true) {
            invalidate(hwnd(self.hwnd));
        }
    }

    /// Devuelve y limpia los eventos acumulados del banner del hilo.
    pub fn take_events() -> BannerEvents {
        BANNER_EVENTS.replace(BannerEvents::default())
    }

    /// Veces que el banner se pinto con su contenido.
    pub fn paints(&self) -> u32 {
        BANNER_PAINTS.get()
    }

    pub fn state(&self) -> BannerState {
        let window = hwnd(self.hwnd);
        // SAFETY: consultas sin punteros; con un HWND invalido devuelven FALSE.
        unsafe {
            BannerState {
                exists: IsWindow(Some(window)).as_bool(),
                visible: IsWindowVisible(window).as_bool(),
                iconic: IsIconic(window).as_bool(),
            }
        }
    }

    /// Rectangulo protegido con la posicion actual de la ventana.
    pub fn rect(&self) -> Option<ProtectedRect> {
        let (left, top, right, bottom) = win::window_rect(self.hwnd)?;
        Some(protected(left, top, right, bottom))
    }

    /// Recentra el banner arriba del monitor principal, lo reafirma encima de todo y devuelve su
    /// rectangulo protegido.
    pub fn raise(&self) -> Option<ProtectedRect> {
        let (left, top, right, bottom) = win::window_rect(self.hwnd)?;
        let (width, height) = (right - left, bottom - top);
        let (x, y) = banner_origin_px(win::primary_screen_width(), width);
        win::place_topmost(self.hwnd, Some((x, y)));
        Some(protected(x, y, x + width, y + height))
    }

    /// Panico ocurrido en el procedimiento del banner (se relanza al salir del bucle).
    pub fn take_panic() -> Option<Box<dyn Any + Send>> {
        BANNER_PANIC.with(|slot| slot.borrow_mut().take())
    }
}

impl Drop for NativeBanner {
    fn drop(&mut self) {
        // SAFETY: ventana de este hilo; si ya no existe, el error se ignora.
        let _ = unsafe { DestroyWindow(hwnd(self.hwnd)) };
        BANNER_SURFACE.with(|cell| cell.borrow_mut().take());
        BANNER_WAKE.with(|cell| cell.borrow_mut().take());
        BANNER_EVENTS.set(BannerEvents::default());
    }
}

fn protected(left: i32, top: i32, right: i32, bottom: i32) -> ProtectedRect {
    ProtectedRect {
        left,
        top,
        right,
        bottom,
        safety_margin_px: BANNER_SAFETY_MARGIN_PX,
    }
}

unsafe extern "system" fn banner_wndproc(
    window: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let call = std::panic::AssertUnwindSafe(|| banner_dispatch(window, msg, wparam, lparam));
    match std::panic::catch_unwind(call) {
        Ok(result) => result,
        Err(payload) => {
            BANNER_PANIC.with(|slot| {
                let mut slot = slot.borrow_mut();
                if slot.is_none() {
                    *slot = Some(payload);
                }
            });
            // SAFETY: sin argumentos de puntero; termina el bucle de este hilo.
            unsafe { PostQuitMessage(1) };
            LRESULT(0)
        }
    }
}

fn banner_dispatch(window: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // Cierre, minimizado y boton: solo banderas, sin prestamos y sin `DefWindowProcW`.
    if let Some(event) = banner_message(msg, wparam.0, lparam.0) {
        let mut events = BANNER_EVENTS.get();
        events.record(event);
        BANNER_EVENTS.set(events);
        let wake = BANNER_WAKE.with(|cell| cell.try_borrow().ok().and_then(|w| w.clone()));
        if let Some(wake) = wake {
            wake();
        }
        return LRESULT(0);
    }
    match msg {
        WM_PAINT => {
            if paint_window(&BANNER_SURFACE, window) {
                BANNER_PAINTS.set(BANNER_PAINTS.get().saturating_add(1));
            }
            LRESULT(0)
        }
        WM_ERASEBKGND => LRESULT(1),
        WM_DPICHANGED => {
            on_dpi_changed(&BANNER_SURFACE, window, wparam, lparam);
            LRESULT(0)
        }
        // SAFETY: argumentos recibidos del sistema para esta ventana.
        _ => unsafe { DefWindowProcW(window, msg, wparam, lparam) },
    }
}

/// Ancho en pixeles de `text` con la fuente `kind` a `dpi` (medido con GDI, sin ventana).
#[cfg(test)]
pub fn text_width(dpi: u32, kind: FontKind, text: &str) -> i32 {
    use windows::Win32::Graphics::Gdi::{DT_CALCRECT, GetDC, ReleaseDC};
    let fonts = Fonts::new(dpi);
    let mut text: Vec<u16> = text.encode_utf16().collect();
    let mut rect = RECT::default();
    // SAFETY: DC de pantalla liberado al final; fuente valida durante la medicion.
    unsafe {
        let dc = GetDC(None);
        let original = SelectObject(dc, fonts.get(kind).into());
        DrawTextW(
            dc,
            &mut text,
            &mut rect,
            DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX,
        );
        SelectObject(dc, original);
        ReleaseDC(None, dc);
    }
    rect.right - rect.left
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::WindowsAndMessaging::{WM_KEYDOWN, WM_SIZE};

    const DPIS: [u32; 7] = [96, 120, 144, 168, 192, 240, 288];

    #[test]
    fn cerrar_y_minimizar_el_banner_son_eventos_y_nunca_otra_cosa() {
        assert_eq!(banner_message(WM_CLOSE, 0, 0), Some(BannerMsg::Close));
        assert_eq!(
            banner_message(WM_SYSCOMMAND, SC_CLOSE as usize, 0),
            Some(BannerMsg::Close)
        );
        // Los cuatro bits bajos de SC_* los usa el sistema: se ignoran.
        assert_eq!(
            banner_message(WM_SYSCOMMAND, SC_CLOSE as usize | 0x3, 0),
            Some(BannerMsg::Close)
        );
        assert_eq!(
            banner_message(WM_SYSCOMMAND, SC_MINIMIZE as usize, 0),
            Some(BannerMsg::Minimize)
        );
        assert_eq!(banner_message(WM_SYSCOMMAND, 0xF010, 0), None, "SC_MOVE");
        assert_eq!(banner_message(WM_SIZE, 1, 0), None);
        assert_eq!(banner_message(WM_KEYDOWN, 0x0D, 0), None);
    }

    #[test]
    fn solo_el_clic_del_boton_de_revocar_cuenta_como_boton() {
        let clicked = usize::from(BANNER_BUTTON_ID) | ((BN_CLICKED as usize) << 16);
        assert_eq!(
            banner_message(WM_COMMAND, clicked, 0x1234),
            Some(BannerMsg::Button)
        );
        // IDOK/IDCANCEL (sin control) u otro identificador: nada.
        assert_eq!(banner_message(WM_COMMAND, clicked, 0), None);
        assert_eq!(banner_message(WM_COMMAND, 1, 0x1234), None);
        assert_eq!(banner_message(WM_COMMAND, 2, 0), None);
    }

    #[test]
    fn los_eventos_se_acumulan_hasta_leerlos() {
        let mut events = BannerEvents::default();
        events.record(BannerMsg::Minimize);
        events.record(BannerMsg::Close);
        events.record(BannerMsg::Minimize);
        assert_eq!(
            events,
            BannerEvents {
                button_clicked: false,
                close_requested: true,
                minimize_requested: true,
            }
        );
    }

    #[test]
    fn los_eventos_del_hilo_no_se_pierden_y_se_leen_una_vez() {
        let _ = NativeBanner::take_events();
        let window = HWND::default();
        // Sin ventana ni estado: el procedimiento solo anota (como en un mensaje reentrante).
        banner_dispatch(window, WM_CLOSE, WPARAM(0), LPARAM(0));
        banner_dispatch(
            window,
            WM_SYSCOMMAND,
            WPARAM(SC_MINIMIZE as usize),
            LPARAM(0),
        );
        let events = NativeBanner::take_events();
        assert!(events.close_requested && events.minimize_requested);
        assert_eq!(NativeBanner::take_events(), BannerEvents::default());
    }

    #[test]
    fn boton_y_textos_dentro_del_banner_en_todas_las_escalas() {
        let r = banner_rects();
        let (w, h) = BANNER_DIP;
        for rect in [r.primary, r.clock, r.button, r.hotkey] {
            assert!(rect.x >= 0 && rect.y >= 0, "{rect:?}");
            assert!(rect.right() <= w && rect.bottom() <= h, "{rect:?}");
        }
        assert!(r.primary.right() <= r.clock.x && r.clock.right() <= r.button.x);
        for dpi in DPIS {
            let client = RECT {
                left: 0,
                top: 0,
                right: scale(dpi, w),
                bottom: scale(dpi, h),
            };
            let button = r.button.px(dpi);
            assert!(button.left >= 0 && button.top >= 0, "PPP {dpi}");
            assert!(
                button.right <= client.right && button.bottom <= client.bottom,
                "boton fuera del banner a {dpi} PPP: {button:?}"
            );
            assert!(button.right - button.left > scale(dpi, 100), "PPP {dpi}");
        }
    }

    #[test]
    fn el_texto_del_boton_cabe_en_el_boton_en_todas_las_escalas() {
        let r = banner_rects();
        for dpi in DPIS {
            let text = text_width(dpi, FontKind::Bold, REVOKE_BUTTON_TEXT);
            let button = r.button.px(dpi);
            assert!(
                text + scale(dpi, 8) <= button.right - button.left,
                "a {dpi} PPP el texto mide {text}"
            );
        }
    }

    #[test]
    fn el_nombre_no_mueve_el_boton_ni_desborda() {
        let r = banner_rects();
        let corto = banner_items("Controla: A", Some("00:01"), "Pausa");
        let largo = banner_items(
            &format!("Controla: {}", "W".repeat(64)),
            Some("100:59:59"),
            "Pausa / Ctrl+Alt+Fin",
        );
        for items in [&corto, &largo] {
            assert_eq!(items[0].rect, r.primary);
            assert!(!items[0].wrap, "el nombre se recorta en una linea");
            assert!(
                items
                    .iter()
                    .all(|i| i.rect.right() <= r.button.x || i.rect == r.hotkey)
            );
        }
        assert_eq!(
            largo[2].text,
            "Atajo global para revocar: Pausa / Ctrl+Alt+Fin"
        );
    }

    #[test]
    fn sin_reloj_el_banner_no_dibuja_hueco() {
        let items = banner_items(
            "Sesión desatendida - conectando con el servicio",
            None,
            "Pausa",
        );
        assert_eq!(items.len(), 2);
    }

    #[test]
    fn rojo_del_banner_y_escala() {
        assert_eq!(BANNER_RED, 0x0019_1996);
        assert_eq!(scale(96, 560), 560);
        assert_eq!(scale(144, 560), 840);
        assert_eq!(scale(288, 64), 192);
    }

    #[test]
    fn consulta_de_raw_input_con_bufer_nulo() {
        let sin_consultar = || -> u32 { panic!("no debe leer GetLastError") };
        assert_eq!(count_query_failed(0, sin_consultar), None);
        assert_eq!(count_query_failed(2, sin_consultar), None);
        assert_eq!(
            count_query_failed(u32::MAX, || ERROR_INSUFFICIENT_BUFFER.0),
            None
        );
        assert_eq!(count_query_failed(u32::MAX, || 87), Some(87));
    }
}
