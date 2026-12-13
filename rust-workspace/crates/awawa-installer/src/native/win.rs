//! Capa Win32 de la interfaz nativa: una ventana con controles estandar (BUTTON, EDIT, STATIC y
//! COMBOBOX de user32) que se muestran u ocultan segun la pantalla del [`Model`].
//!
//! FFI manual como `win32.rs` (solo user32, gdi32 y kernel32, ya importadas por el Setup). El estado
//! vive en un `RefCell` por hilo: el procedimiento de ventana lo toma con `try_borrow_mut`, de modo
//! que los mensajes reentrantes (los que provocan nuestras propias llamadas a Win32, como `EN_CHANGE`
//! al escribir un campo) nunca crean un `&mut` aliasado; esos se ignoran o van a `DefWindowProcW`.
//! Un panico dentro del procedimiento se guarda, cierra el bucle y se relanza al salir de [`run`].

use core::ffi::c_void;
use core::ptr::{null, null_mut};
use std::any::Any;
use std::cell::{Cell, RefCell};
use std::sync::mpsc::{Receiver, channel};

use awawa_diag::Stage;
use zeroize::Zeroizing;

use super::model::{DEV_WARNING, HostRelaySource, Job, Model, Screen};
use super::worker::{self, WorkerMsg};
use crate::app::{DIAG_NOTICE, TITLE};
use crate::real::RealSystem;

type Hwnd = *mut c_void;
type Handle = *mut c_void;
type WndProc = unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize;

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    wnd_proc: Option<WndProc>,
    cls_extra: i32,
    wnd_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu_name: *const u16,
    class_name: *const u16,
    icon_sm: Handle,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Msg {
    hwnd: Hwnd,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: Point,
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
#[derive(Default)]
struct ScrollInfo {
    cb_size: u32,
    mask: u32,
    min: i32,
    max: i32,
    page: u32,
    pos: i32,
    track_pos: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawInputDevice {
    usage_page: u16,
    usage: u16,
    flags: u32,
    target: Hwnd,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LogFontW {
    height: i32,
    width: i32,
    escapement: i32,
    orientation: i32,
    weight: i32,
    italic: u8,
    underline: u8,
    strike_out: u8,
    char_set: u8,
    out_precision: u8,
    clip_precision: u8,
    quality: u8,
    pitch_and_family: u8,
    face_name: [u16; 32],
}

#[repr(C)]
struct NonClientMetricsW {
    cb_size: u32,
    border_width: i32,
    scroll_width: i32,
    scroll_height: i32,
    caption_width: i32,
    caption_height: i32,
    caption_font: LogFontW,
    sm_caption_width: i32,
    sm_caption_height: i32,
    sm_caption_font: LogFontW,
    menu_width: i32,
    menu_height: i32,
    menu_font: LogFontW,
    status_font: LogFontW,
    message_font: LogFontW,
    padded_border_width: i32,
}

#[repr(C)]
struct MinMaxInfo {
    reserved: Point,
    max_size: Point,
    max_position: Point,
    min_track_size: Point,
    max_track_size: Point,
}

// Tamanos del SDK de Windows (x64).
const _: () = assert!(size_of::<WndClassExW>() == 80);
const _: () = assert!(size_of::<Msg>() == 48);
const _: () = assert!(size_of::<RawInputDevice>() == 16);
const _: () = assert!(size_of::<LogFontW>() == 92);
const _: () = assert!(size_of::<NonClientMetricsW>() == 504);
const _: () = assert!(size_of::<ScrollInfo>() == 28);

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassExW(class: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Hwnd,
        menu: Handle,
        instance: Handle,
        param: *mut c_void,
    ) -> Hwnd;
    fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn DestroyWindow(hwnd: Hwnd) -> i32;
    fn IsWindow(hwnd: Hwnd) -> i32;
    fn ShowWindow(hwnd: Hwnd, cmd: i32) -> i32;
    fn UpdateWindow(hwnd: Hwnd) -> i32;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn IsDialogMessageW(dialog: Hwnd, msg: *mut Msg) -> i32;
    fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn PostQuitMessage(code: i32);
    fn SendMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn SetWindowTextW(hwnd: Hwnd, text: *const u16) -> i32;
    fn GetWindowTextW(hwnd: Hwnd, buffer: *mut u16, max: i32) -> i32;
    fn GetWindowTextLengthW(hwnd: Hwnd) -> i32;
    fn SetWindowPos(
        hwnd: Hwnd,
        after: Hwnd,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        flags: u32,
    ) -> i32;
    fn EnableWindow(hwnd: Hwnd, enable: i32) -> i32;
    fn IsWindowEnabled(hwnd: Hwnd) -> i32;
    fn IsWindowVisible(hwnd: Hwnd) -> i32;
    fn GetClientRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    // `GetDpiForWindow`, `AdjustWindowRectExForDpi` y `SystemParametersInfoForDpi` exigen Windows 10
    // 1607 o Windows Server 2016 (minimo de la interfaz nativa; en sistemas anteriores la carga
    // diferida de user32 fallaria al llamarlas). No se resuelven dinamicamente.
    fn GetDpiForWindow(hwnd: Hwnd) -> u32;
    fn AdjustWindowRectExForDpi(
        rect: *mut Rect,
        style: u32,
        menu: i32,
        ex_style: u32,
        dpi: u32,
    ) -> i32;
    fn SystemParametersInfoForDpi(
        action: u32,
        param: u32,
        data: *mut c_void,
        win_ini: u32,
        dpi: u32,
    ) -> i32;
    fn LoadIconW(instance: Handle, name: *const u16) -> Handle;
    fn LoadCursorW(instance: Handle, name: *const u16) -> Handle;
    fn GetDC(hwnd: Hwnd) -> Handle;
    fn ReleaseDC(hwnd: Hwnd, dc: Handle) -> i32;
    fn DrawTextW(dc: Handle, text: *const u16, len: i32, rect: *mut Rect, format: u32) -> i32;
    fn SetScrollInfo(hwnd: Hwnd, bar: i32, info: *const ScrollInfo, redraw: i32) -> i32;
    fn GetScrollInfo(hwnd: Hwnd, bar: i32, info: *mut ScrollInfo) -> i32;
    fn GetSysColor(index: i32) -> u32;
    fn GetSysColorBrush(index: i32) -> Handle;
    fn SetFocus(hwnd: Hwnd) -> Hwnd;
    fn GetFocus() -> Hwnd;
    fn GetKeyState(key: i32) -> i16;
    fn GetNextDlgTabItem(dialog: Hwnd, control: Hwnd, previous: i32) -> Hwnd;
    fn RegisterRawInputDevices(devices: *const RawInputDevice, count: u32, size: u32) -> i32;
    fn GetRegisteredRawInputDevices(
        devices: *mut RawInputDevice,
        count: *mut u32,
        size: u32,
    ) -> u32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateFontIndirectW(font: *const LogFontW) -> Handle;
    fn DeleteObject(object: Handle) -> i32;
    fn SelectObject(dc: Handle, object: Handle) -> Handle;
    fn SetTextColor(dc: Handle, color: u32) -> u32;
    fn SetBkColor(dc: Handle, color: u32) -> u32;
    fn GetStockObject(index: i32) -> Handle;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetLastError() -> u32;
}

const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_ACTIVATE: u32 = 0x0006;
const WM_GETMINMAXINFO: u32 = 0x0024;
const WM_SETFONT: u32 = 0x0030;
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_CHAR: u32 = 0x0102;
const WM_COMMAND: u32 = 0x0111;
const WM_VSCROLL: u32 = 0x0115;
const WM_CTLCOLORSTATIC: u32 = 0x0138;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_DPICHANGED: u32 = 0x02E0;
/// Lineas o resultado del hilo de trabajo en el canal.
const WM_WORKER: u32 = 0x8000 + 1;

const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const WS_VSCROLL: u32 = 0x0020_0000;
const WS_GROUP: u32 = 0x0002_0000;
const WS_TABSTOP: u32 = 0x0001_0000;
const WS_EX_CLIENTEDGE: u32 = 0x0000_0200;
const CW_USEDEFAULT: i32 = i32::MIN;

const BS_PUSHBUTTON: u32 = 0x0;
const BS_CHECKBOX: u32 = 0x2;
const BS_RADIOBUTTON: u32 = 0x4;
const BS_MULTILINE: u32 = 0x2000;
const ES_MULTILINE: u32 = 0x4;
const ES_PASSWORD: u32 = 0x20;
const ES_AUTOVSCROLL: u32 = 0x40;
const ES_AUTOHSCROLL: u32 = 0x80;
const ES_READONLY: u32 = 0x800;
const SS_ETCHEDHORZ: u32 = 0x10;
const SS_NOPREFIX: u32 = 0x80;
const CBS_DROPDOWNLIST: u32 = 0x3;

const BN_CLICKED: u16 = 0;
const CBN_SELCHANGE: u16 = 1;
const EN_CHANGE: u16 = 0x0300;
const BM_SETCHECK: u32 = 0x00F1;
const CB_ADDSTRING: u32 = 0x0143;
const CB_GETCURSEL: u32 = 0x0147;
const CB_SETCURSEL: u32 = 0x014E;
const EM_SETSEL: u32 = 0x00B1;
const EM_SCROLLCARET: u32 = 0x00B7;
const EM_REPLACESEL: u32 = 0x00C2;
const EM_SETLIMITTEXT: u32 = 0x00C5;
const EM_EMPTYUNDOBUFFER: u32 = 0x00CD;

const SW_SHOW: i32 = 5;
const SWP_NOSIZE: u32 = 0x1;
const SWP_NOMOVE: u32 = 0x2;
const SWP_NOZORDER: u32 = 0x4;
const SWP_NOACTIVATE: u32 = 0x10;
const SWP_SHOWWINDOW: u32 = 0x40;
const SWP_HIDEWINDOW: u32 = 0x80;
const SB_VERT: i32 = 1;
const SIF_RANGE: u32 = 0x1;
const SIF_PAGE: u32 = 0x2;
const SIF_POS: u32 = 0x4;
const SIF_DISABLENOSCROLL: u32 = 0x8;
const SIF_TRACKPOS: u32 = 0x10;
const SB_LINEUP: u16 = 0;
const SB_LINEDOWN: u16 = 1;
const SB_PAGEUP: u16 = 2;
const SB_PAGEDOWN: u16 = 3;
const SB_THUMBPOSITION: u16 = 4;
const SB_THUMBTRACK: u16 = 5;
const SB_TOP: u16 = 6;
const SB_BOTTOM: u16 = 7;
const WA_INACTIVE: u16 = 0;
const VK_TAB: usize = 0x09;
const VK_SHIFT: i32 = 0x10;
const VK_ESCAPE: usize = 0x1B;

const DT_WORDBREAK: u32 = 0x10;
const DT_SINGLELINE: u32 = 0x20;
const DT_CALCRECT: u32 = 0x400;
const DT_NOPREFIX: u32 = 0x800;
const DT_EDITCONTROL: u32 = 0x2000;
const COLOR_WINDOWTEXT: i32 = 8;
const COLOR_BTNFACE: i32 = 15;
const SPI_GETNONCLIENTMETRICS: u32 = 0x29;
const DEFAULT_GUI_FONT: i32 = 17;
const FW_BOLD: i32 = 700;
const IDC_ARROW: usize = 32512;
/// Recurso 1 de tipo ICON (build.rs).
const ICON_RESOURCE: usize = 1;
const ERROR_CLASS_ALREADY_EXISTS: u32 = 1410;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const RIDEV_REMOVE: u32 = 0x1;
/// Usage page "Generic Desktop" con raton (2) y teclado (6): los que registra winit.
const RAW_PAGE_GENERIC: u16 = 1;
const RAW_USAGES: [u16; 2] = [2, 6];

/// Rojo y naranja de los avisos de la interfaz egui (COLORREF 0x00BBGGRR).
const RED: u32 = 0x0028_28C8;
const ORANGE: u32 = 0x0000_78C8;

/// Limite amplio del registro en pantalla (caracteres UTF-16).
const LOG_LIMIT: usize = 16 * 1024 * 1024;
const BASE_DPI: u32 = 96;
const GAP: i32 = 6;

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
    /// Ventana principal mientras el bucle de mensajes esta activo (nula antes y despues).
    static MAIN: Cell<Hwnd> = const { Cell::new(null_mut()) };
    /// Campos de contrasena, para vaciarlos sin tomar el estado (tambien en `WM_DESTROY`).
    static PASSWORD_EDITS: Cell<[Hwnd; 4]> = const { Cell::new([null_mut(); 4]) };
    /// Textos en color: (control, COLORREF).
    static COLORED: RefCell<Vec<(Hwnd, u32)>> = const { RefCell::new(Vec::new()) };
    static PANIC: RefCell<Option<Box<dyn Any + Send>>> = const { RefCell::new(None) };
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn loword(value: usize) -> u16 {
    (value & 0xFFFF) as u16
}

fn hiword(value: usize) -> u16 {
    ((value >> 16) & 0xFFFF) as u16
}

fn scale(dpi: u32, dip: i32) -> i32 {
    (i64::from(dip) * i64::from(dpi) / i64::from(BASE_DPI)) as i32
}

/// Controles de la ventana. El orden de declaracion es el de creacion y, por tanto, el de la
/// tecla Tab; el identificador de control es `ID_BASE + indice`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum C {
    LayoutError,
    DevWarning,
    SepWarning,
    RoleHeading,
    RoleHost,
    RoleHostHint,
    RoleOperator,
    RoleOperatorHint,
    SepRole,
    RoleMaintenance,
    DiagNotice,
    HostHeading,
    HostIntro,
    OpHeading,
    OpIntro,
    ExtRelayLabel,
    ExtRelayEdit,
    LocalLabel,
    IpsCombo,
    RelayHostEdit,
    PortLabel,
    OpRelayLabel,
    OpRelayEdit,
    RelayPwLabel,
    RelayPwEdit,
    RelayConfirmLabel,
    RelayConfirmEdit,
    HostAutostart,
    HostAdvanced,
    HostModeLabel,
    HostSrcExternal,
    HostSrcLocal,
    HostUnattended,
    PasswordLabel,
    PasswordEdit,
    ConfirmLabel,
    ConfirmEdit,
    HostExportRrs,
    RrsLabel,
    RrsEdit,
    OpAdvanced,
    ConnPathLabel,
    ConnPathEdit,
    OpLoadRrs,
    ImportedInfo,
    ManualKeyLabel,
    ManualKeyEdit,
    MaintHeading,
    MaintReconfigureText,
    MaintReconfigure,
    SepMaint,
    MaintUninstallText,
    MaintKeepData,
    JobHeading,
    RunningHint,
    FinishedBody,
    ResultError,
    Error,
    Back,
    Install,
    Uninstall,
    Detail,
    LogPath,
    Log,
    Launch,
    Home,
    Close,
}

const ALL: [C; 67] = [
    C::LayoutError,
    C::DevWarning,
    C::SepWarning,
    C::RoleHeading,
    C::RoleHost,
    C::RoleHostHint,
    C::RoleOperator,
    C::RoleOperatorHint,
    C::SepRole,
    C::RoleMaintenance,
    C::DiagNotice,
    C::HostHeading,
    C::HostIntro,
    C::OpHeading,
    C::OpIntro,
    C::ExtRelayLabel,
    C::ExtRelayEdit,
    C::LocalLabel,
    C::IpsCombo,
    C::RelayHostEdit,
    C::PortLabel,
    C::OpRelayLabel,
    C::OpRelayEdit,
    C::RelayPwLabel,
    C::RelayPwEdit,
    C::RelayConfirmLabel,
    C::RelayConfirmEdit,
    C::HostAutostart,
    C::HostAdvanced,
    C::HostModeLabel,
    C::HostSrcExternal,
    C::HostSrcLocal,
    C::HostUnattended,
    C::PasswordLabel,
    C::PasswordEdit,
    C::ConfirmLabel,
    C::ConfirmEdit,
    C::HostExportRrs,
    C::RrsLabel,
    C::RrsEdit,
    C::OpAdvanced,
    C::ConnPathLabel,
    C::ConnPathEdit,
    C::OpLoadRrs,
    C::ImportedInfo,
    C::ManualKeyLabel,
    C::ManualKeyEdit,
    C::MaintHeading,
    C::MaintReconfigureText,
    C::MaintReconfigure,
    C::SepMaint,
    C::MaintUninstallText,
    C::MaintKeepData,
    C::JobHeading,
    C::RunningHint,
    C::FinishedBody,
    C::ResultError,
    C::Error,
    C::Back,
    C::Install,
    C::Uninstall,
    C::Detail,
    C::LogPath,
    C::Log,
    C::Launch,
    C::Home,
    C::Close,
];

const ID_BASE: u16 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Label,
    Heading,
    Separator,
    Button,
    Check,
    Radio,
    Edit,
    Password,
    Combo,
    Log,
}

impl C {
    fn index(self) -> usize {
        self as usize
    }

    fn from_id(id: u16) -> Option<Self> {
        ALL.get(usize::from(id.checked_sub(ID_BASE)?)).copied()
    }

    /// Tipo de control y texto fijo (los mismos textos que la interfaz egui).
    fn spec(self) -> (Kind, &'static str) {
        use Kind::*;
        match self {
            C::LayoutError => (Label, ""),
            C::DevWarning => (Label, DEV_WARNING),
            C::SepWarning | C::SepRole | C::SepMaint => (Separator, ""),
            C::RoleHeading => (Heading, "Que desea hacer en este equipo?"),
            C::RoleHost => (Button, "Recibir soporte (Host)"),
            C::RoleHostHint => (
                Label,
                "Para que un tecnico pueda ayudarte. Solo compartiras un ID y una contrasena temporal.",
            ),
            C::RoleOperator => (Button, "Dar soporte (Agente de soporte)"),
            C::RoleOperatorHint => (
                Label,
                "Para conectarte al equipo de un usuario usando su ID y contrasena temporal.",
            ),
            C::RoleMaintenance => (Button, "Mantenimiento (reconfigurar o desinstalar)"),
            C::DiagNotice => (Label, DIAG_NOTICE),
            C::HostHeading => (Heading, "Recibir soporte (Host)"),
            C::HostIntro => (
                Label,
                "Instala Awawa en este equipo para recibir asistencia remota con aprobacion local.",
            ),
            C::OpHeading => (Heading, "Dar soporte (Agente de soporte)"),
            C::OpIntro => (
                Label,
                "Instala la consola para conectarte a equipos asistidos usando su ID y contrasena.",
            ),
            C::ExtRelayLabel | C::OpRelayLabel => {
                (Label, "Direccion del relay (IP o nombre[:puerto]):")
            }
            C::LocalLabel => (
                Label,
                "Direccion de este equipo para el otro equipo (IPv4 o nombre):",
            ),
            C::IpsCombo => (Combo, ""),
            C::RelayHostEdit
            | C::ExtRelayEdit
            | C::OpRelayEdit
            | C::RrsEdit
            | C::ConnPathEdit
            | C::ManualKeyEdit => (Edit, ""),
            C::PortLabel => (Label, ":4433"),
            C::RelayPwLabel => (Label, "Contrasena del relay (12-128):"),
            C::RelayConfirmLabel => (Label, "Confirmar contrasena del relay:"),
            C::RelayPwEdit | C::RelayConfirmEdit | C::PasswordEdit | C::ConfirmEdit => {
                (Password, "")
            }
            C::HostAutostart => (Check, "Abrir Awawa al iniciar sesion"),
            C::HostAdvanced | C::OpAdvanced => (Check, "Opciones avanzadas"),
            C::HostModeLabel => (Label, "Modo de conexion:"),
            C::HostSrcExternal => (Radio, "Relay externo (direccion y contrasena compartida)"),
            C::HostSrcLocal => (Radio, "Relay en este equipo (solo red local)"),
            C::HostUnattended => (
                Check,
                "Acceso desatendido (servicio de Windows con contrasena persistente)",
            ),
            C::PasswordLabel => (Label, "Contrasena (12-128):"),
            C::ConfirmLabel => (Label, "Confirmar:"),
            C::HostExportRrs => (Check, "Exportar archivo de conexion (.rrs)"),
            C::RrsLabel => (Label, "Archivo de conexion (.rrs) a generar:"),
            C::ConnPathLabel => (Label, "Importar archivo de conexion (.rrs) opcional:"),
            C::OpLoadRrs => (Button, "Cargar .rrs"),
            C::ImportedInfo => (Label, ""),
            C::ManualKeyLabel => (
                Label,
                "Clave publica del host opcional (solo desatendido v1, 32 bytes):",
            ),
            C::MaintHeading => (Heading, "Mantenimiento"),
            C::MaintReconfigureText => (
                Label,
                "Reconfigurar: vuelva a elegir un rol o servidor; la instalacion existente se actualiza.",
            ),
            C::MaintReconfigure => (Button, "Reconfigurar"),
            C::MaintUninstallText => (
                Label,
                "Desinstalar: quita accesos directos, la tarea del relay, el servicio, la regla de firewall y los archivos de Program Files.",
            ),
            C::MaintKeepData => (
                Check,
                "Conservar %ProgramData%\\Awawa y Awawa-Relay (verificador, identidad y clave del relay)",
            ),
            C::JobHeading => (Heading, ""),
            C::RunningHint => (Label, "No cierre esta ventana."),
            C::FinishedBody | C::ResultError | C::Error | C::LogPath => (Label, ""),
            C::Back => (Button, "Atras"),
            C::Install => (Button, "Instalar"),
            C::Uninstall => (Button, "Desinstalar"),
            C::Detail => (Check, "Ver detalle tecnico"),
            C::Log => (Log, ""),
            C::Launch => (Button, "Abrir ahora"),
            C::Home => (Button, "Volver al inicio"),
            C::Close => (Button, "Cerrar"),
        }
    }

    fn kind(self) -> Kind {
        self.spec().0
    }

    fn color(self) -> Option<u32> {
        match self {
            C::LayoutError | C::Error | C::ResultError => Some(RED),
            C::DevWarning => Some(ORANGE),
            _ => None,
        }
    }
}

/// Clase, estilo y estilo extendido de cada tipo de control.
fn class_style(kind: Kind) -> (&'static str, u32, u32) {
    const FOCUS: u32 = WS_TABSTOP;
    match kind {
        Kind::Label | Kind::Heading => ("STATIC", SS_NOPREFIX, 0),
        Kind::Separator => ("STATIC", SS_ETCHEDHORZ, 0),
        Kind::Button => ("BUTTON", BS_PUSHBUTTON | FOCUS, 0),
        Kind::Check => ("BUTTON", BS_CHECKBOX | BS_MULTILINE | FOCUS, 0),
        Kind::Radio => ("BUTTON", BS_RADIOBUTTON | BS_MULTILINE | FOCUS, 0),
        Kind::Edit => ("EDIT", ES_AUTOHSCROLL | FOCUS, WS_EX_CLIENTEDGE),
        Kind::Password => (
            "EDIT",
            ES_AUTOHSCROLL | ES_PASSWORD | FOCUS,
            WS_EX_CLIENTEDGE,
        ),
        Kind::Combo => ("COMBOBOX", CBS_DROPDOWNLIST | WS_VSCROLL | FOCUS, 0),
        // Solo lectura y sin parada de Tab; el bucle de mensajes trata Tab y Esc dirigidos a el
        // (`log_key`).
        Kind::Log => (
            "EDIT",
            ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
            WS_EX_CLIENTEDGE,
        ),
    }
}

/// Estilo de creacion de un control: `WS_GROUP` en todos salvo los radios que siguen al primero de
/// su grupo, de modo que cada grupo de radios va del primero al control siguiente y las flechas
/// mueven la seleccion dentro del grupo (al recibir el foco por teclado, un radio sin marcar
/// notifica `BN_CLICKED`).
fn creation_style(c: C) -> (&'static str, u32, u32) {
    let (class, style, ex_style) = class_style(c.kind());
    let follower = matches!(c, C::HostSrcLocal);
    let group = if follower { 0 } else { WS_GROUP };
    (class, style | group, ex_style)
}

/// Que hacer con un mensaje de teclado dirigido al registro (EDIT multilinea de solo lectura):
/// el control pide todas las teclas, de modo que `IsDialogMessageW` no las trata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogKey {
    /// Procesamiento normal.
    Normal,
    /// Se descarta: Esc (el EDIT multilinea enviaria WM_CLOSE a la ventana) y el resto de Tab.
    Discard,
    /// Tab: el foco pasa al control siguiente (o al anterior con Mayus).
    NextTab { previous: bool },
}

fn log_key(message: u32, key: usize, shift: bool) -> LogKey {
    match (message, key) {
        (WM_KEYDOWN, VK_TAB) => LogKey::NextTab { previous: shift },
        (WM_KEYDOWN | WM_KEYUP | WM_CHAR, VK_ESCAPE | VK_TAB) => LogKey::Discard,
        _ => LogKey::Normal,
    }
}

/// La primera consulta (bufer nulo) solo falla de verdad si el error no es de bufer insuficiente.
fn count_query_failed(result: u32, error: impl FnOnce() -> u32) -> Option<u32> {
    if result != u32::MAX {
        return None;
    }
    let error = error();
    (error != ERROR_INSUFFICIENT_BUFFER).then_some(error)
}

/// Fuentes del sistema (NONCLIENTMETRICS a la escala del monitor); `DEFAULT_GUI_FONT` si fallan.
struct Fonts {
    body: Handle,
    heading: Handle,
    owned: bool,
}

impl Fonts {
    fn new(dpi: u32) -> Self {
        // SAFETY: estructura del tamano que declara `cb_size`; la API solo escribe en ella.
        unsafe {
            let mut metrics: NonClientMetricsW = core::mem::zeroed();
            metrics.cb_size = size_of::<NonClientMetricsW>() as u32;
            if SystemParametersInfoForDpi(
                SPI_GETNONCLIENTMETRICS,
                metrics.cb_size,
                (&raw mut metrics).cast(),
                0,
                dpi,
            ) != 0
            {
                let body = CreateFontIndirectW(&metrics.message_font);
                let mut heading_font = metrics.message_font;
                heading_font.height = heading_font.height * 13 / 10;
                heading_font.weight = FW_BOLD;
                let heading = CreateFontIndirectW(&heading_font);
                if !body.is_null() && !heading.is_null() {
                    return Self {
                        body,
                        heading,
                        owned: true,
                    };
                }
                for font in [body, heading] {
                    if !font.is_null() {
                        DeleteObject(font);
                    }
                }
            }
            let stock = GetStockObject(DEFAULT_GUI_FONT);
            Self {
                body: stock,
                heading: stock,
                owned: false,
            }
        }
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        if self.owned {
            // SAFETY: fuentes creadas por `Fonts::new`; ningun control las usa ya.
            unsafe {
                DeleteObject(self.body);
                DeleteObject(self.heading);
            }
        }
    }
}

/// Contexto de dispositivo de la ventana para medir texto.
struct Measure {
    hwnd: Hwnd,
    dc: Handle,
    original: Handle,
}

impl Measure {
    fn new(hwnd: Hwnd, font: Handle) -> Self {
        // SAFETY: `hwnd` es la ventana principal viva; el DC se libera en Drop.
        unsafe {
            let dc = GetDC(hwnd);
            let original = SelectObject(dc, font);
            Self { hwnd, dc, original }
        }
    }

    fn rect(&self, font: Handle, text: &str, width: i32, format: u32) -> Rect {
        let text: Vec<u16> = text.encode_utf16().collect();
        let mut rect = Rect {
            right: width.max(1),
            ..Rect::default()
        };
        // SAFETY: DC valido; texto con su longitud explicita; `rect` es un destino valido.
        unsafe {
            SelectObject(self.dc, font);
            DrawTextW(
                self.dc,
                text.as_ptr(),
                text.len() as i32,
                &mut rect,
                format | DT_CALCRECT | DT_NOPREFIX,
            );
        }
        rect
    }

    fn height(&self, font: Handle, text: &str, width: i32) -> i32 {
        let rect = self.rect(font, text, width, DT_WORDBREAK | DT_EDITCONTROL);
        rect.bottom - rect.top
    }

    fn width(&self, font: Handle, text: &str) -> i32 {
        let rect = self.rect(font, text, 1, DT_SINGLELINE);
        rect.right - rect.left
    }
}

impl Drop for Measure {
    fn drop(&mut self) {
        // SAFETY: restaura la fuente original y libera el DC obtenido en `new`.
        unsafe {
            SelectObject(self.dc, self.original);
            ReleaseDC(self.hwnd, self.dc);
        }
    }
}

/// Posiciones calculadas por el diseno de una pantalla (coordenadas sin desplazamiento).
struct Flow {
    dpi: u32,
    x: i32,
    y: i32,
    width: i32,
    rects: Vec<Option<Rect>>,
}

impl Flow {
    fn px(&self, dip: i32) -> i32 {
        scale(self.dpi, dip)
    }

    fn put(&mut self, c: C, x: i32, y: i32, width: i32, height: i32) {
        self.rects[c.index()] = Some(Rect {
            left: x,
            top: y,
            right: x + width,
            bottom: y + height,
        });
    }

    fn space(&mut self, dip: i32) {
        self.y += self.px(dip);
    }

    fn indent(&mut self, dip: i32) {
        let d = self.px(dip);
        self.x += d;
        self.width -= d;
    }
}

struct Ui {
    hwnd: Hwnd,
    ctl: Vec<Hwnd>,
    /// Texto actual de los controles que no son campos de edicion.
    texts: Vec<String>,
    /// Posicion aplicada (con desplazamiento) o `None` si esta oculto.
    placed: Vec<Option<Rect>>,
    fonts: Fonts,
    dpi: u32,
    scroll: i32,
    model: Model,
    rx: Option<Receiver<WorkerMsg>>,
    last_screen: Screen,
    /// Ejecucion y lineas ya copiadas al registro en pantalla.
    log_run: u32,
    log_shown: usize,
    saved_focus: Hwnd,
}

/// Lee un campo de contrasena a un bufer UTF-16 que se pone a cero; `Err` si no es UTF-16 valido.
fn read_secret(hwnd: Hwnd) -> Result<Zeroizing<String>, ()> {
    // SAFETY: control EDIT vivo; el bufer tiene `len + 1` unidades y la API escribe como mucho
    // `max` unidades incluido el NUL.
    let (buffer, n) = unsafe {
        let len = usize::try_from(GetWindowTextLengthW(hwnd)).unwrap_or(0);
        let mut buffer = Zeroizing::new(vec![0u16; len + 1]);
        let n = GetWindowTextW(hwnd, buffer.as_mut_ptr(), (len + 1) as i32);
        (buffer, usize::try_from(n).unwrap_or(0).min(len))
    };
    // Capacidad suficiente para no reasignar (cada unidad UTF-16 ocupa como mucho 3 bytes UTF-8):
    // no quedan copias intermedias sin borrar.
    let mut text = Zeroizing::new(String::with_capacity(n * 3));
    for unit in char::decode_utf16(buffer[..n].iter().copied()) {
        text.push(unit.map_err(|_| ())?);
    }
    Ok(text)
}

/// Vacia los dos campos de contrasena: primero se sobrescribe el texto con relleno de la misma
/// longitud (el control reutiliza su bufer), luego se deja vacio y se descarta el deshacer.
fn wipe_password_controls() {
    for hwnd in PASSWORD_EDITS.get() {
        if hwnd.is_null() {
            continue;
        }
        // SAFETY: control EDIT creado por esta ventana (nulo antes de crearlo); cadenas anchas
        // terminadas en NUL que viven durante cada llamada.
        unsafe {
            let len = usize::try_from(GetWindowTextLengthW(hwnd)).unwrap_or(0);
            if len > 0 {
                let filler: Vec<u16> = std::iter::repeat_n(u16::from(b'*'), len)
                    .chain([0])
                    .collect();
                SetWindowTextW(hwnd, filler.as_ptr());
            }
            SetWindowTextW(hwnd, [0u16].as_ptr());
            SendMessageW(hwnd, EM_EMPTYUNDOBUFFER, 0, 0);
        }
    }
}

/// Quita los registros de entrada sin procesar (raton y teclado) que pudo dejar la ventana de winit
/// del intento fallido y comprueba despues que no quede ninguno.
fn remove_raw_input() -> Result<(), String> {
    let size = size_of::<RawInputDevice>() as u32;
    for usage in RAW_USAGES {
        let remove = RawInputDevice {
            usage_page: RAW_PAGE_GENERIC,
            usage,
            flags: RIDEV_REMOVE,
            target: null_mut(),
        };
        // SAFETY: un elemento valido con su tamano; RIDEV_REMOVE exige destino nulo. El resultado
        // lo decide la consulta posterior (quitar algo no registrado puede fallar sin importar).
        unsafe { RegisterRawInputDevices(&remove, 1, size) };
    }
    let left = registered_raw_input()?
        .iter()
        .filter(|d| d.usage_page == RAW_PAGE_GENERIC && RAW_USAGES.contains(&d.usage))
        .count();
    if left > 0 {
        return Err(format!(
            "quedan {left} registros de entrada sin procesar de la ventana anterior"
        ));
    }
    Ok(())
}

fn registered_raw_input() -> Result<Vec<RawInputDevice>, String> {
    let size = size_of::<RawInputDevice>() as u32;
    let mut count = 0u32;
    // SAFETY: con bufer nulo la API solo escribe el numero de registros en `count`; devuelve -1 con
    // ERROR_INSUFFICIENT_BUFFER (no indica que queden registros). Otro error falla cerrado.
    let first = unsafe { GetRegisteredRawInputDevices(null_mut(), &mut count, size) };
    // SAFETY: sin argumentos; solo se consulta si la llamada anterior devolvio -1.
    if let Some(error) = count_query_failed(first, || unsafe { GetLastError() }) {
        return Err(format!(
            "GetRegisteredRawInputDevices fallo (Win32={error})"
        ));
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let empty = RawInputDevice {
        usage_page: 0,
        usage: 0,
        flags: 0,
        target: null_mut(),
    };
    let mut devices = vec![empty; count as usize];
    let mut capacity = count;
    // SAFETY: bufer de `capacity` elementos del tamano declarado.
    let written =
        unsafe { GetRegisteredRawInputDevices(devices.as_mut_ptr(), &mut capacity, size) };
    if written == u32::MAX {
        // SAFETY: sin argumentos.
        let error = unsafe { GetLastError() };
        return Err(format!(
            "GetRegisteredRawInputDevices fallo (Win32={error})"
        ));
    }
    devices.truncate(written as usize);
    Ok(devices)
}

impl Ui {
    fn create(model: Model) -> Result<Self, String> {
        // SAFETY: llamadas documentadas; cadenas anchas terminadas en NUL que viven durante cada
        // llamada; los manejadores creados son de este hilo.
        unsafe {
            let instance = GetModuleHandleW(null());
            let class = wide("AwawaInstallerNative");
            let window_class = WndClassExW {
                cb_size: size_of::<WndClassExW>() as u32,
                style: 0,
                wnd_proc: Some(wndproc),
                cls_extra: 0,
                wnd_extra: 0,
                instance,
                icon: LoadIconW(instance, core::ptr::without_provenance(ICON_RESOURCE)),
                cursor: LoadCursorW(null_mut(), core::ptr::without_provenance(IDC_ARROW)),
                background: core::ptr::without_provenance_mut(COLOR_BTNFACE as usize + 1),
                menu_name: null(),
                class_name: class.as_ptr(),
                icon_sm: null_mut(),
            };
            if RegisterClassExW(&window_class) == 0 {
                let error = GetLastError();
                if error != ERROR_CLASS_ALREADY_EXISTS {
                    return Err(format!("RegisterClassExW fallo (Win32={error})"));
                }
            }
            let style = WS_OVERLAPPEDWINDOW | WS_VSCROLL | WS_CLIPCHILDREN;
            let title = wide(TITLE);
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                style,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                null_mut(),
                null_mut(),
                instance,
                null_mut(),
            );
            if hwnd.is_null() {
                return Err(format!(
                    "CreateWindowExW (ventana) fallo (Win32={})",
                    GetLastError()
                ));
            }
            let dpi = GetDpiForWindow(hwnd).max(BASE_DPI);
            let mut frame = Rect {
                left: 0,
                top: 0,
                right: scale(dpi, 640),
                bottom: scale(dpi, 560),
            };
            AdjustWindowRectExForDpi(&mut frame, style, 0, 0, dpi);
            SetWindowPos(
                hwnd,
                null_mut(),
                0,
                0,
                frame.right - frame.left,
                frame.bottom - frame.top,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
            );

            let fonts = Fonts::new(dpi);
            let mut ctl = Vec::with_capacity(ALL.len());
            let mut texts = Vec::with_capacity(ALL.len());
            for c in ALL {
                let fixed = c.spec().1;
                let text = match c {
                    C::RelayHostEdit => model.relay_host.as_str(),
                    C::RrsEdit => model.out_path.as_str(),
                    _ => fixed,
                };
                let (class_name, control_style, ex_style) = creation_style(c);
                let class_name = wide(class_name);
                let text_wide = wide(text);
                let child = CreateWindowExW(
                    ex_style,
                    class_name.as_ptr(),
                    text_wide.as_ptr(),
                    WS_CHILD | control_style,
                    0,
                    0,
                    0,
                    0,
                    hwnd,
                    core::ptr::without_provenance_mut(usize::from(ID_BASE) + c.index()),
                    instance,
                    null_mut(),
                );
                if child.is_null() {
                    let error = GetLastError();
                    DestroyWindow(hwnd);
                    return Err(format!("CreateWindowExW ({c:?}) fallo (Win32={error})"));
                }
                ctl.push(child);
                texts.push(text.to_owned());
            }
            let ui = Self {
                hwnd,
                placed: vec![None; ALL.len()],
                ctl,
                texts,
                fonts,
                dpi,
                scroll: 0,
                model,
                rx: None,
                last_screen: Screen::Role,
                log_run: 0,
                log_shown: 0,
                saved_focus: null_mut(),
            };
            ui.apply_fonts();
            for ip in &ui.model.ips {
                ui.add_item(C::IpsCombo, ip);
            }
            SendMessageW(ui.h(C::Log), EM_SETLIMITTEXT, LOG_LIMIT, 0);
            Ok(ui)
        }
    }

    fn h(&self, c: C) -> Hwnd {
        self.ctl[c.index()]
    }

    fn px(&self, dip: i32) -> i32 {
        scale(self.dpi, dip)
    }

    fn apply_fonts(&self) {
        for c in ALL {
            let font = if c.kind() == Kind::Heading {
                self.fonts.heading
            } else {
                self.fonts.body
            };
            // SAFETY: control vivo y fuente valida (vive en `self.fonts`).
            unsafe { SendMessageW(self.h(c), WM_SETFONT, font as usize, 1) };
        }
    }

    fn add_item(&self, c: C, text: &str) {
        let text = wide(text);
        // SAFETY: COMBOBOX vivo; cadena ancha terminada en NUL que el control copia.
        unsafe { SendMessageW(self.h(c), CB_ADDSTRING, 0, text.as_ptr() as isize) };
    }

    fn selected_item(&self, c: C) -> Option<usize> {
        // SAFETY: COMBOBOX vivo.
        let index = unsafe { SendMessageW(self.h(c), CB_GETCURSEL, 0, 0) };
        usize::try_from(index).ok()
    }

    fn set_text(&mut self, c: C, text: &str) {
        if self.texts[c.index()] != text {
            let wide_text = wide(text);
            // SAFETY: control vivo; cadena ancha terminada en NUL.
            unsafe { SetWindowTextW(self.h(c), wide_text.as_ptr()) };
            self.texts[c.index()] = text.to_owned();
        }
    }

    fn edit_text(&self, c: C) -> String {
        // SAFETY: control EDIT vivo; bufer de `len + 1` unidades.
        unsafe {
            let len = usize::try_from(GetWindowTextLengthW(self.h(c))).unwrap_or(0);
            let mut buffer = vec![0u16; len + 1];
            let n = GetWindowTextW(self.h(c), buffer.as_mut_ptr(), (len + 1) as i32);
            String::from_utf16_lossy(&buffer[..usize::try_from(n).unwrap_or(0).min(len)])
        }
    }

    fn set_check(&self, c: C, checked: bool) {
        // SAFETY: BUTTON vivo.
        unsafe { SendMessageW(self.h(c), BM_SETCHECK, usize::from(checked), 0) };
    }

    fn enable(&self, c: C, enabled: bool) {
        // SAFETY: control vivo.
        unsafe { EnableWindow(self.h(c), i32::from(enabled)) };
    }

    fn font_for(&self, c: C) -> Handle {
        if c.kind() == Kind::Heading {
            self.fonts.heading
        } else {
            self.fonts.body
        }
    }

    // --- Diseno ------------------------------------------------------------------------------

    fn label(&mut self, f: &mut Flow, m: &Measure, c: C, text: &str) {
        self.set_text(c, text);
        let height = m.height(self.font_for(c), text, f.width) + f.px(2);
        f.put(c, f.x, f.y, f.width, height);
        f.y += height + f.px(GAP);
    }

    fn fixed_label(&mut self, f: &mut Flow, m: &Measure, c: C) {
        self.label(f, m, c, c.spec().1);
    }

    fn check(&self, f: &mut Flow, m: &Measure, c: C, checked: bool) {
        self.set_check(c, checked);
        let text_width = f.width - f.px(20);
        let height = (m.height(self.fonts.body, c.spec().1, text_width) + f.px(2)).max(f.px(20));
        f.put(c, f.x, f.y, f.width, height);
        f.y += height + f.px(GAP);
    }

    fn separator(&self, f: &mut Flow, c: C) {
        f.put(c, f.x, f.y + f.px(3), f.width, f.px(2));
        f.y += f.px(8) + f.px(GAP);
    }

    fn field(&self, f: &mut Flow, c: C) {
        let height = self.item_height(f, c);
        f.put(c, f.x, f.y, f.width, height);
        f.y += height + f.px(GAP);
    }

    fn button_width(&self, f: &Flow, m: &Measure, c: C) -> i32 {
        (m.width(self.fonts.body, c.spec().1) + f.px(24)).max(f.px(88))
    }

    fn item_height(&self, f: &Flow, c: C) -> i32 {
        match c.kind() {
            Kind::Button => f.px(26),
            Kind::Edit | Kind::Password => f.px(23),
            Kind::Combo => f.px(24),
            _ => f.px(18),
        }
    }

    /// Fila horizontal; un ancho 0 ocupa el resto.
    fn row(&self, f: &mut Flow, items: &[(C, i32)]) {
        let gap = f.px(8);
        let row_height = items
            .iter()
            .map(|&(c, _)| self.item_height(f, c))
            .max()
            .unwrap_or(0);
        let fixed: i32 =
            items.iter().map(|&(_, w)| w).sum::<i32>() + gap * (items.len() as i32 - 1);
        let mut x = f.x;
        for &(c, width) in items {
            let width = if width == 0 {
                (f.width - fixed).max(f.px(80))
            } else {
                width
            };
            let height = self.item_height(f, c);
            // La altura de un COMBOBOX incluye su lista desplegable.
            let (y, rect_height) = if c.kind() == Kind::Combo {
                (f.y, f.px(200))
            } else {
                (f.y + (row_height - height) / 2, height)
            };
            f.put(c, x, y, width, rect_height);
            x += width + gap;
        }
        f.y += row_height + f.px(GAP);
    }

    fn buttons(&self, f: &mut Flow, m: &Measure, buttons: &[C]) {
        let items: Vec<(C, i32)> = buttons
            .iter()
            .map(|&c| (c, self.button_width(f, m, c)))
            .collect();
        self.row(f, &items);
    }

    fn error(&mut self, f: &mut Flow, m: &Measure) {
        if let Some(error) = self.model.error.clone() {
            self.label(f, m, C::Error, &error);
        }
    }

    fn relay_password_rows(&self, f: &mut Flow) {
        let label = f.px(200);
        let edit = f.px(260).min(f.width - label - f.px(8));
        self.row(f, &[(C::RelayPwLabel, label), (C::RelayPwEdit, edit)]);
        self.row(
            f,
            &[(C::RelayConfirmLabel, label), (C::RelayConfirmEdit, edit)],
        );
    }

    fn layout_role(&mut self, f: &mut Flow, m: &Measure) {
        self.fixed_label(f, m, C::RoleHeading);
        f.space(6);
        for (button, hint) in [
            (C::RoleHost, C::RoleHostHint),
            (C::RoleOperator, C::RoleOperatorHint),
        ] {
            f.put(button, f.x, f.y, f.px(320).min(f.width), f.px(36));
            f.y += f.px(36) + f.px(GAP);
            self.fixed_label(f, m, hint);
            f.space(6);
        }
        f.space(6);
        self.separator(f, C::SepRole);
        self.buttons(f, m, &[C::RoleMaintenance]);
        f.space(4);
        self.fixed_label(f, m, C::DiagNotice);
    }

    fn layout_host(&mut self, f: &mut Flow, m: &Measure) {
        self.fixed_label(f, m, C::HostHeading);
        self.fixed_label(f, m, C::HostIntro);
        f.space(2);
        match self.model.host_source {
            HostRelaySource::External => {
                self.fixed_label(f, m, C::ExtRelayLabel);
                self.field(f, C::ExtRelayEdit);
            }
            HostRelaySource::Local => {
                self.fixed_label(f, m, C::LocalLabel);
                let index = self
                    .model
                    .ips
                    .iter()
                    .position(|ip| *ip == self.model.relay_host)
                    .unwrap_or(usize::MAX);
                // SAFETY: COMBOBOX vivo; CB_SETCURSEL no notifica al padre.
                unsafe { SendMessageW(self.h(C::IpsCombo), CB_SETCURSEL, index, 0) };
                let port = m.width(self.fonts.body, ":4433") + f.px(4);
                self.row(
                    f,
                    &[
                        (C::IpsCombo, f.px(150)),
                        (C::RelayHostEdit, f.px(200)),
                        (C::PortLabel, port),
                    ],
                );
            }
        }
        self.relay_password_rows(f);
        self.check(f, m, C::HostAutostart, self.model.autostart);
        self.check(f, m, C::HostAdvanced, self.model.host_advanced);
        if self.model.host_advanced {
            f.indent(16);
            self.fixed_label(f, m, C::HostModeLabel);
            let source = self.model.host_source;
            for (c, value) in [
                (C::HostSrcExternal, HostRelaySource::External),
                (C::HostSrcLocal, HostRelaySource::Local),
            ] {
                self.check(f, m, c, source == value);
            }
            self.check(f, m, C::HostUnattended, self.model.unattended);
            if self.model.unattended {
                let label = f.px(160);
                let edit = f.px(260).min(f.width - label - f.px(8));
                self.row(f, &[(C::PasswordLabel, label), (C::PasswordEdit, edit)]);
                self.row(f, &[(C::ConfirmLabel, label), (C::ConfirmEdit, edit)]);
            }
            self.check(f, m, C::HostExportRrs, self.model.export_rrs);
            if self.model.show_rrs() {
                self.fixed_label(f, m, C::RrsLabel);
                self.field(f, C::RrsEdit);
            }
            f.indent(-16);
        }
        f.space(4);
        self.error(f, m);
        self.enable(C::Install, self.model.host_ready());
        self.buttons(f, m, &[C::Back, C::Install]);
    }

    fn layout_operator(&mut self, f: &mut Flow, m: &Measure) {
        self.fixed_label(f, m, C::OpHeading);
        self.fixed_label(f, m, C::OpIntro);
        f.space(2);
        self.fixed_label(f, m, C::OpRelayLabel);
        self.field(f, C::OpRelayEdit);
        self.relay_password_rows(f);
        self.check(f, m, C::OpAdvanced, self.model.operator_advanced);
        if self.model.operator_advanced {
            f.indent(16);
            self.fixed_label(f, m, C::ConnPathLabel);
            let btn_w = self.button_width(f, m, C::OpLoadRrs);
            self.row(f, &[(C::ConnPathEdit, 0), (C::OpLoadRrs, btn_w)]);
            if let Some(text) = self.model.imported_host_text() {
                self.label(f, m, C::ImportedInfo, &text);
            }
            self.fixed_label(f, m, C::ManualKeyLabel);
            self.field(f, C::ManualKeyEdit);
            f.indent(-16);
        }
        f.space(4);
        self.error(f, m);
        self.enable(C::Install, self.model.operator_ready());
        self.buttons(f, m, &[C::Back, C::Install]);
    }

    fn layout_maintenance(&mut self, f: &mut Flow, m: &Measure) {
        self.fixed_label(f, m, C::MaintHeading);
        self.fixed_label(f, m, C::MaintReconfigureText);
        self.buttons(f, m, &[C::MaintReconfigure]);
        self.separator(f, C::SepMaint);
        self.fixed_label(f, m, C::MaintUninstallText);
        self.check(f, m, C::MaintKeepData, self.model.keep_data);
        self.error(f, m);
        self.enable(C::Uninstall, self.model.uninstall_enabled());
        self.buttons(f, m, &[C::Back, C::Uninstall]);
    }

    fn layout_running(&mut self, f: &mut Flow, m: &Measure) {
        let heading = self.model.running_heading();
        self.label(f, m, C::JobHeading, &heading);
        self.fixed_label(f, m, C::RunningHint);
        self.log_box(f);
    }

    fn layout_finished(&mut self, f: &mut Flow, m: &Measure) {
        let heading = self.model.finished_heading();
        self.label(f, m, C::JobHeading, &heading);
        let lines = self.model.finished_lines();
        if !lines.is_empty() {
            self.label(f, m, C::FinishedBody, &lines.join("\r\n"));
        }
        if let Some(error) = self.model.result_error().map(str::to_owned) {
            self.label(f, m, C::ResultError, &error);
        }
        f.space(6);
        self.error(f, m);
        let open = self.model.detail_open.unwrap_or(false);
        self.check(f, m, C::Detail, open);
        if open {
            let path = self.model.log_path_text();
            self.label(f, m, C::LogPath, &path);
            self.log_box(f);
        }
        f.space(2);
        if self.model.can_launch() {
            self.buttons(f, m, &[C::Launch, C::Home, C::Close]);
        } else {
            self.buttons(f, m, &[C::Home, C::Close]);
        }
    }

    fn log_box(&self, f: &mut Flow) {
        let height = f.px(240);
        f.put(C::Log, f.x, f.y, f.width, height);
        f.y += height + f.px(GAP);
    }

    /// Recalcula la pantalla: textos, estados, posiciones, barra de desplazamiento y registro.
    fn layout(&mut self) {
        let mut client = Rect::default();
        // SAFETY: ventana viva; destino valido.
        unsafe { GetClientRect(self.hwnd, &mut client) };
        let margin = self.px(16);
        let mut f = Flow {
            dpi: self.dpi,
            x: margin,
            y: margin,
            width: (client.right - 2 * margin).max(self.px(200)),
            rects: vec![None; ALL.len()],
        };
        let m = Measure::new(self.hwnd, self.fonts.body);
        if let Some(text) = self.model.layout_error_text() {
            self.label(&mut f, &m, C::LayoutError, &text);
        }
        if !self.model.payload_present() {
            self.fixed_label(&mut f, &m, C::DevWarning);
            self.separator(&mut f, C::SepWarning);
        }
        match self.model.screen {
            Screen::Role => self.layout_role(&mut f, &m),
            Screen::Host => self.layout_host(&mut f, &m),
            Screen::Operator => self.layout_operator(&mut f, &m),
            Screen::Maintenance => self.layout_maintenance(&mut f, &m),
            Screen::Running => self.layout_running(&mut f, &m),
            Screen::Finished => self.layout_finished(&mut f, &m),
        }
        drop(m);

        let content = f.y + margin;
        let page = client.bottom.max(1);
        self.scroll = self.scroll.clamp(0, (content - page).max(0));
        let info = ScrollInfo {
            cb_size: size_of::<ScrollInfo>() as u32,
            mask: SIF_RANGE | SIF_PAGE | SIF_POS | SIF_DISABLENOSCROLL,
            min: 0,
            max: content.max(1) - 1,
            page: page as u32,
            pos: self.scroll,
            track_pos: 0,
        };
        // SAFETY: ventana viva; estructura del tamano declarado.
        unsafe { SetScrollInfo(self.hwnd, SB_VERT, &info, 1) };

        for (i, rect) in f.rects.iter().enumerate() {
            let target = rect.map(|r| Rect {
                top: r.top - self.scroll,
                bottom: r.bottom - self.scroll,
                ..r
            });
            if self.placed[i] == target {
                continue;
            }
            let hwnd = self.ctl[i];
            // SAFETY: control hijo vivo de esta ventana.
            unsafe {
                match target {
                    Some(r) => SetWindowPos(
                        hwnd,
                        null_mut(),
                        r.left,
                        r.top,
                        r.right - r.left,
                        r.bottom - r.top,
                        SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW,
                    ),
                    None => SetWindowPos(
                        hwnd,
                        null_mut(),
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_HIDEWINDOW,
                    ),
                };
            }
            self.placed[i] = target;
        }
        self.sync_log();
        self.keep_focus();
    }

    /// Copia al registro en pantalla las lineas nuevas (lo vacia al empezar otra ejecucion).
    fn sync_log(&mut self) {
        let hwnd = self.h(C::Log);
        if self.log_run != self.model.runs || self.model.log.len() < self.log_shown {
            // SAFETY: EDIT vivo; cadena vacia terminada en NUL.
            unsafe { SetWindowTextW(hwnd, [0u16].as_ptr()) };
            self.log_run = self.model.runs;
            self.log_shown = 0;
        }
        for line in &self.model.log[self.log_shown..] {
            let text = if self.log_shown == 0 {
                wide(line)
            } else {
                wide(&format!("\r\n{line}"))
            };
            // SAFETY: EDIT vivo; seleccion al final y texto ancho terminado en NUL que el control
            // copia.
            unsafe {
                let end = usize::try_from(GetWindowTextLengthW(hwnd)).unwrap_or(0);
                SendMessageW(hwnd, EM_SETSEL, end, end as isize);
                SendMessageW(hwnd, EM_REPLACESEL, 0, text.as_ptr() as isize);
                SendMessageW(hwnd, EM_SCROLLCARET, 0, 0);
            }
            self.log_shown += 1;
        }
    }

    /// Si el foco quedo en un control oculto o deshabilitado, pasa al primero disponible.
    fn keep_focus(&self) {
        // SAFETY: consultas sobre controles vivos de este hilo.
        unsafe {
            let focus = GetFocus();
            let ours = self.ctl.contains(&focus);
            if ours && IsWindowVisible(focus) != 0 && IsWindowEnabled(focus) != 0 {
                return;
            }
            if !focus.is_null() && !ours && focus != self.hwnd {
                return;
            }
        }
        self.focus_first();
    }

    fn focus_first(&self) {
        for c in ALL {
            let (_, style, _) = class_style(c.kind());
            let hwnd = self.h(c);
            // SAFETY: consultas y foco sobre controles vivos de este hilo.
            unsafe {
                if style & WS_TABSTOP != 0
                    && IsWindowVisible(hwnd) != 0
                    && IsWindowEnabled(hwnd) != 0
                {
                    SetFocus(hwnd);
                    return;
                }
            }
        }
        // Sin controles enfocables (pantalla "en curso"): el foco pasa a la ventana.
        // SAFETY: ventana principal viva de este hilo.
        unsafe { SetFocus(self.hwnd) };
    }

    // --- Mensajes ----------------------------------------------------------------------------

    /// `Some(resultado)` si el mensaje se atendio; `close` pide destruir la ventana.
    fn handle(&mut self, msg: u32, wparam: usize, lparam: isize) -> Option<(isize, bool)> {
        match msg {
            WM_COMMAND => {
                if lparam == 0 {
                    // IDOK/IDCANCEL de `IsDialogMessageW` (Intro/Esc) y menus: sin accion.
                    return Some((0, false));
                }
                let c = C::from_id(loword(wparam))?;
                if matches!(
                    c,
                    C::PasswordEdit | C::ConfirmEdit | C::RelayPwEdit | C::RelayConfirmEdit
                ) {
                    // Las contrasenas solo se leen al pulsar "Instalar".
                    return None;
                }
                if self.placed[c.index()].is_none() {
                    // Control oculto (por ejemplo, con el foco de teclado de la pantalla anterior):
                    // no pertenece a la pantalla actual.
                    return Some((0, false));
                }
                let close = self.command(c, hiword(wparam));
                if self.model.take_password_wipe() {
                    wipe_password_controls();
                }
                if close {
                    return Some((0, true));
                }
                self.refresh();
                Some((0, false))
            }
            WM_WORKER => {
                self.drain_worker();
                self.refresh();
                Some((0, false))
            }
            WM_SIZE => {
                self.layout();
                Some((0, false))
            }
            WM_VSCROLL => {
                let mut info = ScrollInfo {
                    cb_size: size_of::<ScrollInfo>() as u32,
                    mask: SIF_PAGE | SIF_POS | SIF_TRACKPOS,
                    ..ScrollInfo::default()
                };
                // SAFETY: ventana viva; estructura del tamano declarado.
                unsafe { GetScrollInfo(self.hwnd, SB_VERT, &mut info) };
                let page = info.page as i32;
                self.scroll = match loword(wparam) {
                    SB_LINEUP => info.pos - self.px(20),
                    SB_LINEDOWN => info.pos + self.px(20),
                    SB_PAGEUP => info.pos - page,
                    SB_PAGEDOWN => info.pos + page,
                    SB_THUMBTRACK | SB_THUMBPOSITION => info.track_pos,
                    SB_TOP => 0,
                    SB_BOTTOM => i32::MAX,
                    _ => info.pos,
                };
                self.layout();
                Some((0, false))
            }
            WM_MOUSEWHEEL => {
                let delta = i32::from(hiword(wparam) as i16);
                self.scroll -= delta * self.px(60) / 120;
                self.layout();
                Some((0, false))
            }
            WM_ACTIVATE => {
                // SAFETY: foco de controles de este hilo; el guardado se comprueba con IsWindow.
                unsafe {
                    if loword(wparam) == WA_INACTIVE {
                        self.saved_focus = GetFocus();
                    } else if !self.saved_focus.is_null() && IsWindow(self.saved_focus) != 0 {
                        SetFocus(self.saved_focus);
                    } else {
                        self.focus_first();
                    }
                }
                Some((0, false))
            }
            WM_DPICHANGED => {
                self.dpi = u32::from(hiword(wparam)).max(BASE_DPI);
                let old = std::mem::replace(&mut self.fonts, Fonts::new(self.dpi));
                self.apply_fonts();
                drop(old);
                // SAFETY: con WM_DPICHANGED, `lparam` apunta al RECT sugerido por el sistema.
                unsafe {
                    let r = *(lparam as *const Rect);
                    SetWindowPos(
                        self.hwnd,
                        null_mut(),
                        r.left,
                        r.top,
                        r.right - r.left,
                        r.bottom - r.top,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
                self.placed = vec![None; ALL.len()];
                self.layout();
                Some((0, false))
            }
            _ => None,
        }
    }

    /// Diseno tras un cambio de estado; al cambiar de pantalla vuelve arriba y enfoca el primer
    /// control.
    fn refresh(&mut self) {
        let changed = self.model.screen != self.last_screen;
        if changed {
            self.scroll = 0;
        }
        self.layout();
        if changed {
            self.last_screen = self.model.screen;
            self.focus_first();
        }
    }

    /// Accion de un control; `true` si la ventana debe cerrarse.
    fn command(&mut self, c: C, code: u16) -> bool {
        let clicked = code == BN_CLICKED;
        let changed = code == EN_CHANGE;
        let selected = code == CBN_SELCHANGE;
        let model = &mut self.model;
        match c {
            C::RoleHost if clicked => model.choose_host(),
            C::RoleOperator if clicked => model.choose_operator(),
            C::RoleMaintenance if clicked => model.choose_maintenance(),
            C::HostAutostart if clicked => model.autostart = !model.autostart,
            C::HostAdvanced if clicked => model.host_advanced = !model.host_advanced,
            C::HostSrcExternal if clicked => model.set_host_source(HostRelaySource::External),
            C::HostSrcLocal if clicked => model.set_host_source(HostRelaySource::Local),
            C::HostExportRrs if clicked => model.export_rrs = !model.export_rrs,
            C::IpsCombo if selected => {
                if let Some(index) = self.selected_item(c) {
                    self.model.choose_ip(index);
                    let text = wide(&self.model.relay_host);
                    // SAFETY: EDIT vivo; cadena ancha terminada en NUL. Su EN_CHANGE llega
                    // reentrante y se ignora (el modelo ya tiene el valor).
                    unsafe { SetWindowTextW(self.h(C::RelayHostEdit), text.as_ptr()) };
                }
            }
            C::RelayHostEdit if changed => self.model.relay_host = self.edit_text(c),
            C::ExtRelayEdit if changed => self.model.ext_relay = self.edit_text(c),
            C::OpRelayEdit if changed => self.model.op_relay = self.edit_text(c),
            C::HostUnattended if clicked => model.unattended = !model.unattended,
            C::RrsEdit if changed => self.model.out_path = self.edit_text(c),
            C::OpAdvanced if clicked => model.operator_advanced = !model.operator_advanced,
            C::ConnPathEdit if changed => self.model.conn_path = self.edit_text(c),
            C::ManualKeyEdit if changed => self.model.manual_key = self.edit_text(c),
            C::OpLoadRrs if clicked => {
                self.model.load_rrs_clicked();
                if self.model.error.is_none() {
                    let text = wide(&self.model.op_relay);
                    // SAFETY: EDIT vivo; cadena ancha terminada en NUL.
                    unsafe { SetWindowTextW(self.h(C::OpRelayEdit), text.as_ptr()) };
                }
            }
            C::MaintReconfigure if clicked => model.reconfigure(),
            C::MaintKeepData if clicked => model.keep_data = !model.keep_data,
            C::Back if clicked => model.back(),
            C::Install if clicked => self.install(),
            C::Uninstall if clicked && model.uninstall_enabled() => {
                if let Some(job) = model.uninstall() {
                    self.spawn(job);
                }
            }
            C::Detail if clicked => model.toggle_detail(),
            C::Launch if clicked && model.can_launch() => return model.launch_clicked(),
            C::Home if clicked => model.home(),
            C::Close if clicked => return true,
            _ => {}
        }
        false
    }

    fn install(&mut self) {
        let job = match self.model.screen {
            Screen::Host if self.model.host_ready() => {
                let relay_fields = (
                    read_secret(self.h(C::RelayPwEdit)),
                    read_secret(self.h(C::RelayConfirmEdit)),
                );
                let host_fields = if self.model.unattended {
                    (
                        read_secret(self.h(C::PasswordEdit)),
                        read_secret(self.h(C::ConfirmEdit)),
                    )
                } else {
                    (
                        Ok(Zeroizing::new(String::new())),
                        Ok(Zeroizing::new(String::new())),
                    )
                };
                match (relay_fields, host_fields) {
                    ((Ok(rpw), Ok(rconf)), (Ok(password), Ok(confirm))) => {
                        self.model.install_host(rpw, rconf, password, confirm)
                    }
                    _ => {
                        self.model.reject_password();
                        None
                    }
                }
            }
            Screen::Operator if self.model.operator_ready() => {
                match (
                    read_secret(self.h(C::RelayPwEdit)),
                    read_secret(self.h(C::RelayConfirmEdit)),
                ) {
                    (Ok(rpw), Ok(rconf)) => self.model.install_operator(rpw, rconf),
                    _ => {
                        self.model.reject_password();
                        None
                    }
                }
            }
            _ => None,
        };
        if let Some(job) = job {
            self.spawn(job);
        }
    }

    /// Ejecuta el trabajo en otro hilo con el sistema real; las lineas llegan por el canal y un
    /// `WM_WORKER` despierta a la ventana (si ya no existe, `PostMessageW` falla sin efecto).
    fn spawn(&mut self, job: Job) {
        let (tx, rx) = channel();
        self.rx = Some(rx);
        let target = self.hwnd as usize;
        std::thread::spawn(move || {
            let Job {
                job,
                layout,
                log_path,
                plan,
                secrets,
            } = job;
            let mut sys = RealSystem::new(&layout);
            worker::run_job(job, &plan, secrets, &mut sys, &log_path, &mut |msg| {
                let _ = tx.send(msg);
                // SAFETY: PostMessageW admite cualquier hilo y una ventana ya destruida.
                unsafe {
                    PostMessageW(
                        core::ptr::with_exposed_provenance_mut(target),
                        WM_WORKER,
                        0,
                        0,
                    )
                };
            });
        });
    }

    fn drain_worker(&mut self) {
        let Some(rx) = self.rx.as_ref() else { return };
        let mut done = false;
        while let Ok(msg) = rx.try_recv() {
            match msg {
                WorkerMsg::Line(line) => self.model.worker_line(line),
                WorkerMsg::Done(result) => {
                    self.model.worker_done(result);
                    done = true;
                }
            }
        }
        if done {
            self.rx = None;
        }
    }
}

extern "system" fn wndproc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    match std::panic::catch_unwind(|| dispatch(hwnd, msg, wparam, lparam)) {
        Ok(result) => result,
        Err(payload) => {
            PANIC.with(|slot| {
                let mut slot = slot.borrow_mut();
                if slot.is_none() {
                    *slot = Some(payload);
                }
            });
            // SAFETY: sin argumentos de puntero; termina el bucle de este hilo.
            unsafe { PostQuitMessage(1) };
            0
        }
    }
}

fn dispatch(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    match msg {
        WM_CTLCOLORSTATIC => {
            let control: Hwnd = core::ptr::with_exposed_provenance_mut(lparam as usize);
            let color = COLORED.with(|colored| {
                colored
                    .borrow()
                    .iter()
                    .find(|(h, _)| *h == control)
                    .map(|&(_, color)| color)
            });
            let dc: Handle = core::ptr::with_exposed_provenance_mut(wparam);
            // SAFETY: `wparam` es el DC que el control esta pintando; colores del sistema.
            return unsafe {
                SetTextColor(dc, color.unwrap_or_else(|| GetSysColor(COLOR_WINDOWTEXT)));
                SetBkColor(dc, GetSysColor(COLOR_BTNFACE));
                GetSysColorBrush(COLOR_BTNFACE) as isize
            };
        }
        WM_GETMINMAXINFO => {
            // SAFETY: con WM_GETMINMAXINFO, `lparam` apunta a un MINMAXINFO escribible.
            unsafe {
                let dpi = GetDpiForWindow(hwnd).max(BASE_DPI);
                let mut frame = Rect {
                    left: 0,
                    top: 0,
                    right: scale(dpi, 520),
                    bottom: scale(dpi, 440),
                };
                AdjustWindowRectExForDpi(&mut frame, WS_OVERLAPPEDWINDOW | WS_VSCROLL, 0, 0, dpi);
                let info = &mut *(lparam as *mut MinMaxInfo);
                info.min_track_size = Point {
                    x: frame.right - frame.left,
                    y: frame.bottom - frame.top,
                };
            }
            return 0;
        }
        WM_DESTROY => {
            // Cierre por cualquier via (boton, Alt+F4, "Cerrar", "Abrir ahora"): los campos de
            // contrasena se vacian antes de destruirse.
            let main = MAIN.replace(null_mut());
            wipe_password_controls();
            if main == hwnd {
                // SAFETY: sin argumentos de puntero.
                unsafe { PostQuitMessage(0) };
            }
            return 0;
        }
        _ => {}
    }
    // Antes de instalar el estado, durante el cierre o con el estado ya tomado (mensaje
    // reentrante), el mensaje va al procedimiento por defecto.
    let handled = if MAIN.get() == hwnd {
        UI.with(|cell| {
            let mut guard = cell.try_borrow_mut().ok()?;
            guard.as_mut()?.handle(msg, wparam, lparam)
        })
    } else {
        None
    };
    match handled {
        Some((result, close)) => {
            if close {
                // SAFETY: ventana principal viva; el estado no esta tomado.
                unsafe { DestroyWindow(hwnd) };
            }
            result
        }
        // SAFETY: argumentos recibidos del sistema para esta ventana.
        None => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Abre la interfaz nativa y atiende su bucle de mensajes hasta cerrarla. `Err` si no se pudo
/// crear (el llamador sigue con el flujo fatal).
pub(super) fn run() -> Result<(), String> {
    remove_raw_input()?;
    let ui = Ui::create(Model::new())?;
    let hwnd = ui.hwnd;
    let log = ui.h(C::Log);
    PASSWORD_EDITS.set([
        ui.h(C::RelayPwEdit),
        ui.h(C::RelayConfirmEdit),
        ui.h(C::PasswordEdit),
        ui.h(C::ConfirmEdit),
    ]);
    COLORED.with(|colored| {
        *colored.borrow_mut() = ALL
            .iter()
            .filter_map(|&c| c.color().map(|color| (ui.h(c), color)))
            .collect();
    });
    UI.with(|cell| *cell.borrow_mut() = Some(ui));
    MAIN.set(hwnd);
    UI.with(|cell| {
        if let Some(ui) = cell.borrow_mut().as_mut() {
            ui.layout();
        }
    });
    // SAFETY: ventana principal viva de este hilo.
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
    }
    UI.with(|cell| {
        if let Some(ui) = cell.borrow().as_ref() {
            ui.focus_first();
        }
    });
    awawa_diag::stage(Stage::UiReady);
    awawa_diag::recapture_modules();

    // Se despachan todos los mensajes del hilo (tambien los de la ventana de winit que quede
    // pendiente de destruir); `IsDialogMessageW` da Tab y Mayus+Tab entre controles.
    // SAFETY: `Msg` es POD; las funciones reciben punteros a ella validos durante cada llamada.
    unsafe {
        let mut msg: Msg = core::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if msg.hwnd == log && !MAIN.get().is_null() {
                match log_key(msg.message, msg.wparam, GetKeyState(VK_SHIFT) < 0) {
                    LogKey::Normal => {}
                    LogKey::Discard => continue,
                    LogKey::NextTab { previous } => {
                        let next = GetNextDlgTabItem(hwnd, log, i32::from(previous));
                        if !next.is_null() {
                            SetFocus(next);
                        }
                        continue;
                    }
                }
            }
            if MAIN.get().is_null() || IsDialogMessageW(hwnd, &mut msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        // Tras un panico la ventana sigue viva: se destruye sin volver a pedir WM_QUIT (un WM_QUIT
        // pendiente cerraria el dialogo de error que muestra `main`).
        MAIN.set(null_mut());
        if IsWindow(hwnd) != 0 {
            DestroyWindow(hwnd);
        }
    }
    PASSWORD_EDITS.set([null_mut(); 4]);
    COLORED.with(|colored| colored.borrow_mut().clear());
    drop(UI.with(|cell| cell.borrow_mut().take()));
    if let Some(payload) = PANIC.with(|slot| slot.borrow_mut().take()) {
        std::panic::resume_unwind(payload);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn los_identificadores_siguen_el_orden_de_declaracion() {
        for (i, c) in ALL.iter().enumerate() {
            assert_eq!(c.index(), i, "{c:?}");
            assert_eq!(C::from_id(ID_BASE + i as u16), Some(*c));
        }
        assert_eq!(C::from_id(ID_BASE - 1), None);
        assert_eq!(C::from_id(ID_BASE + ALL.len() as u16), None);
    }

    #[test]
    fn controles_enfocables_y_campos_de_contrasena() {
        for c in ALL {
            let (kind, _) = c.spec();
            let (_, style, _) = class_style(kind);
            let focusable = matches!(
                kind,
                Kind::Button
                    | Kind::Check
                    | Kind::Radio
                    | Kind::Edit
                    | Kind::Password
                    | Kind::Combo
            );
            assert_eq!(style & WS_TABSTOP != 0, focusable, "{c:?}");
        }
        for c in [
            C::RelayPwEdit,
            C::RelayConfirmEdit,
            C::PasswordEdit,
            C::ConfirmEdit,
        ] {
            let (_, style, _) = class_style(c.kind());
            assert_ne!(style & ES_PASSWORD, 0);
        }
        let (_, log, _) = class_style(Kind::Log);
        assert_ne!(log & ES_READONLY, 0);
        assert_ne!(log & ES_MULTILINE, 0);
    }

    #[test]
    fn cada_grupo_de_radios_empieza_en_el_primero_y_termina_en_el_siguiente_control() {
        let group = |c: C| creation_style(c).1 & WS_GROUP != 0;
        assert!(group(C::HostSrcExternal));
        assert!(!group(C::HostSrcLocal));
        assert_ne!(creation_style(C::HostSrcLocal).1 & WS_TABSTOP, 0);
        assert!(group(C::HostUnattended));
        // El resto de controles forma su propio grupo.
        for c in ALL.into_iter().filter(|c| *c != C::HostSrcLocal) {
            assert!(group(c), "{c:?}");
        }
    }

    #[test]
    fn esc_y_tab_en_el_registro() {
        for message in [WM_KEYDOWN, WM_KEYUP, WM_CHAR] {
            assert_eq!(log_key(message, VK_ESCAPE, false), LogKey::Discard);
        }
        assert_eq!(
            log_key(WM_KEYDOWN, VK_TAB, false),
            LogKey::NextTab { previous: false }
        );
        assert_eq!(
            log_key(WM_KEYDOWN, VK_TAB, true),
            LogKey::NextTab { previous: true }
        );
        assert_eq!(log_key(WM_CHAR, VK_TAB, false), LogKey::Discard);
        assert_eq!(log_key(WM_KEYUP, VK_TAB, false), LogKey::Discard);
        // Flechas, Re Pag, Ctrl+C y demas siguen al control.
        assert_eq!(log_key(WM_KEYDOWN, 0x28, false), LogKey::Normal);
        assert_eq!(log_key(WM_CHAR, 0x03, false), LogKey::Normal);
        assert_eq!(log_key(WM_COMMAND, VK_ESCAPE, false), LogKey::Normal);
    }

    #[test]
    fn consulta_de_raw_input_con_bufer_nulo() {
        let sin_consultar = || -> u32 { panic!("no debe leer GetLastError") };
        assert_eq!(count_query_failed(0, sin_consultar), None);
        assert_eq!(count_query_failed(2, sin_consultar), None);
        assert_eq!(
            count_query_failed(u32::MAX, || ERROR_INSUFFICIENT_BUFFER),
            None
        );
        assert_eq!(count_query_failed(u32::MAX, || 87), Some(87));
    }

    #[test]
    fn textos_iguales_a_la_interfaz_egui() {
        assert_eq!(C::RoleHost.spec().1, "Recibir soporte (Host)");
        assert_eq!(C::RoleOperator.spec().1, "Dar soporte (Agente de soporte)");
        assert_eq!(
            C::RoleMaintenance.spec().1,
            "Mantenimiento (reconfigurar o desinstalar)"
        );
        assert_eq!(C::DiagNotice.spec().1, DIAG_NOTICE);
        assert_eq!(C::DevWarning.spec().1, DEV_WARNING);
        assert_eq!(
            C::MaintKeepData.spec().1,
            "Conservar %ProgramData%\\Awawa y Awawa-Relay (verificador, identidad y clave del relay)"
        );
    }

    #[test]
    fn escala_por_dpi() {
        assert_eq!(scale(96, 640), 640);
        assert_eq!(scale(144, 640), 960);
        assert_eq!(scale(192, 560), 1120);
    }
}
