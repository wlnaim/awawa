//! Escritorio optimizado mientras dura el control remoto: sin fondo de pantalla, sin animaciones,
//! sin transparencia y con las ventanas arrastradas por su contorno. Corre en el proceso que ya vive
//! en la sesión del usuario (el host o el agente de sesión), nunca como SYSTEM.
//!
//! - [`optimize`] aplica con el primer objeto vivo; al soltarse el último se restaura. Nunca falla:
//!   si algo no se puede cambiar, la sesión sigue sin optimizar.
//! - [`shutdown`] es el cierre global para las salidas del proceso: restaura aunque queden objetos
//!   vivos e impide volver a aplicar.
//! - [`recover`] y [`restore_desktop`] deshacen lo que dejó un proceso que murió sin restaurar.
//!
//! Reglas: solo se cambia lo que estaba activo, y un ajuste se restaura solo si conserva el valor que
//! puso Awawa. Antes de cambiar nada se guarda un archivo con los valores previos; si no se puede
//! guardar, no se cambia nada. Salvo la transparencia, ningún cambio queda escrito en el perfil del
//! usuario: vuelven solos al iniciar sesión en Windows. Con presentación de fondos o una imagen por
//! monitor, Windows borra datos del perfil al quitar el fondo: se devuelven enseguida, iguales.

use std::any::Any;
use std::fs;
use std::io::{Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// Tope para obtener el mutex de la sesión de Windows.
const MUTEX_WAIT: Duration = Duration::from_secs(1);
/// Tope de cada petición al Explorador. Sin respuesta a la consulta, el fondo no se toca; sin respuesta
/// al reponer la imagen por monitor, queda pendiente.
const EXPLORER_WAIT: Duration = Duration::from_secs(1);
/// Tope para aplicar (incluye los dos anteriores): vencido, la sesión arranca igualmente.
const APPLY_LIMIT: Duration = Duration::from_secs(3);
/// Tope del cierre global: vencido, el proceso sale y queda la recuperación.
const SHUTDOWN_LIMIT: Duration = Duration::from_secs(2);
/// Tope de la recuperación.
const RECOVER_LIMIT: Duration = Duration::from_secs(3);
/// Espera tras quitar el fondo, para que el primer fotograma ya no lo lleve.
const WALLPAPER_SETTLE: Duration = Duration::from_millis(250);
/// Con presentación, Windows quita el fondo con un fundido que no se puede evitar.
const SLIDESHOW_SETTLE: Duration = Duration::from_millis(1250);
/// Tiempo durante el que se devuelven los datos del perfil que Windows borra al quitar el fondo: puede
/// hacerlo en más de un paso.
const PROFILE_WATCH: Duration = Duration::from_millis(500);
const PROFILE_POLL: Duration = Duration::from_millis(10);
/// `LastUpdated` cuando Windows descarta las imágenes preparadas.
const LAST_UPDATED_NONE: u32 = u32::MAX;

/// `escritorio-previo-<sesión de Windows>`.
const FILE_PREFIX: &str = "escritorio-previo-";
const FILE_HEADER: &str = "awawa-escritorio ";
const FILE_VERSION: u32 = 1;
const FILE_END: &str = "fin";
const MAX_FILE_LEN: u64 = 16 * 1024;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Quién devuelve la transparencia en el siguiente inicio de sesión si el proceso muere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogonRecovery {
    /// Una entrada `RunOnce` del usuario que ejecuta este programa con `--restore-desktop`.
    RunOnce,
    /// El servicio de acceso desatendido.
    Service,
}

static TUNER: OnceLock<Arc<Tuner>> = OnceLock::new();

fn tuner() -> &'static Arc<Tuner> {
    TUNER.get_or_init(|| Tuner::new(Box::new(windows_desktop::WindowsDesktop)))
}

/// Optimiza el escritorio mientras viva el objeto devuelto.
pub fn optimize(recovery: LogonRecovery) -> DesktopTuning {
    tuner().optimize(recovery)
}

/// Cierre global: restaura aunque queden objetos vivos e impide volver a aplicar. Espera a una
/// operación en curso 2 s como máximo.
pub fn shutdown() {
    tuner().shutdown();
}

/// Deshace lo que dejó un proceso anterior que murió sin restaurar (al iniciar el programa).
pub fn recover() {
    tuner().recover_bounded(false);
}

/// `--restore-desktop`: recupera. Con [`LogonRecovery::RunOnce`], si el dueño sigue vivo vuelve a
/// crear la entrada, que Windows consume al ejecutarla.
pub fn restore_desktop(recovery: LogonRecovery) {
    tuner().recover_bounded(recovery == LogonRecovery::RunOnce);
}

/// Mantiene el escritorio optimizado; al soltarse el último objeto vivo se restaura.
pub struct DesktopTuning(Arc<Tuner>);

impl Drop for DesktopTuning {
    fn drop(&mut self) {
        self.0.objects.fetch_sub(1, Ordering::SeqCst);
        self.0.restore();
    }
}

/// Ejecuta `work` en un hilo propio y espera su resultado hasta `limit`. Si vence, el hilo sigue por
/// su cuenta.
fn bounded<T: Send + 'static>(
    limit: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("awawa-escritorio".to_string())
        .spawn(move || {
            let _ = tx.send(work());
        })
        .ok()?;
    rx.recv_timeout(limit).ok()
}

// ------------------------------------------------------------------ acceso a Windows

/// Ajustes con valor numérico, en el orden en que se aplican (después del fondo).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Flag {
    WindowAnimation,
    ClientAreaAnimation,
    UiEffects,
    DragFullWindows,
    Transparency,
}

const FLAGS: [Flag; 5] = [
    Flag::WindowAnimation,
    Flag::ClientAreaAnimation,
    Flag::UiEffects,
    Flag::DragFullWindows,
    Flag::Transparency,
];

impl Flag {
    /// Nombre en el archivo de valores previos.
    fn name(self) -> &'static str {
        match self {
            Self::WindowAnimation => "animacion-ventanas",
            Self::ClientAreaAnimation => "animacion-controles",
            Self::UiEffects => "efectos",
            Self::DragFullWindows => "arrastre",
            Self::Transparency => "transparencia",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlagValue {
    /// El valor no existe en el registro (solo la transparencia): Windows la da por activa.
    Absent,
    Number(u32),
}

/// Valor que pone Awawa en cada ajuste.
const OFF: FlagValue = FlagValue::Number(0);

/// Imagen de un monitor.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Monitor {
    /// `GetMonitorDevicePathAt`.
    id: String,
    image: String,
}

/// Lo que dice el Explorador del fondo.
#[derive(Debug, Clone)]
struct WallpaperInfo {
    /// `GetWallpaper` sin monitor devolvió una ruta: la misma imagen en todos los monitores.
    single_image: bool,
    /// `IDesktopWallpaper::GetStatus`.
    status: i32,
    /// `BackgroundType` del perfil, si existe.
    background_type: Option<u32>,
    /// Monitores conectados, y si existe el archivo de su imagen. Solo se llena cuando hace falta
    /// para decidir: comprobar el archivo puede esperar a la red.
    monitors: Vec<(Monitor, bool)>,
}

const STATUS_SLIDESHOW: i32 = 2;
const STATUS_DISABLED_BY_REMOTE_SESSION: i32 = 4;
/// Contenido destacado de Windows.
const BACKGROUND_SPOTLIGHT: u32 = 3;

impl WallpaperInfo {
    /// Al releer el perfil, Windows vuelve a mostrar esta misma configuración.
    fn returns_with_profile(&self) -> bool {
        self.single_image
            || self.status & STATUS_SLIDESHOW != 0
            || self.background_type == Some(BACKGROUND_SPOTLIGHT)
    }

    /// Imágenes que hay que reponer monitor por monitor; ninguna si basta con releer el perfil.
    /// `None` si no se sabría reponer el fondo.
    fn monitors_to_restore(&self, profile: &ProfileData) -> Option<Vec<Monitor>> {
        if self.status & STATUS_DISABLED_BY_REMOTE_SESSION != 0 {
            return None;
        }
        if self.returns_with_profile() {
            return Some(Vec::new());
        }
        let mut own = Vec::new();
        for (monitor, image_exists) in &self.monitors {
            let values = || profile.values.iter().map(|v| v.data.as_slice());
            // Solo lo que el perfil ya dice: reponer otra cosa borraría la elección del usuario.
            if values().any(|v| has_text(v, &monitor.id) && has_text(v, &monitor.image)) {
                if !image_exists {
                    return None;
                }
                own.push(monitor.clone());
            } else if values().any(|v| has_text(v, &monitor.id))
                || !has_text(&profile.general, &monitor.image)
            {
                return None;
            }
            // Si no, muestra la imagen general, que vuelve sola al reponer las demás.
        }
        (!own.is_empty()).then_some(own)
    }
}

/// `true` si `data` contiene `text` en UTF-16, alineado y con su terminador nulo. No se exige nada
/// antes del texto: la ruta de la imagen va justo detrás de una fecha.
fn has_text(data: &[u8], text: &str) -> bool {
    let units = data.as_chunks().0.iter().map(|b| u16::from_le_bytes(*b));
    let units: Vec<u16> = units.collect();
    let text: Vec<u16> = text.encode_utf16().chain([0]).collect();
    text.len() > 1 && units.windows(text.len()).any(|w| w == text)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProfileValue {
    name: String,
    /// Tipo de valor del registro.
    kind: u32,
    data: Vec<u8>,
}

/// Datos del perfil que Windows borra al quitar una presentación o un fondo distinto por monitor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ProfileData {
    /// `TranscodedImageCache_NNN`: uno por monitor, con su imagen y su identificador.
    values: Vec<ProfileValue>,
    /// `Transcoded_NNN`: nombre y contenido.
    files: Vec<(String, Vec<u8>)>,
    last_updated: Option<u32>,
    /// `TranscodedImageCache`: la imagen general. Windows no lo borra; nunca se escribe.
    general: Vec<u8>,
}

impl ProfileData {
    /// Con una sola imagen no hay nada que Windows pueda borrar.
    fn is_empty(&self) -> bool {
        self.values.is_empty() && self.files.is_empty()
    }
}

/// Resultado de reponer la imagen de un monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SetOutcome {
    Done,
    /// El archivo o su ruta ya no existen, o el monitor está desconectado: reintentar no serviría. Lo
    /// que el perfil dice de él se conserva.
    Gone,
    Failed,
}

/// Monitor que enumera el Explorador y si está conectado; `None` si no se pudo saber.
type ListedMonitor = (String, Option<bool>);

/// Repone con `set` los monitores conectados. A uno desconectado no se le pide: el error no diría si
/// vale la pena reintentar.
fn set_connected(
    monitors: &[Monitor],
    listed: &[ListedMonitor],
    mut set: impl FnMut(&Monitor) -> SetOutcome,
) -> Vec<SetOutcome> {
    let outcome = |m: &Monitor| match listed.iter().find(|(id, _)| *id == m.id) {
        Some((_, Some(true))) => set(m),
        Some((_, None)) => SetOutcome::Failed,
        Some((_, Some(false))) | None => SetOutcome::Gone,
    };
    monitors.iter().map(outcome).collect()
}

/// Proceso que aplicó los cambios. La hora de creación distingue un PID reutilizado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Owner {
    pid: u32,
    created: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessProbe {
    Missing,
    /// No se permite abrirlo o consultarlo.
    Denied,
    Open {
        created: u64,
        exited: bool,
    },
}

/// Lo que el módulo necesita de Windows. Las pruebas usan un sistema simulado.
trait DesktopSystem: Send + Sync {
    /// Carpeta del archivo de valores previos.
    fn data_dir(&self) -> Option<PathBuf>;
    fn session(&self) -> Option<u32>;
    fn identity(&self) -> Option<Owner>;
    fn process(&self, pid: u32) -> ProcessProbe;
    /// Hora de creación según la lista de procesos de Windows, que no exige abrirlo. `Ok(None)` si el
    /// PID no está; `Err` si la lista no se puede leer o no es fiable.
    fn listed_creation(&self, pid: u32) -> Result<Option<u64>, ()>;
    /// Mutex de la sesión de Windows: se suelta al soltar el objeto, en el mismo hilo.
    fn lock(&self, wait: Duration) -> Option<Box<dyn Any>>;
    /// `true` si hay escritorio y su dueño es la misma cuenta que este proceso.
    fn own_desktop(&self) -> bool;
    /// Consulta al Explorador: puede no volver.
    fn wallpaper_info(&self) -> Option<WallpaperInfo>;
    /// Ruta del fondo actual; vacía si no hay.
    fn wallpaper(&self) -> Option<String>;
    fn remove_wallpaper(&self) -> bool;
    /// Windows relee el fondo del perfil.
    fn reload_wallpaper(&self) -> bool;
    /// Petición al Explorador: puede no volver. Un resultado por monitor; `None` si no se pudo pedir.
    fn set_monitor_wallpapers(&self, monitors: &[Monitor]) -> Option<Vec<SetOutcome>>;
    /// `true` si el perfil tiene una imagen elegida (`WallPaper`), se muestre o no.
    fn profile_has_image(&self) -> Result<bool, ()>;
    /// `None` si algún dato existe y no se puede leer, o es demasiado grande.
    fn profile_data(&self) -> Option<ProfileData>;
    /// Crea el archivo del perfil si falta; nunca lo reemplaza. `true` si al terminar existe.
    fn add_profile_file(&self, name: &str, data: &[u8]) -> bool;
    /// Como `add_profile_file`, con un valor del registro.
    fn add_profile_value(&self, value: &ProfileValue) -> bool;
    /// `Ok(None)` si no existe; `Err` si no se puede leer.
    fn last_updated(&self) -> Result<Option<u32>, ()>;
    fn set_last_updated(&self, value: Option<u32>) -> bool;
    /// `None` si no se puede leer.
    fn flag(&self, flag: Flag) -> Option<FlagValue>;
    fn set_flag(&self, flag: Flag, value: FlagValue) -> bool;
    fn create_run_once(&self, session: u32) -> bool;
    fn delete_run_once(&self, session: u32);
}

// ------------------------------------------------------------------ archivo de valores previos

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Change {
    flag: Flag,
    previous: FlagValue,
    placed: FlagValue,
}

/// Lo que falta por restaurar y quién lo cambió.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    owner: Owner,
    /// Fondo que se quitó.
    wallpaper: Option<SavedWallpaper>,
    changes: Vec<Change>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SavedWallpaper {
    /// Ruta previa (Awawa pone la ruta vacía).
    path: String,
    /// Imágenes que hay que reponer una a una; ninguna si basta con releer el perfil.
    monitors: Vec<Monitor>,
}

enum Loaded {
    Record(Record),
    Damaged,
    OtherVersion,
    /// No se pudo leer o es un punto de reanálisis: no se toca.
    Unreadable,
}

impl Record {
    fn is_empty(&self) -> bool {
        self.wallpaper.is_none() && self.changes.is_empty()
    }

    fn has_transparency(&self) -> bool {
        self.changes.iter().any(|c| c.flag == Flag::Transparency)
    }

    fn to_text(&self) -> String {
        let value = |v: FlagValue| match v {
            FlagValue::Absent => "ausente".to_string(),
            FlagValue::Number(n) => n.to_string(),
        };
        let mut text = format!(
            "{FILE_HEADER}{FILE_VERSION}\ndueno {} {}\n",
            self.owner.pid, self.owner.created
        );
        if let Some(wallpaper) = &self.wallpaper {
            text.push_str(&format!("fondo {}\n", wallpaper.path));
            for m in &wallpaper.monitors {
                text.push_str(&format!("monitor {}\t{}\n", m.id, m.image));
            }
        }
        for c in &self.changes {
            let (previous, placed) = (value(c.previous), value(c.placed));
            text.push_str(&format!("{} {previous} {placed}\n", c.flag.name()));
        }
        text.push_str(FILE_END);
        text.push('\n');
        text
    }

    /// Contenido posterior a la cabecera. `None` si está dañado o incompleto.
    fn parse(body: &str) -> Option<Self> {
        let value = |v: &str| match v {
            "ausente" => Some(FlagValue::Absent),
            n => n.parse().ok().map(FlagValue::Number),
        };
        let mut lines = body.strip_suffix('\n')?.split('\n');
        if lines.next_back()? != FILE_END {
            return None;
        }
        let (pid, created) = lines.next()?.strip_prefix("dueno ")?.split_once(' ')?;
        let mut record = Self {
            owner: Owner {
                pid: pid.parse().ok()?,
                created: created.parse().ok()?,
            },
            wallpaper: None,
            changes: Vec::new(),
        };
        for line in lines {
            let (name, rest) = line.split_once(' ')?;
            if name == "fondo" {
                record.wallpaper = Some(SavedWallpaper {
                    path: rest.to_string(),
                    monitors: Vec::new(),
                });
                continue;
            }
            if name == "monitor" {
                let (id, image) = rest.split_once('\t')?;
                record.wallpaper.as_mut()?.monitors.push(Monitor {
                    id: id.to_string(),
                    image: image.to_string(),
                });
                continue;
            }
            let (previous, placed) = rest.split_once(' ')?;
            record.changes.push(Change {
                flag: FLAGS.into_iter().find(|f| f.name() == name)?,
                previous: value(previous)?,
                placed: value(placed)?,
            });
        }
        Some(record)
    }
}

fn record_path(dir: &Path, session: u32) -> PathBuf {
    dir.join(format!("{FILE_PREFIX}{session}"))
}

/// `true` si es una carpeta de verdad, no un punto de reanálisis.
fn is_plain_dir(dir: &Path) -> bool {
    fs::symlink_metadata(dir)
        .is_ok_and(|m| m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
}

fn saved_records(dir: &Path) -> Vec<(u32, PathBuf)> {
    if !is_plain_dir(dir) {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let session = name.to_str()?.strip_prefix(FILE_PREFIX)?.parse().ok()?;
            Some((session, entry.path()))
        })
        .collect()
}

/// Lee `limit` bytes más uno como máximo. `None` si no se puede o es un punto de reanálisis.
fn read_plain(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let plain = file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0);
    let mut bytes = Vec::new();
    (plain && file.take(limit + 1).read_to_end(&mut bytes).is_ok()).then_some(bytes)
}

fn load(path: &Path) -> Loaded {
    let Some(bytes) = read_plain(path, MAX_FILE_LEN) else {
        return Loaded::Unreadable;
    };
    let mut parts = bytes.splitn(2, |b| *b == b'\n');
    let version = parts
        .next()
        .and_then(|head| std::str::from_utf8(head).ok())
        .and_then(|head| head.strip_prefix(FILE_HEADER)?.parse::<u32>().ok());
    match version {
        Some(FILE_VERSION) => {}
        Some(_) => return Loaded::OtherVersion,
        None => return Loaded::Damaged,
    }
    parts
        .next()
        .filter(|_| bytes.len() as u64 <= MAX_FILE_LEN)
        .and_then(|body| std::str::from_utf8(body).ok())
        .and_then(Record::parse)
        .map_or(Loaded::Damaged, Loaded::Record)
}

/// Escribe en un temporal nuevo y lo renombra.
fn store(dir: &Path, session: u32, record: &Record) -> bool {
    let _ = fs::create_dir(dir);
    if !is_plain_dir(dir) {
        return false;
    }
    let temp = dir.join(format!("{FILE_PREFIX}{session}.tmp"));
    // Resto de un proceso que murió entre escribir y renombrar.
    let _ = fs::remove_file(&temp);
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .and_then(|mut file| {
            file.write_all(record.to_text().as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temp, record_path(dir, session)));
    if written.is_err() {
        let _ = fs::remove_file(&temp);
        let _ = fs::remove_dir(dir);
    }
    written.is_ok()
}

/// Borra el archivo y, si queda vacía, la carpeta.
fn discard(dir: &Path, session: u32) {
    let _ = fs::remove_file(record_path(dir, session));
    let _ = fs::remove_dir(dir);
}

/// Deja en el archivo lo que falta por restaurar; sin nada, lo borra.
fn save(dir: &Path, session: u32, record: &Record) {
    if record.is_empty() {
        discard(dir, session);
    } else {
        store(dir, session, record);
    }
}

// ------------------------------------------------------------------ aplicar, restaurar y recuperar

struct Tuner {
    system: Arc<dyn DesktopSystem>,
    /// Objetos vivos. Fuera del candado: contarlos no espera a una operación en curso.
    objects: AtomicUsize,
    closed: AtomicBool,
    applied: Mutex<Option<Applied>>,
    /// Datos del perfil leídos antes de quitar el fondo; se conservan hasta reponerlo.
    profile: Mutex<ProfileData>,
}

/// Lo aplicado por este proceso.
struct Applied {
    /// Sesión de Windows en que se guardó.
    session: u32,
    record: Record,
    /// Espera antes del primer fotograma.
    settle: Duration,
}

/// Resultado de revisar los archivos guardados.
#[derive(Default)]
struct Recovered {
    /// Hay un archivo de otra versión del formato: no se aplica.
    other_version: bool,
    /// Sesiones con un dueño vivo que aún debe devolver la transparencia.
    pending: Vec<u32>,
}

impl Tuner {
    fn new(system: Box<dyn DesktopSystem>) -> Arc<Self> {
        Arc::new(Self {
            system: system.into(),
            objects: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            applied: Mutex::new(None),
            profile: Mutex::default(),
        })
    }

    fn applied(&self) -> MutexGuard<'_, Option<Applied>> {
        self.applied.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn profile(&self) -> MutexGuard<'_, ProfileData> {
        self.profile.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn optimize(self: &Arc<Self>, recovery: LogonRecovery) -> DesktopTuning {
        self.objects.fetch_add(1, Ordering::SeqCst);
        let tuning = DesktopTuning(self.clone());
        let tuner = self.clone();
        // En otro hilo y con tope: pase lo que pase al aplicar, la sesión arranca.
        if let Some(settle) = bounded(APPLY_LIMIT, move || tuner.apply(recovery)) {
            thread::sleep(settle);
        }
        tuning
    }

    fn shutdown(self: &Arc<Self>) {
        self.closed.store(true, Ordering::SeqCst);
        let tuner = self.clone();
        bounded(SHUTDOWN_LIMIT, move || tuner.restore());
    }

    fn recover_bounded(self: &Arc<Self>, recreate_run_once: bool) {
        let tuner = self.clone();
        bounded(RECOVER_LIMIT, move || {
            let applied = tuner.applied();
            if applied.is_some() {
                return;
            }
            // Al restaurar se continúa aunque no se obtenga el mutex.
            let _mutex = tuner.system.lock(MUTEX_WAIT);
            let recovered = tuner.recover();
            if recreate_run_once {
                for session in recovered.pending {
                    tuner.system.create_run_once(session);
                }
            }
        });
    }

    /// Nadie necesita ya el escritorio optimizado.
    fn unused(&self) -> bool {
        self.closed.load(Ordering::SeqCst) || self.objects.load(Ordering::SeqCst) == 0
    }

    /// Aplica si nadie lo hizo antes. Devuelve la espera antes del primer fotograma.
    fn apply(self: &Arc<Self>, recovery: LogonRecovery) -> Duration {
        {
            let applied = self.applied();
            if applied.is_none() && !self.unused() {
                // Se recupera antes de consultar: si un proceso murió con el fondo quitado, el
                // Explorador no sabe decir cuál había.
                let Some(_mutex) = self.system.lock(MUTEX_WAIT) else {
                    return Duration::ZERO;
                };
                if self.recover_to_apply().is_none() {
                    return Duration::ZERO;
                }
            }
        }
        // La consulta va fuera del candado y del mutex, en un hilo que se abandona si no vuelve.
        let system = self.system.clone();
        let info = bounded(EXPLORER_WAIT, move || system.wallpaper_info()).flatten();
        let mut applied = self.applied();
        if applied.is_none()
            && !self.unused()
            && let Some(_mutex) = self.system.lock(MUTEX_WAIT)
        {
            *applied = self.apply_locked(recovery, info);
        }
        applied.as_ref().map_or(Duration::ZERO, |a| a.settle)
    }

    /// Deshace lo que dejó un proceso muerto y devuelve la carpeta y la sesión donde guardar los
    /// valores previos. `None` si no se puede aplicar.
    fn recover_to_apply(&self) -> Option<(PathBuf, u32)> {
        let recovered = self.recover();
        let (dir, session) = (self.system.data_dir()?, self.system.session()?);
        let blocked = recovered.other_version
            || fs::symlink_metadata(record_path(&dir, session)).is_ok()
            || !self.system.own_desktop();
        (!blocked).then_some((dir, session))
    }

    /// Lo que hay que guardar del fondo para poder quitarlo. `None` si no lo hay o no se sabría
    /// reponer.
    fn wallpaper_to_remove(
        &self,
        info: &WallpaperInfo,
        profile: &ProfileData,
    ) -> Option<SavedWallpaper> {
        let path = self.system.wallpaper().filter(|p| !p.is_empty())?;
        let monitors = info.monitors_to_restore(profile)?;
        // Al reponer por monitor, `WallPaper` vacío significa que el usuario eligió un color sólido.
        if !monitors.is_empty() && self.system.profile_has_image() != Ok(true) {
            return None;
        }
        // Un carácter de control rompería las líneas del archivo.
        let fits = |text: &str| !text.contains(char::is_control);
        let fits = fits(&path) && monitors.iter().all(|m| fits(&m.id) && fits(&m.image));
        fits.then_some(SavedWallpaper { path, monitors })
    }

    fn apply_locked(
        &self,
        recovery: LogonRecovery,
        info: Option<WallpaperInfo>,
    ) -> Option<Applied> {
        let (dir, session) = self.recover_to_apply()?;
        let system = &self.system;

        let mut record = Record {
            owner: system.identity()?,
            wallpaper: None,
            changes: Vec::new(),
        };
        let (mut settle, mut profile) = (WALLPAPER_SETTLE, ProfileData::default());
        if let Some(info) = info
            && let Some(data) = system.profile_data()
        {
            record.wallpaper = self.wallpaper_to_remove(&info, &data);
            if info.status & STATUS_SLIDESHOW != 0 {
                settle = SLIDESHOW_SETTLE;
            }
            profile = data;
        }
        for flag in FLAGS {
            if let Some(previous) = system.flag(flag).filter(|v| *v != OFF) {
                record.changes.push(Change {
                    flag,
                    previous,
                    placed: OFF,
                });
            }
        }
        // La transparencia es lo único que queda escrito en el perfil: sin quien la devuelva en el
        // siguiente inicio de sesión no se toca.
        let run_once = recovery == LogonRecovery::RunOnce && record.has_transparency();
        if run_once && !system.create_run_once(session) {
            record.changes.retain(|c| c.flag != Flag::Transparency);
        }
        if record.to_text().len() as u64 > MAX_FILE_LEN {
            record.wallpaper = None;
        }
        if record.is_empty() {
            return None;
        }
        if !store(&dir, session, &record) {
            if run_once {
                system.delete_run_once(session);
            }
            return None;
        }

        // Un ajuste rechazado conserva su valor previo, y la comparación al restaurar lo salta.
        if let Some(wallpaper) = &record.wallpaper {
            *self.profile() = profile;
            system.remove_wallpaper();
            // Sin los datos del perfil, un reinicio de Windows perdería la configuración del usuario.
            if !self.keep_profile() && self.undo_wallpaper(wallpaper) {
                record.wallpaper = None;
                save(&dir, session, &record);
            }
        }
        if record.wallpaper.is_none() {
            *self.profile() = ProfileData::default();
            settle = Duration::ZERO;
        }
        // El archivo ya se borró: al soltarse no debe borrar el que otro proceso haya creado después.
        if record.is_empty() {
            return None;
        }
        for change in &record.changes {
            system.set_flag(change.flag, change.placed);
        }
        Some(Applied {
            session,
            record,
            settle,
        })
    }

    /// Recién quitado el fondo, devuelve al perfil lo que Windows vaya borrando. `true` si al acabar
    /// no falta nada.
    fn keep_profile(&self) -> bool {
        let profile = self.profile();
        if profile.is_empty() {
            return true;
        }
        let end = Instant::now() + PROFILE_WATCH;
        loop {
            let complete = match self.system.wallpaper() {
                Some(current) if current.is_empty() => self.give_back(&profile),
                // Alguien eligió otro fondo, o Windows no lo quitó: no hay nada que devolver.
                Some(_) => return true,
                None => false,
            };
            // Un fallo pasajero, como un archivo que Windows aún está borrando, se reintenta.
            if Instant::now() >= end {
                return complete;
            }
            thread::sleep(PROFILE_POLL);
        }
    }

    /// Devuelve los datos del perfil que falten. `true` si no falta ninguno.
    fn give_back(&self, profile: &ProfileData) -> bool {
        let system = &self.system;
        let mut complete = true;
        for (name, data) in &profile.files {
            complete &= system.add_profile_file(name, data);
        }
        for value in &profile.values {
            complete &= system.add_profile_value(value);
        }
        if !complete {
            return false;
        }
        // Al final: es lo que da por buenas las imágenes preparadas.
        match system.last_updated() {
            Ok(Some(LAST_UPDATED_NONE)) if profile.last_updated != Some(LAST_UPDATED_NONE) => {
                system.set_last_updated(profile.last_updated)
            }
            Ok(_) => true,
            Err(()) => false,
        }
    }

    /// Restaura lo aplicado por este proceso, salvo que otro objeto vivo lo necesite.
    fn restore(&self) {
        let mut applied = self.applied();
        if !self.unused() {
            return;
        }
        if let (Some(applied), Some(dir)) = (applied.take(), self.system.data_dir()) {
            // Sin el mutex se continúa de todos modos.
            let _mutex = self.system.lock(MUTEX_WAIT);
            self.undo(&dir, applied.session, applied.record, false);
        }
    }

    /// Revisa los archivos guardados y deshace los de dueños muertos.
    fn recover(&self) -> Recovered {
        let mut recovered = Recovered::default();
        let (Some(dir), Some(own)) = (self.system.data_dir(), self.system.session()) else {
            return recovered;
        };
        for (session, path) in saved_records(&dir) {
            match load(&path) {
                Loaded::Unreadable => {}
                Loaded::OtherVersion => recovered.other_version = true,
                Loaded::Damaged => discard(&dir, session),
                Loaded::Record(record) if self.owner_alive(&record.owner) => {
                    if record.has_transparency() {
                        recovered.pending.push(session);
                    }
                }
                // De otra sesión solo se puede devolver la transparencia, que es del perfil.
                Loaded::Record(record) => self.undo(&dir, session, record, session != own),
            }
        }
        recovered
    }

    /// Solo se llama sin nada aplicado por este proceso: un archivo propio es una restauración que
    /// quedó a medias, no un dueño vivo.
    fn owner_alive(&self, owner: &Owner) -> bool {
        if self.system.identity().as_ref() == Some(owner) {
            return false;
        }
        match self.system.process(owner.pid) {
            ProcessProbe::Missing => false,
            // Puede ser un proceso ajeno que recibió el PID del dueño muerto. Sin una lista fiable se
            // supone vivo: restaurar bajo un dueño vivo estropearía su sesión.
            ProcessProbe::Denied => self
                .system
                .listed_creation(owner.pid)
                .map_or(true, |created| created == Some(owner.created)),
            ProcessProbe::Open { created, exited } => created == owner.created && !exited,
        }
    }

    /// Restaura y deja en el archivo solo lo que falte; sin nada pendiente, lo borra.
    fn undo(&self, dir: &Path, session: u32, mut record: Record, only_transparency: bool) {
        let before = record.clone();
        record.changes.retain(|change| {
            (only_transparency && change.flag != Flag::Transparency) || !self.undo_change(change)
        });
        // Antes que el fondo, que puede esperar al Explorador: si el proceso muere ahí, queda todo
        // anotado.
        if record.is_empty() || record != before {
            save(dir, session, &record);
        }
        if before.has_transparency() && !record.has_transparency() {
            self.system.delete_run_once(session);
        }
        if !only_transparency
            && let Some(wallpaper) = &record.wallpaper
            && self.undo_wallpaper(wallpaper)
        {
            *self.profile() = ProfileData::default();
            record.wallpaper = None;
            save(dir, session, &record);
        }
    }

    /// `true` si no queda nada por hacer con el ajuste.
    fn undo_change(&self, change: &Change) -> bool {
        match self.system.flag(change.flag) {
            Some(current) if current == change.placed => {
                self.system.set_flag(change.flag, change.previous)
            }
            // El usuario lo cambió durante la sesión, o nunca se llegó a aplicar.
            Some(_) => true,
            None => false,
        }
    }

    /// Como `undo_change`: Awawa pone la ruta vacía. Con cualquier otra, incluida la previa, el fondo
    /// ya está visible, y releer el perfil podría deshacer una imagen por monitor elegida durante la
    /// sesión.
    fn undo_wallpaper(&self, saved: &SavedWallpaper) -> bool {
        match self.system.wallpaper() {
            Some(current) if current.is_empty() => {}
            Some(_) => return true,
            None => return false,
        }
        if !saved.monitors.is_empty() {
            match self.system.profile_has_image() {
                Ok(true) => {}
                // El usuario eligió un color sólido con el archivo aún pendiente.
                Ok(false) => return true,
                Err(()) => return false,
            }
        }
        // Solo el proceso que quitó el fondo tiene los datos. Si alguno no se puede devolver, el fondo
        // se repone igualmente.
        let profile = self.profile();
        if !profile.is_empty() {
            self.give_back(&profile);
        }
        if saved.monitors.is_empty() {
            return self.system.reload_wallpaper();
        }
        let (system, monitors) = (self.system.clone(), saved.monitors.clone());
        let outcomes = bounded(EXPLORER_WAIT, move || {
            system.set_monitor_wallpapers(&monitors)
        });
        let Some(outcomes) = outcomes.flatten() else {
            return false;
        };
        if outcomes.contains(&SetOutcome::Done) {
            true
        } else if outcomes.contains(&SetOutcome::Failed) {
            false
        } else {
            // Ya no existe ninguna de las imágenes: mejor la general que nada.
            self.system.reload_wallpaper()
        }
    }
}

// ------------------------------------------------------------------ sistema real

mod windows_desktop {
    use super::{
        Any, DesktopSystem, Duration, Flag, FlagValue, ListedMonitor, Monitor, Owner, Path,
        PathBuf, ProcessProbe, ProfileData, ProfileValue, SetOutcome, WallpaperInfo, Write, fs,
        read_plain, set_connected,
    };
    use std::ffi::c_void;
    use std::io::ErrorKind;

    use windows::Wdk::System::SystemInformation::{
        NtQuerySystemInformation, SystemProcessInformation,
    };
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA,
        ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, FILETIME, HANDLE, LPARAM,
        NTSTATUS, RECT, STATUS_INFO_LENGTH_MISMATCH, STATUS_SUCCESS, WAIT_ABANDONED, WAIT_OBJECT_0,
        WAIT_TIMEOUT, WPARAM,
    };
    use windows::Win32::Security::{
        EqualSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows::Win32::Storage::FileSystem::{MOVE_FILE_FLAGS, MoveFileExW};
    use windows::Win32::System::Com::{
        CLSCTX_ALL, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
        CoUninitialize,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, REG_DWORD, REG_SZ, REG_VALUE_TYPE,
        RRF_RT_REG_DWORD, RegCloseKey, RegDeleteKeyValueW, RegEnumValueW, RegGetValueW,
        RegOpenKeyExW, RegQueryValueExW, RegSetKeyValueW,
    };
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::{
        CreateMutexW, GetCurrentProcess, GetCurrentProcessId, GetProcessTimes, OpenProcess,
        OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, ReleaseMutex,
        WaitForSingleObject,
    };
    use windows::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION;
    use windows::Win32::UI::Shell::{DesktopWallpaper, IDesktopWallpaper};
    use windows::Win32::UI::WindowsAndMessaging::{
        ANIMATIONINFO, GetShellWindow, GetWindowThreadProcessId, HWND_BROADCAST, SPI_GETANIMATION,
        SPI_GETCLIENTAREAANIMATION, SPI_GETDESKWALLPAPER, SPI_GETDRAGFULLWINDOWS, SPI_GETUIEFFECTS,
        SPI_SETANIMATION, SPI_SETCLIENTAREAANIMATION, SPI_SETDESKWALLPAPER, SPI_SETDRAGFULLWINDOWS,
        SPI_SETUIEFFECTS, SYSTEM_PARAMETERS_INFO_ACTION, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
        SendNotifyMessageW, SystemParametersInfoW, WM_SETTINGCHANGE,
    };
    use windows::core::{HSTRING, PCWSTR, PWSTR, w};

    const MUTEX_NAME: PCWSTR = w!(r"Local\AwawaEscritorio");
    const PERSONALIZE: PCWSTR = w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    const ENABLE_TRANSPARENCY: PCWSTR = w!("EnableTransparency");
    const WALLPAPERS: PCWSTR = w!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Wallpapers");
    const LAST_UPDATED: PCWSTR = w!("LastUpdated");
    /// Topes, en bytes, de los datos del perfil que se guardan en memoria.
    const MAX_PROFILE_VALUE: usize = 64 * 1024;
    const MAX_PROFILE_FILE: u64 = 64 * 1024 * 1024;
    const MAX_PROFILE: u64 = 128 * 1024 * 1024;
    const RUN_ONCE: PCWSTR = w!(r"Software\Microsoft\Windows\CurrentVersion\RunOnce");
    /// Longitud máxima que Windows admite en una orden de `RunOnce`.
    const RUN_ONCE_MAX: usize = 260;
    const MAX_PATH: usize = 260;
    /// Veces que se pide la lista de procesos si Windows responde que no cabe.
    const LIST_ATTEMPTS: usize = 5;
    /// Holgura, en bytes, para los procesos que nacen entre una petición y la siguiente.
    const LIST_MARGIN: usize = 64 * 1024;
    /// `CreateTime` dentro de `Reserved1`: la estructura pública no lo declara.
    const LISTED_CREATED: usize = 24;
    /// Ni se escribe en el perfil ni se avisa a las demás ventanas.
    const NO_UPDATE: SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS = SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0);

    /// El escritorio de Windows de este proceso.
    pub(super) struct WindowsDesktop;

    /// Manejador propio; se cierra al soltarse.
    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            // SAFETY: manejador propio y válido, cerrado una sola vez aquí.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    /// Mutex con nombre ya obtenido por este hilo.
    pub(super) struct NamedMutex(OwnedHandle);

    impl NamedMutex {
        pub(super) fn acquire(name: PCWSTR, wait: Duration) -> Option<Self> {
            // SAFETY: `name` es una cadena ancha terminada en NUL; sin atributos de seguridad.
            let handle = OwnedHandle(unsafe { CreateMutexW(None, false, name) }.ok()?);
            // SAFETY: manejador de mutex válido, recién abierto.
            let result = unsafe { WaitForSingleObject(handle.0, wait.as_millis() as u32) };
            // Abandonado cuenta como obtenido: su dueño murió y este hilo pasa a poseerlo.
            (result == WAIT_OBJECT_0 || result == WAIT_ABANDONED).then(|| Self(handle))
        }
    }

    impl Drop for NamedMutex {
        fn drop(&mut self) {
            // SAFETY: lo obtuvo este mismo hilo en `acquire`; el manejador se cierra después.
            let _ = unsafe { ReleaseMutex(self.0.0) };
        }
    }

    fn created(process: HANDLE) -> Option<u64> {
        let (mut created, mut unused) = (FILETIME::default(), [FILETIME::default(); 3]);
        let [exit, kernel, user] = &mut unused;
        // SAFETY: manejador con permiso de consulta; los cuatro destinos son locales y válidos.
        unsafe { GetProcessTimes(process, &mut created, exit, kernel, user) }.ok()?;
        Some(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
    }

    pub(super) fn probe_process(pid: u32) -> ProcessProbe {
        // SAFETY: sin punteros; el manejador devuelto es propio.
        let opened = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                false,
                pid,
            )
        };
        let process = match opened {
            Ok(handle) => OwnedHandle(handle),
            Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => {
                return ProcessProbe::Missing;
            }
            Err(_) => return ProcessProbe::Denied,
        };
        let Some(created) = created(process.0) else {
            return ProcessProbe::Denied;
        };
        // SAFETY: manejador válido con permiso de espera.
        let exited = unsafe { WaitForSingleObject(process.0, 0) } != WAIT_TIMEOUT;
        ProcessProbe::Open { created, exited }
    }

    /// Lista de procesos de Windows. `query` llena el búfer e indica los bytes que ocupa la lista.
    pub(super) fn process_list(
        mut query: impl FnMut(&mut [u64], &mut u32) -> NTSTATUS,
    ) -> Result<Vec<u8>, ()> {
        let mut needed = 0u32;
        for _ in 0..LIST_ATTEMPTS {
            let mut buffer = vec![0u64; (needed as usize + LIST_MARGIN) / size_of::<u64>()];
            match query(&mut buffer, &mut needed) {
                STATUS_SUCCESS => {
                    let bytes = buffer.iter().flat_map(|word| word.to_ne_bytes());
                    return Ok(bytes.take(needed as usize).collect());
                }
                STATUS_INFO_LENGTH_MISMATCH => {}
                _ => return Err(()),
            }
        }
        Err(())
    }

    pub(super) fn query_processes(buffer: &mut [u64], needed: &mut u32) -> NTSTATUS {
        // SAFETY: `buffer` tiene los bytes indicados, escribibles y alineados a 8; `needed` es válido.
        unsafe {
            NtQuerySystemInformation(
                SystemProcessInformation,
                buffer.as_mut_ptr().cast(),
                size_of_val(buffer) as u32,
                needed,
            )
        }
    }

    /// Hora de creación de `pid` en `list`. `Ok(None)` si no está; `Err` si la lista está cortada.
    fn find_created(list: &[u8], pid: u32) -> Result<Option<u64>, ()> {
        let mut rest = list;
        loop {
            let entry = rest
                .get(..size_of::<SYSTEM_PROCESS_INFORMATION>())
                .ok_or(())?;
            // SAFETY: `entry` tiene el tamaño de la estructura, que admite cualquier contenido; se
            // copia sin exigir alineación y sus punteros no se siguen.
            let entry = unsafe {
                entry
                    .as_ptr()
                    .cast::<SYSTEM_PROCESS_INFORMATION>()
                    .read_unaligned()
            };
            if entry.UniqueProcessId.0 as usize == pid as usize {
                let created = entry.Reserved1[LISTED_CREATED..].first_chunk().ok_or(())?;
                return Ok(Some(u64::from_ne_bytes(*created)));
            }
            match entry.NextEntryOffset as usize {
                0 => return Ok(None),
                next => rest = rest.get(next..).ok_or(())?,
            }
        }
    }

    /// Como `find_created`, pero solo si la lista da a este proceso (`own`) su hora verdadera: el
    /// campo no está documentado y podría cambiar de sitio en otra versión de Windows.
    pub(super) fn listed_creation(list: &[u8], own: Owner, pid: u32) -> Result<Option<u64>, ()> {
        if find_created(list, own.pid)? != Some(own.created) {
            return Err(());
        }
        find_created(list, pid)
    }

    /// `TOKEN_USER` del proceso, alineado; el SID apunta dentro del propio búfer.
    fn token_user(process: HANDLE) -> Option<Vec<u64>> {
        let mut token = HANDLE::default();
        // SAFETY: manejador con permiso de consulta; `token` es un destino válido.
        unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.ok()?;
        let token = OwnedHandle(token);
        // TOKEN_USER (16 bytes) más el SID más largo (68 bytes).
        let mut buffer = vec![0u64; 16];
        let mut needed = 0u32;
        // SAFETY: `buffer` tiene los bytes indicados, escribibles y alineados.
        unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                Some(buffer.as_mut_ptr().cast()),
                size_of_val(buffer.as_slice()) as u32,
                &mut needed,
            )
        }
        .ok()?;
        Some(buffer)
    }

    /// `Err` si no se puede leer; `Ok(None)` si el valor no existe.
    fn read_dword(key: PCWSTR, name: PCWSTR) -> Result<Option<u32>, ()> {
        let mut value = 0u32;
        let mut size = size_of::<u32>() as u32;
        // SAFETY: `value` y `size` son destinos locales válidos para un DWORD (4 bytes).
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key,
                name,
                RRF_RT_REG_DWORD,
                None,
                Some((&mut value as *mut u32).cast()),
                Some(&mut size),
            )
        };
        if status.is_ok() {
            Ok(Some(value))
        } else if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
            Ok(None)
        } else {
            Err(())
        }
    }

    fn write_value(key: PCWSTR, name: PCWSTR, kind: REG_VALUE_TYPE, data: &[u8]) -> bool {
        // SAFETY: cadenas terminadas en NUL y `data` vivo con la longitud indicada.
        unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key,
                name,
                kind.0,
                Some(data.as_ptr().cast()),
                data.len() as u32,
            )
        }
        .is_ok()
    }

    fn delete_value(key: PCWSTR, name: PCWSTR) -> bool {
        // SAFETY: cadenas terminadas en NUL.
        unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key, name) }.is_ok()
    }

    /// Clave del registro del usuario, abierta para leer.
    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: clave propia y válida, cerrada una sola vez aquí.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }

    impl Key {
        fn open(path: &HSTRING) -> Option<Self> {
            let mut key = HKEY::default();
            // SAFETY: cadena terminada en NUL; `key` es un destino válido.
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path, None, KEY_QUERY_VALUE, &mut key) }
                .is_ok()
                .then(|| Self(key))
        }

        /// Tipo y contenido exactos. `Ok(None)` si no existe; `Err` si no se puede leer o no cabe.
        fn value(&self, name: &str) -> Result<Option<(u32, Vec<u8>)>, ()> {
            let mut kind = REG_VALUE_TYPE(0);
            let mut data = vec![0u8; MAX_PROFILE_VALUE];
            let mut size = data.len() as u32;
            // SAFETY: clave abierta; `data` tiene los bytes indicados y los demás destinos son válidos.
            let status = unsafe {
                RegQueryValueExW(
                    self.0,
                    &HSTRING::from(name),
                    None,
                    Some(&mut kind),
                    Some(data.as_mut_ptr()),
                    Some(&mut size),
                )
            };
            match status {
                ERROR_SUCCESS => {
                    data.truncate(size as usize);
                    Ok(Some((kind.0, data)))
                }
                ERROR_FILE_NOT_FOUND => Ok(None),
                _ => Err(()),
            }
        }

        fn value_names(&self) -> Option<Vec<String>> {
            let mut names = Vec::new();
            for index in 0.. {
                let mut name = [0u16; 64];
                let mut len = name.len() as u32;
                // SAFETY: clave abierta; `name` es escribible y tiene los caracteres indicados.
                let status = unsafe {
                    RegEnumValueW(
                        self.0,
                        index,
                        Some(PWSTR(name.as_mut_ptr())),
                        &mut len,
                        None,
                        None,
                        None,
                        None,
                    )
                };
                match status {
                    ERROR_SUCCESS => names.push(String::from_utf16_lossy(&name[..len as usize])),
                    // Un nombre tan largo no es de los que se buscan.
                    ERROR_MORE_DATA => {}
                    ERROR_NO_MORE_ITEMS => break,
                    _ => return None,
                }
            }
            Some(names)
        }
    }

    /// `true` si `name` es `prefix` seguido solo de cifras.
    fn is_numbered(name: &str, prefix: &str) -> bool {
        name.strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    }

    /// Dónde guarda Windows el fondo del usuario. Las pruebas usan una clave y una carpeta propias.
    pub(super) struct Profile {
        pub key: HSTRING,
        pub themes: PathBuf,
    }

    impl Profile {
        fn of_user() -> Option<Self> {
            let base = PathBuf::from(std::env::var_os("APPDATA")?);
            base.is_absolute().then(|| Self {
                key: HSTRING::from(r"Control Panel\Desktop"),
                themes: base.join(r"Microsoft\Windows\Themes"),
            })
        }

        pub(super) fn has_image(&self) -> Result<bool, ()> {
            let value = Key::open(&self.key).ok_or(())?.value("WallPaper")?;
            Ok(value.is_some_and(|(_, text)| text.iter().take(2).any(|b| *b != 0)))
        }

        pub(super) fn read(&self) -> Option<ProfileData> {
            let mut profile = ProfileData {
                last_updated: self.last_updated().ok()?,
                ..Default::default()
            };
            let key = Key::open(&self.key)?;
            let mut free = MAX_PROFILE;
            for name in key.value_names()? {
                if is_numbered(&name, "TranscodedImageCache_") {
                    let (kind, data) = key.value(&name).ok()??;
                    free = free.checked_sub(data.len() as u64)?;
                    profile.values.push(ProfileValue { name, kind, data });
                }
            }
            // Solo sirve para reconocer la imagen general: si no se puede leer, no se reconoce.
            if let Ok(Some((_, data))) = key.value("TranscodedImageCache") {
                profile.general = data;
            }
            let entries = match fs::read_dir(&self.themes) {
                Ok(entries) => entries,
                Err(e) if e.kind() == ErrorKind::NotFound => return Some(profile),
                Err(_) => return None,
            };
            for entry in entries {
                let entry = entry.ok()?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if is_numbered(&name, "Transcoded_") {
                    let limit = free.min(MAX_PROFILE_FILE);
                    let data = read_plain(&entry.path(), limit)?;
                    if data.len() as u64 > limit {
                        return None;
                    }
                    free -= data.len() as u64;
                    profile.files.push((name, data));
                }
            }
            Some(profile)
        }

        pub(super) fn add_file(&self, name: &str, data: &[u8]) -> bool {
            let path = self.themes.join(name);
            match fs::symlink_metadata(&path) {
                Ok(_) => return true,
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(_) => return false,
            }
            // Nombre fijo: si el proceso muere a medias, la vez siguiente lo reemplaza.
            let temp = self.themes.join("awawa-fondo.tmp");
            let _ = fs::remove_file(&temp);
            let added = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp)
                .and_then(|mut file| {
                    file.write_all(data)?;
                    file.sync_all()
                })
                .is_ok()
                && rename_new(&temp, &path);
            if !added {
                let _ = fs::remove_file(&temp);
            }
            // Pudo aparecer mientras tanto: entonces vale ese.
            added || fs::symlink_metadata(&path).is_ok()
        }

        pub(super) fn add_value(&self, value: &ProfileValue) -> bool {
            let Some(key) = Key::open(&self.key) else {
                return false;
            };
            let name = HSTRING::from(&value.name);
            match key.value(&value.name) {
                Ok(Some(_)) => true,
                Ok(None) => write_value(
                    PCWSTR(self.key.as_ptr()),
                    PCWSTR(name.as_ptr()),
                    REG_VALUE_TYPE(value.kind),
                    &value.data,
                ),
                Err(()) => false,
            }
        }

        pub(super) fn last_updated(&self) -> Result<Option<u32>, ()> {
            read_dword(PCWSTR(self.key.as_ptr()), LAST_UPDATED)
        }

        pub(super) fn set_last_updated(&self, value: Option<u32>) -> bool {
            let key = PCWSTR(self.key.as_ptr());
            match value {
                Some(n) => write_value(key, LAST_UPDATED, REG_DWORD, &n.to_ne_bytes()),
                None => delete_value(key, LAST_UPDATED),
            }
        }
    }

    /// Renombra sin reemplazar, al contrario que `fs::rename`.
    pub(super) fn rename_new(from: &Path, to: &Path) -> bool {
        let (from, to) = (HSTRING::from(from), HSTRING::from(to));
        // SAFETY: cadenas terminadas en NUL, vivas durante la llamada.
        unsafe { MoveFileExW(&from, &to, MOVE_FILE_FLAGS(0)) }.is_ok()
    }

    fn run_once_name(session: u32) -> HSTRING {
        HSTRING::from(format!("AwawaRestaurarEscritorio{session}"))
    }

    fn get_bool(action: SYSTEM_PARAMETERS_INFO_ACTION) -> Option<u32> {
        let mut value = 0i32;
        // SAFETY: estas consultas escriben un BOOL en `value`.
        unsafe {
            SystemParametersInfoW(action, 0, Some((&mut value as *mut i32).cast()), NO_UPDATE)
        }
        .ok()?;
        Some(u32::from(value != 0))
    }

    /// Ajustes que reciben el BOOL en el propio puntero.
    fn set_bool(action: SYSTEM_PARAMETERS_INFO_ACTION, value: u32) -> bool {
        let value = value as usize as *mut c_void;
        // SAFETY: Windows toma el valor del puntero y no lo desreferencia.
        unsafe { SystemParametersInfoW(action, 0, Some(value), NO_UPDATE) }.is_ok()
    }

    fn animation_info(value: u32) -> ANIMATIONINFO {
        ANIMATIONINFO {
            cbSize: size_of::<ANIMATIONINFO>() as u32,
            iMinAnimate: value as i32,
        }
    }

    fn animation(action: SYSTEM_PARAMETERS_INFO_ACTION, info: &mut ANIMATIONINFO) -> bool {
        let size = info.cbSize;
        let info = (info as *mut ANIMATIONINFO).cast();
        // SAFETY: `info` apunta a una estructura válida del tamaño indicado.
        unsafe { SystemParametersInfoW(action, size, Some(info), NO_UPDATE) }.is_ok()
    }

    /// Cierra COM en el hilo que lo inició.
    struct ComApartment;

    impl Drop for ComApartment {
        fn drop(&mut self) {
            // SAFETY: equilibra el `CoInitializeEx` correcto de este mismo hilo.
            unsafe { CoUninitialize() };
        }
    }

    /// Copia y libera una cadena devuelta por COM.
    fn com_text(text: PWSTR) -> Option<String> {
        if text.is_null() {
            return None;
        }
        // SAFETY: cadena terminada en NUL que entregó COM; se copia antes de liberarla una sola vez.
        unsafe {
            let copy = text.to_string().ok();
            CoTaskMemFree(Some(text.0.cast()));
            copy
        }
    }

    /// Según el área que da Windows. Enumera también monitores que ya no están: no tienen área, o no
    /// reconoce su identificador. Otro error no dice si está.
    pub(super) fn is_connected(area: windows::core::Result<RECT>) -> Option<bool> {
        match area {
            Ok(r) => Some(r.right > r.left && r.bottom > r.top),
            Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => Some(false),
            Err(_) => None,
        }
    }

    fn listed_monitors(desktop: &IDesktopWallpaper) -> Option<Vec<ListedMonitor>> {
        let mut monitors = Vec::new();
        // SAFETY: interfaz válida en este hilo; las cadenas que se pasan viven durante cada llamada.
        unsafe {
            for index in 0..desktop.GetMonitorDevicePathCount().ok()? {
                let id = com_text(desktop.GetMonitorDevicePathAt(index).ok()?)?;
                let connected = is_connected(desktop.GetMonitorRECT(&HSTRING::from(&id)));
                monitors.push((id, connected));
            }
        }
        Some(monitors)
    }

    /// Monitores conectados con su imagen, y si existe el archivo.
    fn connected_monitors(desktop: &IDesktopWallpaper) -> Option<Vec<(Monitor, bool)>> {
        let mut monitors = Vec::new();
        for (id, connected) in listed_monitors(desktop)? {
            if connected == Some(true) {
                // SAFETY: interfaz válida en este hilo; la cadena vive durante la llamada.
                let image = unsafe { desktop.GetWallpaper(&HSTRING::from(&id)) };
                let image = com_text(image.ok()?)?;
                let exists = Path::new(&image).is_file();
                monitors.push((Monitor { id, image }, exists));
            }
        }
        Some(monitors)
    }

    /// Avisa del cambio de transparencia sin esperar a las ventanas. El registro ya está escrito: si
    /// el aviso no sale no hay nada que reintentar.
    fn notify_colors() {
        // SAFETY: la cadena es estática; Windows la copia para las ventanas de otros procesos.
        let _ = unsafe {
            SendNotifyMessageW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                WPARAM(0),
                LPARAM(w!("ImmersiveColorSet").0 as isize),
            )
        };
    }

    impl DesktopSystem for WindowsDesktop {
        fn data_dir(&self) -> Option<PathBuf> {
            let base = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
            base.is_absolute().then(|| base.join("Awawa"))
        }

        fn session(&self) -> Option<u32> {
            let mut session = 0u32;
            // SAFETY: `session` es un destino local válido.
            unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) }.ok()?;
            Some(session)
        }

        fn identity(&self) -> Option<Owner> {
            // SAFETY: sin parámetros; el pseudomanejador no se cierra.
            let (pid, process) = unsafe { (GetCurrentProcessId(), GetCurrentProcess()) };
            created(process).map(|created| Owner { pid, created })
        }

        fn process(&self, pid: u32) -> ProcessProbe {
            probe_process(pid)
        }

        fn listed_creation(&self, pid: u32) -> Result<Option<u64>, ()> {
            let own = self.identity().ok_or(())?;
            listed_creation(&process_list(query_processes)?, own, pid)
        }

        fn lock(&self, wait: Duration) -> Option<Box<dyn Any>> {
            Some(Box::new(NamedMutex::acquire(MUTEX_NAME, wait)?))
        }

        fn own_desktop(&self) -> bool {
            let mut pid = 0u32;
            // SAFETY: con una ventana nula `GetWindowThreadProcessId` falla y deja `pid` en 0.
            unsafe { GetWindowThreadProcessId(GetShellWindow(), Some(&mut pid)) };
            if pid == 0 {
                return false;
            }
            // SAFETY: sin punteros; el manejador devuelto es propio.
            let shell = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) };
            let Ok(shell) = shell.map(OwnedHandle) else {
                return false;
            };
            // SAFETY: pseudomanejador de este proceso, siempre válido.
            let own = token_user(unsafe { GetCurrentProcess() });
            let (Some(own), Some(shell)) = (own, token_user(shell.0)) else {
                return false;
            };
            // SAFETY: ambos búferes contienen un TOKEN_USER válido cuyo SID vive dentro de ellos.
            unsafe {
                let own = &*own.as_ptr().cast::<TOKEN_USER>();
                let shell = &*shell.as_ptr().cast::<TOKEN_USER>();
                EqualSid(own.User.Sid, shell.User.Sid).is_ok()
            }
        }

        fn wallpaper_info(&self) -> Option<WallpaperInfo> {
            let background_type = read_dword(WALLPAPERS, w!("BackgroundType")).ok()?;
            // SAFETY: inicia COM en este hilo; `_com` lo cierra al salir, después de la interfaz.
            unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }
                .ok()
                .ok()?;
            let _com = ComApartment;
            // SAFETY: COM está iniciado en este hilo; solo se consulta, y la cadena devuelta, que
            // puede ser nula, se lee antes de liberarla una sola vez.
            unsafe {
                let desktop: IDesktopWallpaper =
                    CoCreateInstance(&DesktopWallpaper, None, CLSCTX_ALL).ok()?;
                let path = desktop.GetWallpaper(PCWSTR::null()).ok()?;
                let single_image = !path.is_null() && !path.is_empty();
                CoTaskMemFree(Some(path.0.cast()));
                let mut info = WallpaperInfo {
                    single_image,
                    status: desktop.GetStatus().ok()?.0,
                    background_type,
                    monitors: Vec::new(),
                };
                if !info.returns_with_profile() {
                    info.monitors = connected_monitors(&desktop)?;
                }
                Some(info)
            }
        }

        fn wallpaper(&self) -> Option<String> {
            let mut path = [0u16; MAX_PATH];
            // SAFETY: `path` es escribible y tiene los caracteres indicados.
            unsafe {
                SystemParametersInfoW(
                    SPI_GETDESKWALLPAPER,
                    path.len() as u32,
                    Some(path.as_mut_ptr().cast()),
                    NO_UPDATE,
                )
            }
            .ok()?;
            let len = path.iter().position(|c| *c == 0)?;
            String::from_utf16(&path[..len]).ok()
        }

        fn remove_wallpaper(&self) -> bool {
            let mut empty = [0u16; 1];
            let empty = empty.as_mut_ptr().cast();
            // SAFETY: cadena ancha vacía terminada en NUL, viva durante la llamada.
            unsafe { SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, Some(empty), NO_UPDATE) }
                .is_ok()
        }

        fn reload_wallpaper(&self) -> bool {
            // SAFETY: el puntero nulo pide releer el fondo del perfil.
            unsafe { SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, None, NO_UPDATE) }.is_ok()
        }

        fn set_monitor_wallpapers(&self, monitors: &[Monitor]) -> Option<Vec<SetOutcome>> {
            // SAFETY: inicia COM en este hilo; `_com` lo cierra al salir, después de la interfaz.
            unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }
                .ok()
                .ok()?;
            let _com = ComApartment;
            // SAFETY: COM está iniciado en este hilo.
            let desktop: IDesktopWallpaper =
                unsafe { CoCreateInstance(&DesktopWallpaper, None, CLSCTX_ALL) }.ok()?;
            let gone = [ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND].map(|e| e.to_hresult());
            let set = |m: &Monitor| {
                let (id, image) = (HSTRING::from(&m.id), HSTRING::from(&m.image));
                // SAFETY: interfaz válida; cadenas terminadas en NUL, vivas durante la llamada.
                match unsafe { desktop.SetWallpaper(&id, &image) } {
                    Ok(()) => SetOutcome::Done,
                    Err(e) if gone.contains(&e.code()) => SetOutcome::Gone,
                    Err(_) => SetOutcome::Failed,
                }
            };
            Some(set_connected(monitors, &listed_monitors(&desktop)?, set))
        }

        fn profile_has_image(&self) -> Result<bool, ()> {
            Profile::of_user().ok_or(())?.has_image()
        }

        fn profile_data(&self) -> Option<ProfileData> {
            Profile::of_user()?.read()
        }

        fn add_profile_file(&self, name: &str, data: &[u8]) -> bool {
            Profile::of_user().is_some_and(|p| p.add_file(name, data))
        }

        fn add_profile_value(&self, value: &ProfileValue) -> bool {
            Profile::of_user().is_some_and(|p| p.add_value(value))
        }

        fn last_updated(&self) -> Result<Option<u32>, ()> {
            Profile::of_user().ok_or(())?.last_updated()
        }

        fn set_last_updated(&self, value: Option<u32>) -> bool {
            Profile::of_user().is_some_and(|p| p.set_last_updated(value))
        }

        fn flag(&self, flag: Flag) -> Option<FlagValue> {
            let value = match flag {
                Flag::WindowAnimation => {
                    let mut info = animation_info(0);
                    animation(SPI_GETANIMATION, &mut info).then_some(info.iMinAnimate as u32)
                }
                Flag::ClientAreaAnimation => get_bool(SPI_GETCLIENTAREAANIMATION),
                Flag::UiEffects => get_bool(SPI_GETUIEFFECTS),
                Flag::DragFullWindows => get_bool(SPI_GETDRAGFULLWINDOWS),
                Flag::Transparency => {
                    let value = read_dword(PERSONALIZE, ENABLE_TRANSPARENCY).ok()?;
                    return Some(value.map_or(FlagValue::Absent, FlagValue::Number));
                }
            };
            value.map(FlagValue::Number)
        }

        fn set_flag(&self, flag: Flag, value: FlagValue) -> bool {
            if flag == Flag::Transparency {
                let (key, name) = (PERSONALIZE, ENABLE_TRANSPARENCY);
                let written = match value {
                    FlagValue::Absent => delete_value(key, name),
                    FlagValue::Number(n) => write_value(key, name, REG_DWORD, &n.to_ne_bytes()),
                };
                if written {
                    notify_colors();
                }
                return written;
            }
            let FlagValue::Number(number) = value else {
                return false;
            };
            match flag {
                Flag::WindowAnimation => animation(SPI_SETANIMATION, &mut animation_info(number)),
                Flag::ClientAreaAnimation => set_bool(SPI_SETCLIENTAREAANIMATION, number),
                Flag::UiEffects => set_bool(SPI_SETUIEFFECTS, number),
                // SAFETY: este ajuste recibe el valor en `uiParam`, sin puntero.
                Flag::DragFullWindows => unsafe {
                    SystemParametersInfoW(SPI_SETDRAGFULLWINDOWS, number, None, NO_UPDATE).is_ok()
                },
                Flag::Transparency => false,
            }
        }

        fn create_run_once(&self, session: u32) -> bool {
            let Ok(exe) = std::env::current_exe() else {
                return false;
            };
            let Some(exe) = exe.to_str() else {
                return false;
            };
            let command: Vec<u16> = format!("\"{exe}\" --restore-desktop\0")
                .encode_utf16()
                .collect();
            let bytes: Vec<u8> = command.iter().flat_map(|c| c.to_ne_bytes()).collect();
            let name = run_once_name(session);
            command.len() <= RUN_ONCE_MAX
                && write_value(RUN_ONCE, PCWSTR(name.as_ptr()), REG_SZ, &bytes)
        }

        fn delete_run_once(&self, session: u32) {
            let name = run_once_name(session);
            delete_value(RUN_ONCE, PCWSTR(name.as_ptr()));
        }
    }
}

// ------------------------------------------------------------------ sistema simulado

/// Solo pruebas: el módulo de este proceso trabaja contra un escritorio simulado, con todo activo.
/// Los cambios se anotan en `dir\registro.txt` y el archivo de valores previos va en `dir\Awawa`.
#[cfg(any(test, feature = "test-support"))]
pub fn install_simulated(dir: &Path) {
    let system = simulated::SimDesktop {
        world: Arc::default(),
        dir: dir.join("Awawa"),
        log_file: Some(dir.join("registro.txt")),
        owner: Owner {
            pid: std::process::id(),
            created: 1,
        },
        session: 1,
    };
    assert!(
        TUNER.set(Tuner::new(Box::new(system))).is_ok(),
        "el modulo ya estaba en uso"
    );
}

#[cfg(any(test, feature = "test-support"))]
mod simulated {
    use super::*;
    use std::collections::{BTreeSet, HashMap};

    pub(super) const WALLPAPER: &str = r"C:\fondos\mi foto ñ.jpg";

    /// Valor del perfil con la forma del real: cabecera, ruta de la imagen e identificador.
    pub(super) fn cached(image: &str, id: &str) -> Vec<u8> {
        let mut data = vec![0u8; 800];
        data[..24].fill(0xDA);
        for (start, text) in [(24, image), (544, id)] {
            let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            data[start..start + bytes.len()].copy_from_slice(&bytes);
        }
        data
    }

    pub(super) fn lock(world: &Mutex<World>) -> MutexGuard<'_, World> {
        let mut world = world.lock().unwrap_or_else(|p| p.into_inner());
        world.advance();
        world
    }

    /// Estado de Windows, compartido por los procesos simulados.
    pub(super) struct World {
        pub wallpaper: String,
        pub profile_wallpaper: String,
        pub info: Option<WallpaperInfo>,
        pub flags: HashMap<Flag, FlagValue>,
        /// Ajustes cuya escritura se rechaza.
        pub rejected: Vec<Flag>,
        pub rejects_run_once: bool,
        pub run_once: BTreeSet<u32>,
        pub own_desktop: bool,
        pub mutex_busy: bool,
        pub processes: HashMap<u32, ProcessProbe>,
        /// Hora de creación por PID en la lista de procesos; `Err` si no es fiable.
        pub listed: Result<HashMap<u32, u64>, ()>,
        pub wallpaper_unreadable: bool,
        pub profile: ProfileData,
        pub profile_unreadable: bool,
        /// Solo al devolver los datos: al leer el perfil vale `profile_unreadable`.
        pub last_updated_unreadable: bool,
        /// Cuándo borra Windows los datos del perfil, desde que se quita el fondo.
        pub erases: Vec<Duration>,
        erase_at: Vec<Instant>,
        pub erased_last_updated: Option<u32>,
        /// Archivo que Windows crea por su cuenta tras borrar.
        pub reappears: Option<(String, Vec<u8>)>,
        pub rejects_removal: bool,
        /// Escrituras en el perfil que aún se rechazarán.
        pub rejected_additions: usize,
        /// Resultado de reponer un monitor, si no es el normal.
        pub set_outcomes: HashMap<String, SetOutcome>,
        pub explorer_gone: bool,
        /// Si cada monitor está conectado, cuando no lo está o no se sabe.
        pub connections: HashMap<String, Option<bool>>,
        /// El archivo de valores previos, y si había `RunOnce`, en cada petición de reponer el fondo.
        pub at_explorer: Vec<(String, bool)>,
        /// Operación que tarda en volver.
        pub hang: Option<(&'static str, Duration)>,
        pub log: Vec<String>,
    }

    impl Default for World {
        fn default() -> Self {
            Self {
                wallpaper: WALLPAPER.to_string(),
                profile_wallpaper: WALLPAPER.to_string(),
                info: Some(WallpaperInfo {
                    single_image: true,
                    status: 1,
                    background_type: Some(0),
                    monitors: Vec::new(),
                }),
                flags: FLAGS.map(|f| (f, FlagValue::Number(1))).into(),
                rejected: Vec::new(),
                rejects_run_once: false,
                run_once: BTreeSet::new(),
                own_desktop: true,
                mutex_busy: false,
                processes: HashMap::new(),
                listed: Ok(HashMap::new()),
                wallpaper_unreadable: false,
                profile: ProfileData::default(),
                profile_unreadable: false,
                last_updated_unreadable: false,
                erases: vec![Duration::ZERO],
                erase_at: Vec::new(),
                erased_last_updated: Some(LAST_UPDATED_NONE),
                reappears: None,
                rejects_removal: false,
                rejected_additions: 0,
                set_outcomes: HashMap::new(),
                explorer_gone: false,
                connections: HashMap::new(),
                at_explorer: Vec::new(),
                hang: None,
                log: Vec::new(),
            }
        }
    }

    impl World {
        /// Pone al día lo que Windows hace por su cuenta.
        fn advance(&mut self) {
            let (now, pending) = (Instant::now(), self.erase_at.len());
            self.erase_at.retain(|time| *time > now);
            if self.erase_at.len() < pending && self.wallpaper.is_empty() {
                self.erase();
            }
        }

        pub fn erase(&mut self) {
            if !self.profile.is_empty() {
                self.profile.values.clear();
                self.profile.files = self.reappears.take().into_iter().collect();
                self.profile.last_updated = self.erased_last_updated;
            }
        }

        fn show_general(&mut self) {
            self.wallpaper = self.profile_wallpaper.clone();
            if let Some(info) = self.info.as_mut().filter(|i| !i.returns_with_profile()) {
                info.single_image = true;
                for (monitor, _) in &mut info.monitors {
                    monitor.image = self.profile_wallpaper.clone();
                }
            }
        }

        /// Como `SetWallpaper`: los demás monitores muestran la general, y el perfil guarda la imagen.
        fn show(&mut self, new: &Monitor) {
            if self.wallpaper.is_empty() {
                self.show_general();
            }
            self.wallpaper = new.image.clone();
            let info = self.info.as_mut().unwrap();
            info.single_image = false;
            let mut monitors = info.monitors.iter_mut();
            let (monitor, _) = monitors.find(|(m, _)| m.id == new.id).unwrap();
            monitor.image = new.image.clone();

            let ProfileData { values, files, .. } = &mut self.profile;
            let known = values.iter().position(|v| has_text(&v.data, &new.id));
            let suffix = match known {
                Some(i) => values
                    .remove(i)
                    .name
                    .split_off("TranscodedImageCache_".len()),
                None => format!("{:03}", values.len()),
            };
            values.push(ProfileValue {
                name: format!("TranscodedImageCache_{suffix}"),
                kind: 3,
                data: cached(&new.image, &new.id),
            });
            files.retain(|(name, _)| !name.ends_with(&suffix));
            files.push((format!("Transcoded_{suffix}"), new.image.clone().into()));
            self.sort_profile();
        }

        fn sort_profile(&mut self) {
            self.profile.values.sort_by(|a, b| a.name.cmp(&b.name));
            self.profile.files.sort();
        }

        fn rejects_addition(&mut self) -> bool {
            let rejected = self.rejected_additions > 0;
            self.rejected_additions = self.rejected_additions.saturating_sub(1);
            rejected
        }
    }

    /// Un proceso sobre ese Windows.
    pub(super) struct SimDesktop {
        pub world: Arc<Mutex<World>>,
        pub dir: PathBuf,
        pub log_file: Option<PathBuf>,
        pub owner: Owner,
        pub session: u32,
    }

    impl SimDesktop {
        fn world(&self) -> MutexGuard<'_, World> {
            lock(&self.world)
        }

        fn note_explorer(&self) {
            let saved = fs::read_to_string(record_path(&self.dir, self.session));
            let mut world = self.world();
            let run_once = !world.run_once.is_empty();
            world
                .at_explorer
                .push((saved.unwrap_or_default(), run_once));
        }

        fn hang(&self, operation: &str) {
            let hang = self.world().hang.filter(|(name, _)| *name == operation);
            if let Some((_, time)) = hang {
                thread::sleep(time);
            }
        }

        fn log(&self, line: String) {
            if let Some(path) = &self.log_file {
                let mut file = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .unwrap();
                writeln!(file, "{line}").unwrap();
            }
            self.world().log.push(line);
        }

        /// Un cambio en el escritorio exige que el archivo de valores previos ya exista.
        fn log_change(&self, line: String) {
            if !record_path(&self.dir, self.session).exists() {
                self.log("cambio sin archivo".to_string());
            }
            self.log(line);
        }
    }

    impl DesktopSystem for SimDesktop {
        fn data_dir(&self) -> Option<PathBuf> {
            Some(self.dir.clone())
        }
        fn session(&self) -> Option<u32> {
            Some(self.session)
        }
        fn identity(&self) -> Option<Owner> {
            Some(self.owner)
        }
        fn process(&self, pid: u32) -> ProcessProbe {
            let probe = self.world().processes.get(&pid).copied();
            probe.unwrap_or(ProcessProbe::Missing)
        }
        fn listed_creation(&self, pid: u32) -> Result<Option<u64>, ()> {
            let listed = self.world().listed.clone()?;
            Ok(listed.get(&pid).copied())
        }
        fn lock(&self, wait: Duration) -> Option<Box<dyn Any>> {
            if self.world().mutex_busy {
                thread::sleep(wait);
                return None;
            }
            Some(Box::new(()))
        }
        fn own_desktop(&self) -> bool {
            self.world().own_desktop
        }
        fn wallpaper_info(&self) -> Option<WallpaperInfo> {
            self.hang("explorador");
            let world = self.world();
            let mut info = world.info.clone()?;
            if world.wallpaper.is_empty() {
                // Con el fondo quitado, el Explorador no dice cuál había.
                (info.single_image, info.status) = (false, 0);
                for (monitor, exists) in &mut info.monitors {
                    (monitor.image, *exists) = (String::new(), false);
                }
            }
            Some(info)
        }
        fn wallpaper(&self) -> Option<String> {
            let world = self.world();
            (!world.wallpaper_unreadable).then(|| world.wallpaper.clone())
        }
        fn remove_wallpaper(&self) -> bool {
            if self.world().rejects_removal {
                return false;
            }
            self.log_change("fondo quitado".to_string());
            let mut world = self.world();
            world.wallpaper.clear();
            let now = Instant::now();
            world.erase_at = world.erases.iter().map(|delay| now + *delay).collect();
            true
        }
        fn reload_wallpaper(&self) -> bool {
            self.note_explorer();
            self.log_change("fondo repuesto".to_string());
            self.world().show_general();
            true
        }
        fn set_monitor_wallpapers(&self, monitors: &[Monitor]) -> Option<Vec<SetOutcome>> {
            self.note_explorer();
            self.hang("monitores");
            if self.world().explorer_gone {
                return None;
            }
            self.log_change("monitores repuestos".to_string());
            let mut world = self.world();
            let mut listed = Vec::new();
            for (Monitor { id, .. }, _) in &world.info.as_ref()?.monitors {
                let connected = world.connections.get(id).copied().unwrap_or(Some(true));
                listed.push((id.clone(), connected));
            }
            let is_connected = |id: &str| listed.contains(&(id.to_string(), Some(true)));
            let set = |m: &Monitor| {
                if !is_connected(&m.id) {
                    return SetOutcome::Failed;
                }
                if let Some(outcome) = world.set_outcomes.get(&m.id) {
                    return *outcome;
                }
                world.show(m);
                SetOutcome::Done
            };
            Some(set_connected(monitors, &listed, set))
        }
        fn profile_has_image(&self) -> Result<bool, ()> {
            let world = self.world();
            if world.profile_unreadable {
                return Err(());
            }
            Ok(!world.profile_wallpaper.is_empty())
        }
        fn profile_data(&self) -> Option<ProfileData> {
            let world = self.world();
            (!world.profile_unreadable).then(|| world.profile.clone())
        }
        fn add_profile_file(&self, name: &str, data: &[u8]) -> bool {
            if self.world().profile.files.iter().any(|(n, _)| n == name) {
                return true;
            }
            if self.world().rejects_addition() {
                return false;
            }
            self.log_change(format!("archivo {name}"));
            let mut world = self.world();
            world.profile.files.push((name.to_string(), data.to_vec()));
            world.sort_profile();
            true
        }
        fn add_profile_value(&self, value: &ProfileValue) -> bool {
            let exists = |v: &ProfileValue| v.name == value.name;
            if self.world().profile.values.iter().any(exists) {
                return true;
            }
            if self.world().rejects_addition() {
                return false;
            }
            self.log_change(format!("valor {}", value.name));
            let mut world = self.world();
            world.profile.values.push(value.clone());
            world.sort_profile();
            true
        }
        fn last_updated(&self) -> Result<Option<u32>, ()> {
            let world = self.world();
            if world.last_updated_unreadable {
                return Err(());
            }
            Ok(world.profile.last_updated)
        }
        fn set_last_updated(&self, value: Option<u32>) -> bool {
            self.log_change(format!("LastUpdated {value:?}"));
            self.world().profile.last_updated = value;
            true
        }
        fn flag(&self, flag: Flag) -> Option<FlagValue> {
            self.world().flags.get(&flag).copied()
        }
        fn set_flag(&self, flag: Flag, value: FlagValue) -> bool {
            self.hang(flag.name());
            if self.world().rejected.contains(&flag) {
                return false;
            }
            self.log_change(format!("{} {value:?}", flag.name()));
            self.world().flags.insert(flag, value);
            true
        }
        fn create_run_once(&self, session: u32) -> bool {
            self.hang("runonce");
            let mut world = self.world();
            !world.rejects_run_once && world.run_once.insert(session)
        }
        fn delete_run_once(&self, session: u32) {
            self.world().run_once.remove(&session);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::simulated::{SimDesktop, WALLPAPER, World, cached, lock};
    use super::*;

    const ON: FlagValue = FlagValue::Number(1);

    /// Windows simulado con su carpeta temporal.
    struct Sim {
        world: Arc<Mutex<World>>,
        root: PathBuf,
    }

    impl Sim {
        fn new(test: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("awawa-escritorio-{test}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir(&root).unwrap();
            Self {
                world: Arc::default(),
                root,
            }
        }

        fn world(&self) -> MutexGuard<'_, World> {
            lock(&self.world)
        }

        fn dir(&self) -> PathBuf {
            self.root.join("Awawa")
        }

        fn file(&self, session: u32) -> PathBuf {
            record_path(&self.dir(), session)
        }

        /// Proceso vivo en la sesión `session`.
        fn process(&self, pid: u32, session: u32) -> Arc<Tuner> {
            let created = u64::from(pid) * 10;
            let probe = ProcessProbe::Open {
                created,
                exited: false,
            };
            self.world().processes.insert(pid, probe);
            Tuner::new(Box::new(SimDesktop {
                world: self.world.clone(),
                dir: self.dir(),
                log_file: None,
                owner: Owner { pid, created },
                session,
            }))
        }

        /// Aplica desde un proceso que muere sin restaurar.
        fn crashed(&self, pid: u32, session: u32, recovery: LogonRecovery) {
            std::mem::forget(self.process(pid, session).optimize(recovery));
            assert!(self.file(session).exists());
            self.world().processes.remove(&pid);
        }

        fn flag(&self, flag: Flag) -> FlagValue {
            self.world().flags[&flag]
        }

        fn set(&self, flag: Flag, value: FlagValue) {
            self.world().flags.insert(flag, value);
        }

        fn assert_optimized(&self) {
            assert_eq!(self.world().wallpaper, "");
            for flag in FLAGS {
                assert_eq!(self.flag(flag), OFF, "{flag:?}");
            }
        }

        /// Todo como al principio y sin rastros.
        fn assert_untouched(&self) {
            assert_eq!(self.world().wallpaper, WALLPAPER);
            for flag in FLAGS {
                assert_eq!(self.flag(flag), ON, "{flag:?}");
            }
            assert!(!self.dir().exists(), "quedo la carpeta");
            assert!(self.world().run_once.is_empty(), "quedo RunOnce");
        }
    }

    impl Drop for Sim {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    use LogonRecovery::{RunOnce, Service};

    // -------------------------------------------------------------- aplicar y restaurar

    #[test]
    fn aplica_guardando_antes_y_restaura_al_soltar() {
        let sim = Sim::new("ciclo");
        let start = Instant::now();
        let tuning = sim.process(10, 1).optimize(RunOnce);
        assert!(start.elapsed() >= WALLPAPER_SETTLE, "sin espera del fondo");
        sim.assert_optimized();
        assert!(sim.file(1).exists());
        assert!(sim.world().run_once.contains(&1));
        assert_eq!(
            sim.world().log,
            [
                "fondo quitado",
                "animacion-ventanas Number(0)",
                "animacion-controles Number(0)",
                "efectos Number(0)",
                "arrastre Number(0)",
                "transparencia Number(0)",
            ]
        );
        drop(tuning);
        sim.assert_untouched();
        let log = sim.world().log.clone();
        assert!(!log.contains(&"cambio sin archivo".to_string()), "{log:?}");
    }

    #[test]
    fn lo_ya_desactivado_no_se_toca() {
        let sim = Sim::new("desactivado");
        sim.set(Flag::DragFullWindows, OFF);
        sim.set(Flag::Transparency, FlagValue::Absent);
        let tuning = sim.process(10, 1).optimize(RunOnce);
        sim.assert_optimized();
        drop(tuning);
        assert_eq!(sim.flag(Flag::DragFullWindows), OFF);
        assert_eq!(sim.flag(Flag::Transparency), FlagValue::Absent);
        assert_eq!(sim.flag(Flag::UiEffects), ON);
    }

    #[test]
    fn sin_nada_activo_no_deja_rastro() {
        let sim = Sim::new("nada");
        sim.world().info = None;
        for flag in FLAGS {
            sim.set(flag, OFF);
        }
        let _tuning = sim.process(10, 1).optimize(RunOnce);
        assert!(sim.world().log.is_empty());
        assert!(!sim.dir().exists());
        assert!(sim.world().run_once.is_empty());
    }

    #[test]
    fn lo_que_el_usuario_cambia_durante_la_sesion_se_respeta() {
        let sim = Sim::new("usuario");
        sim.set(Flag::Transparency, FlagValue::Absent);
        let tuning = sim.process(10, 1).optimize(RunOnce);
        sim.world().wallpaper = "otro.jpg".to_string();
        sim.set(Flag::Transparency, ON);
        sim.set(Flag::WindowAnimation, FlagValue::Number(7));
        drop(tuning);
        assert_eq!(sim.world().wallpaper, "otro.jpg");
        assert_eq!(sim.flag(Flag::Transparency), ON);
        assert_eq!(sim.flag(Flag::WindowAnimation), FlagValue::Number(7));
        assert_eq!(sim.flag(Flag::DragFullWindows), ON);
        assert!(!sim.dir().exists());
        assert!(sim.world().run_once.is_empty());
    }

    #[test]
    fn si_el_fondo_previo_ya_esta_visible_no_se_relee_el_perfil() {
        let reloaded = |sim: &Sim| sim.world().log.contains(&"fondo repuesto".to_string());

        // El usuario lo vuelve a elegir durante la sesion.
        let sim = Sim::new("fondo-previo");
        let tuning = sim.process(10, 1).optimize(RunOnce);
        sim.world().wallpaper = WALLPAPER.to_string();
        drop(tuning);
        assert!(!reloaded(&sim));
        sim.assert_untouched();

        // Al recuperar, Windows ya lo habia devuelto (reinicio).
        sim.crashed(10, 1, RunOnce);
        sim.world().wallpaper = WALLPAPER.to_string();
        sim.process(20, 1).recover_bounded(false);
        assert!(!reloaded(&sim));
        sim.assert_untouched();
    }

    #[test]
    fn si_windows_rechaza_un_ajuste_se_aplican_los_demas() {
        let sim = Sim::new("rechazo");
        sim.world().rejected = vec![Flag::UiEffects];
        let tuning = sim.process(10, 1).optimize(RunOnce);
        assert_eq!(sim.flag(Flag::UiEffects), ON);
        assert_eq!(sim.flag(Flag::DragFullWindows), OFF);
        assert_eq!(sim.flag(Flag::Transparency), OFF);
        drop(tuning);
        sim.assert_untouched();
    }

    #[test]
    fn si_el_explorador_no_responde_el_fondo_no_se_toca() {
        let sim = Sim::new("explorador");
        sim.world().hang = Some(("explorador", Duration::from_secs(5)));
        let start = Instant::now();
        let _tuning = sim.process(10, 1).optimize(RunOnce);
        assert!(start.elapsed() < Duration::from_millis(2500));
        assert_eq!(sim.world().wallpaper, WALLPAPER);
        assert_eq!(sim.flag(Flag::DragFullWindows), OFF);
    }

    #[test]
    fn sin_escritorio_de_la_misma_cuenta_no_se_aplica() {
        let sim = Sim::new("otra-cuenta");
        sim.world().own_desktop = false;
        let _tuning = sim.process(10, 1).optimize(RunOnce);
        sim.assert_untouched();
    }

    #[test]
    fn un_fondo_con_caracteres_de_control_no_se_quita() {
        let sim = Sim::new("control");
        // Un salto de linea romperia el archivo de valores previos.
        let path = "C:\\fondos\\foto\nfin";
        sim.world().wallpaper = path.to_string();
        let _tuning = sim.process(10, 1).optimize(RunOnce);
        assert_eq!(sim.world().wallpaper, path);
        assert_eq!(sim.flag(Flag::DragFullWindows), OFF);
    }

    #[test]
    fn si_no_se_puede_guardar_no_se_cambia_nada() {
        let sim = Sim::new("sin-archivo");
        // Un archivo ocupa el lugar de la carpeta.
        fs::write(sim.dir(), "").unwrap();
        drop(sim.process(10, 1).optimize(RunOnce));
        assert!(sim.world().log.is_empty());
        assert!(sim.world().run_once.is_empty());
    }

    #[test]
    fn no_se_sigue_un_punto_de_reanalisis() {
        let sim = Sim::new("union");
        let target = sim.root.join("destino");
        fs::create_dir(&target).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([sim.dir(), target.clone()])
            .output()
            .unwrap();
        assert!(made.status.success());
        drop(sim.process(10, 1).optimize(RunOnce));
        assert!(sim.world().log.is_empty());
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
    }

    /// Marca `path`, sin borrar su contenido, como punto de reanalisis de un fabricante cualquiera:
    /// a diferencia de un enlace simbolico, no exige privilegios.
    fn mark_reparse_point(path: &Path) {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::IO::DeviceIoControl;
        use windows::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;

        // REPARSE_GUID_DATA_BUFFER: etiqueta, longitud de los datos, reserva, GUID y datos.
        let mut data = [0u8; 28];
        data[0] = 0x42;
        data[4] = 4;
        data[8..24].fill(0xA5);
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        let mut returned = 0u32;
        // SAFETY: manejador abierto para escritura; `data` y `returned` viven durante la llamada.
        unsafe {
            DeviceIoControl(
                HANDLE(file.as_raw_handle()),
                FSCTL_SET_REPARSE_POINT,
                Some(data.as_ptr().cast()),
                data.len() as u32,
                None,
                0,
                Some(&mut returned),
                None,
            )
        }
        .unwrap();
    }

    #[test]
    fn un_archivo_que_es_punto_de_reanalisis_ni_se_lee_ni_se_toca() {
        let check = |sim: &Sim| {
            let changes = sim.world().log.len();
            sim.process(20, 1).recover_bounded(false);
            assert_eq!(sim.world().log.len(), changes);
            sim.assert_optimized();
            assert!(fs::symlink_metadata(sim.file(1)).is_ok());
        };

        let sim = Sim::new("archivo-reanalisis");
        sim.crashed(10, 1, RunOnce);
        mark_reparse_point(&sim.file(1));
        check(&sim);

        let sim = Sim::new("archivo-enlace");
        sim.crashed(10, 1, RunOnce);
        let target = sim.root.join("destino");
        fs::rename(sim.file(1), &target).unwrap();
        if let Err(e) = std::os::windows::fs::symlink_file(&target, sim.file(1)) {
            // Exige modo de desarrollador o privilegio.
            eprintln!("AVISO: no se pudo crear el enlace simbolico ({e}); ese caso no se probo");
            return;
        }
        check(&sim);
    }

    #[test]
    fn sin_run_once_la_transparencia_no_se_toca() {
        let sim = Sim::new("sin-runonce");
        sim.world().rejects_run_once = true;
        let tuning = sim.process(10, 1).optimize(RunOnce);
        assert_eq!(sim.flag(Flag::Transparency), ON);
        assert_eq!(sim.flag(Flag::DragFullWindows), OFF);
        assert_eq!(sim.world().wallpaper, "");
        drop(tuning);
        sim.assert_untouched();
    }

    #[test]
    fn con_el_servicio_no_se_crea_run_once() {
        let sim = Sim::new("servicio");
        let tuning = sim.process(10, 1).optimize(Service);
        sim.assert_optimized();
        assert!(sim.world().run_once.is_empty());
        drop(tuning);
        sim.assert_untouched();
    }

    #[test]
    fn un_bloqueo_al_aplicar_no_impide_la_sesion() {
        let sim = Sim::new("bloqueo");
        sim.world().hang = Some(("runonce", Duration::from_secs(4)));
        let start = Instant::now();
        let tuning = sim.process(10, 1).optimize(RunOnce);
        assert!(start.elapsed() < Duration::from_millis(3700));
        // Lo que se aplique tarde tambien se restaura.
        drop(tuning);
        sim.assert_untouched();
    }

    // -------------------------------------------------------------- fondo con otras configuraciones

    const GENERAL: &str = r"C:\fondos\general.jpg";
    const IMAGES: [&str; 2] = [r"C:\fondos\mar.jpg", r"C:\fondos\monte ñ.jpg"];
    const IDS: [&str; 2] = [
        r"\\?\DISPLAY#AAA0001#5&1&0&UID1#{e6f07b5f}",
        r"\\?\DISPLAY#BBB0002#5&1&0&UID2#{e6f07b5f}",
    ];

    fn profile_of(images: [&str; 2], own: [bool; 2]) -> ProfileData {
        let mut profile = ProfileData {
            last_updated: Some(7),
            general: cached(GENERAL, ""),
            ..Default::default()
        };
        for i in (0..2).filter(|i| own[*i]) {
            profile.values.push(ProfileValue {
                name: format!("TranscodedImageCache_{i:03}"),
                kind: 3,
                data: cached(images[i], IDS[i]),
            });
            let file = (format!("Transcoded_{i:03}"), images[i].into());
            profile.files.push(file);
        }
        profile
    }

    impl Sim {
        /// Una imagen por monitor; solo la de los `own` es propia en el perfil.
        fn per_monitor(test: &str, images: [&str; 2], own: [bool; 2]) -> Self {
            let sim = Self::new(test);
            let monitor = |i: usize| Monitor {
                id: IDS[i].to_string(),
                image: images[i].to_string(),
            };
            {
                let mut world = sim.world();
                world.wallpaper = images[usize::from(own[1])].to_string();
                world.profile_wallpaper = GENERAL.to_string();
                world.profile = profile_of(images, own);
                world.info = Some(WallpaperInfo {
                    single_image: false,
                    status: 1,
                    background_type: Some(0),
                    monitors: vec![(monitor(0), true), (monitor(1), true)],
                });
            }
            sim
        }

        fn slideshow(test: &str) -> Self {
            let sim = Self::per_monitor(test, IMAGES, [true, true]);
            {
                let mut world = sim.world();
                world.profile_wallpaper = world.wallpaper.clone();
                world.info = Some(WallpaperInfo {
                    single_image: false,
                    status: 3,
                    background_type: Some(2),
                    monitors: Vec::new(),
                });
            }
            sim
        }

        fn with_info(test: &str, change: impl FnOnce(&mut WallpaperInfo)) -> Self {
            let sim = Self::new(test);
            change(sim.world().info.as_mut().unwrap());
            sim
        }

        /// Lo que se ve y lo que dice el perfil.
        fn desktop(&self) -> String {
            let w = self.world();
            format!(
                "{:?} {:?} {:?} {:?}",
                w.wallpaper, w.profile_wallpaper, w.profile, w.info
            )
        }

        fn logged(&self, line: &str) -> bool {
            self.world().log.iter().any(|l| l == line)
        }

        /// El fondo sigue a la vista y lo demás está optimizado.
        fn assert_only_the_rest(&self) {
            assert_ne!(self.world().wallpaper, "");
            for flag in FLAGS {
                assert_eq!(self.flag(flag), OFF, "{flag:?}");
            }
            let saved = fs::read_to_string(self.file(1)).unwrap();
            assert!(!saved.contains("fondo"), "{saved}");
            assert!(saved.contains("transparencia"), "{saved}");
        }

        /// Todo restaurado, sin archivo ni `RunOnce`.
        fn assert_restored(&self, desktop: &str) {
            assert_eq!(self.desktop(), desktop);
            for flag in FLAGS {
                assert_eq!(self.flag(flag), ON, "{flag:?}");
            }
            assert!(!self.dir().exists(), "quedo la carpeta");
            assert!(self.world().run_once.is_empty(), "quedo RunOnce");
        }
    }

    #[test]
    fn el_fondo_se_quita_y_vuelve_igual_con_cualquier_configuracion() {
        let sims = [
            Sim::new("una-imagen"),
            Sim::slideshow("presentacion"),
            // Contenido destacado, aunque no haya ruta sin monitor.
            Sim::with_info("destacado", |info| {
                info.single_image = false;
                info.background_type = Some(BACKGROUND_SPOTLIGHT);
            }),
            Sim::per_monitor("por-monitor", IMAGES, [true, true]),
            Sim::per_monitor("misma-por-monitor", [IMAGES[0]; 2], [true, true]),
            Sim::per_monitor("solo-primero", [IMAGES[0], GENERAL], [true, false]),
            Sim::per_monitor("solo-segundo", [GENERAL, IMAGES[1]], [false, true]),
        ];
        for sim in sims {
            let case = sim.root.display().to_string();
            let desktop = sim.desktop();
            let profile = sim.world().profile.clone();
            let tuning = sim.process(10, 1).optimize(RunOnce);
            sim.assert_optimized();
            assert_eq!(sim.world().profile, profile, "{case}: durante la sesion");
            drop(tuning);
            assert!(!sim.logged("cambio sin archivo"), "{case}");
            sim.assert_restored(&desktop);
        }
    }

    #[test]
    fn sin_fondo_visible_o_sin_saber_reponerlo_no_se_quita() {
        let per_monitor = |test: &str| Sim::per_monitor(test, IMAGES, [true, true]);
        let missing_image = per_monitor("sin-imagen");
        missing_image.world().info.as_mut().unwrap().monitors[1].1 = false;
        // Cada imagen esta en el perfil, pero en el valor del otro monitor.
        let swapped = per_monitor("cruzadas");
        swapped.world().profile = profile_of([IMAGES[1], IMAGES[0]], [true, true]);
        // Uno coincide y el otro muestra la general teniendo imagen propia.
        let one_differs = per_monitor("uno-distinto");
        one_differs.world().info.as_mut().unwrap().monitors[1]
            .0
            .image = GENERAL.to_string();
        // La general del perfil no es la que se ve.
        let other_general = Sim::per_monitor("otra-general", IMAGES, [true, false]);
        // La ruta que se ve es el principio de la del perfil.
        let prefix = per_monitor("prefijo");
        prefix.world().info.as_mut().unwrap().monitors[0].0.image = r"C:\fondos\mar".to_string();
        let no_own = Sim::per_monitor("ninguna-propia", [GENERAL; 2], [false, false]);
        let blank = per_monitor("monitor-sin-imagen");
        blank.world().info.as_mut().unwrap().monitors[1].0.image = String::new();
        // Al reponer se tomaria por un color solido elegido por el usuario.
        let no_path = per_monitor("wallpaper-vacio");
        no_path.world().profile_wallpaper = String::new();
        let unreadable = per_monitor("perfil-ilegible");
        unreadable.world().profile_unreadable = true;
        let control = per_monitor("control-monitor");
        {
            let mut world = control.world();
            let id = "a\tb";
            world.info.as_mut().unwrap().monitors[0].0.id = id.to_string();
            world.profile.values[0].data = cached(IMAGES[0], id);
        }
        let remote = Sim::with_info("sesion-remota", |info| info.status = 5);
        let sims = [
            missing_image,
            swapped,
            one_differs,
            other_general,
            prefix,
            no_own,
            blank,
            no_path,
            unreadable,
            control,
            remote,
        ];
        for sim in sims {
            let desktop = sim.desktop();
            let tuning = sim.process(10, 1).optimize(RunOnce);
            assert!(!sim.logged("fondo quitado"), "{}", sim.root.display());
            sim.assert_only_the_rest();
            drop(tuning);
            sim.assert_restored(&desktop);
        }

        let no_wallpaper = Sim::new("sin-fondo");
        no_wallpaper.world().wallpaper.clear();
        drop(no_wallpaper.process(10, 1).optimize(RunOnce));
        assert!(!no_wallpaper.logged("fondo quitado"));
        assert!(!no_wallpaper.logged("fondo repuesto"));
    }

    #[test]
    fn si_no_cabe_en_el_archivo_el_fondo_no_se_quita() {
        let sim = Sim::per_monitor("no-cabe", IMAGES, [true, true]);
        {
            let mut world = sim.world();
            let id = "x".repeat(MAX_FILE_LEN as usize);
            let mut data = cached(IMAGES[0], "");
            data.extend(id.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
            world.profile.values[0].data = data;
            world.info.as_mut().unwrap().monitors[0].0.id = id;
        }
        let _tuning = sim.process(10, 1).optimize(RunOnce);
        sim.assert_only_the_rest();
    }

    /// El Explorador puede estar mostrando una sola imagen aunque el perfil tenga una por monitor.
    #[test]
    fn el_perfil_por_monitor_se_conserva_aunque_se_vea_una_sola_imagen() {
        let sim = Sim::per_monitor("se-ve-una", IMAGES, [true, true]);
        {
            let mut world = sim.world();
            world.wallpaper = GENERAL.to_string();
            let info = world.info.as_mut().unwrap();
            info.single_image = true;
            for (monitor, _) in &mut info.monitors {
                monitor.image = GENERAL.to_string();
            }
        }
        let desktop = sim.desktop();
        let tuning = sim.process(10, 1).optimize(RunOnce);
        sim.assert_optimized();
        drop(tuning);
        assert!(!sim.logged("monitores repuestos"));
        sim.assert_restored(&desktop);
    }

    #[test]
    fn lo_que_windows_borra_se_devuelve_cuando_lo_borre() {
        let late = Duration::from_millis(300);
        for erases in [vec![], vec![late], vec![Duration::ZERO, late]] {
            let sim = Sim::slideshow("borrados");
            sim.world().erases = erases.clone();
            let desktop = sim.desktop();
            let profile = sim.world().profile.clone();
            let tuning = sim.process(10, 1).optimize(RunOnce);
            let log = sim.world().log.clone();
            let given = log.iter().filter(|l| l.starts_with("valor"));
            assert_eq!(given.count(), 2 * erases.len(), "{erases:?}");
            assert_eq!(sim.world().profile, profile, "{erases:?}");
            drop(tuning);
            sim.assert_restored(&desktop);
        }
    }

    #[test]
    fn la_devolucion_va_en_orden_y_no_reemplaza_lo_que_reaparece() {
        let sim = Sim::slideshow("orden-devolucion");
        sim.world().reappears = Some(("Transcoded_000".to_string(), b"nueva".to_vec()));
        let _tuning = sim.process(10, 1).optimize(RunOnce);
        let world = sim.world();
        assert_eq!(
            world.log[1..5],
            [
                "archivo Transcoded_001",
                "valor TranscodedImageCache_000",
                "valor TranscodedImageCache_001",
                "LastUpdated Some(7)",
            ]
        );
        assert_eq!(world.profile.files[0].1, b"nueva");
    }

    #[test]
    fn last_updated_solo_se_devuelve_si_windows_lo_cambio() {
        // (antes, despues del borrado, al final)
        let none = Some(LAST_UPDATED_NONE);
        for (before, erased, expected) in [
            (Some(7), none, Some(7)),
            (None, none, None),
            (none, none, none),
            (Some(7), Some(9), Some(9)),
        ] {
            let sim = Sim::slideshow("last-updated");
            sim.world().profile.last_updated = before;
            sim.world().erased_last_updated = erased;
            let _tuning = sim.process(10, 1).optimize(RunOnce);
            assert_eq!(sim.world().profile.last_updated, expected);
            let given = sim.logged(&format!("LastUpdated {before:?}"));
            assert_eq!(given, erased == none && before != none);
        }
    }

    #[test]
    fn si_windows_rechaza_quitar_el_fondo_no_se_toca_el_perfil() {
        let sim = Sim::slideshow("rechaza-quitar");
        sim.world().rejects_removal = true;
        let desktop = sim.desktop();
        let tuning = sim.process(10, 1).optimize(RunOnce);
        assert_eq!(sim.flag(Flag::DragFullWindows), OFF);
        assert_eq!(sim.desktop(), desktop);
        drop(tuning);
        assert!(!sim.logged("fondo repuesto"));
        sim.assert_restored(&desktop);
    }

    #[test]
    fn si_los_datos_no_se_pueden_devolver_el_fondo_se_repone_enseguida() {
        for sim in [
            Sim::slideshow("no-devuelve"),
            Sim::per_monitor("no-devuelve-monitor", IMAGES, [true, true]),
        ] {
            sim.world().rejected_additions = usize::MAX;
            let process = sim.process(10, 1);
            let tuning = process.optimize(RunOnce);
            sim.assert_only_the_rest();
            assert!(process.profile().is_empty(), "datos sin uso en memoria");
            drop(tuning);
            assert_eq!(sim.flag(Flag::DragFullWindows), ON);
            assert!(!sim.dir().exists());
        }

        // Sin nada mas que optimizar no queda rastro.
        let sim = Sim::slideshow("no-devuelve-solo-fondo");
        sim.world().rejected_additions = usize::MAX;
        for flag in FLAGS {
            sim.set(flag, OFF);
        }
        let tuning = sim.process(10, 1).optimize(RunOnce);
        assert_ne!(sim.world().wallpaper, "");
        assert!(!sim.dir().exists());
        // Ni se borra despues el archivo de otro proceso.
        sim.world().rejected_additions = 0;
        let _other = sim.process(20, 1).optimize(RunOnce);
        assert!(sim.file(1).exists());
        drop(tuning);
        assert!(sim.file(1).exists());
    }

    #[test]
    fn si_last_updated_no_se_puede_leer_al_devolver_el_fondo_se_repone() {
        let sim = Sim::slideshow("last-updated-devolver");
        sim.world().last_updated_unreadable = true;
        let _tuning = sim.process(10, 1).optimize(RunOnce);
        sim.assert_only_the_rest();
    }

    #[test]
    fn si_no_se_puede_guardar_los_datos_del_perfil_no_quedan_en_memoria() {
        let sim = Sim::slideshow("sin-archivo-perfil");
        fs::write(sim.dir(), "").unwrap();
        let process = sim.process(10, 1);
        let _tuning = process.optimize(RunOnce);
        assert!(sim.world().log.is_empty());
        assert!(process.profile().is_empty());
    }

    #[test]
    fn un_fallo_pasajero_al_devolver_se_reintenta() {
        let sim = Sim::slideshow("devuelve-a-la-segunda");
        sim.world().rejected_additions = 3;
        let desktop = sim.desktop();
        let tuning = sim.process(10, 1).optimize(RunOnce);
        sim.assert_optimized();
        drop(tuning);
        sim.assert_restored(&desktop);
    }

    #[test]
    fn lo_que_desaparece_durante_la_sesion_se_devuelve_al_reponer() {
        let sim = Sim::slideshow("desaparece");
        let desktop = sim.desktop();
        let process = sim.process(10, 1);
        let tuning = process.optimize(RunOnce);
        sim.world().erase();
        drop(tuning);
        sim.assert_restored(&desktop);
        assert!(process.profile().is_empty(), "datos sin uso en memoria");
    }

    #[test]
    fn si_el_usuario_elige_otro_fondo_no_se_le_devuelve_el_perfil_anterior() {
        // Al elegir, Windows borra los datos de las imagenes anteriores.
        let choose = |sim: &Sim| {
            let mut world = sim.world();
            world.erase();
            world.wallpaper = "otro.jpg".to_string();
            world.profile_wallpaper = "otro.jpg".to_string();
        };
        let check = |sim: &Sim, tuning: DesktopTuning| {
            drop(tuning);
            let world = sim.world();
            assert_eq!(world.wallpaper, "otro.jpg");
            assert!(world.profile.is_empty());
            assert!(!sim.dir().exists());
        };
        for per_monitor in [true, false] {
            let new = |test: &str| match per_monitor {
                true => Sim::per_monitor(test, IMAGES, [true, true]),
                false => Sim::slideshow(test),
            };
            let sim = new("elige-despues");
            let tuning = sim.process(10, 1).optimize(RunOnce);
            choose(&sim);
            check(&sim, tuning);

            // Mientras aun se vigila el perfil.
            let sim = new("elige-enseguida");
            let process = sim.process(10, 1);
            let tuning = thread::scope(|s| {
                let tuning = s.spawn(|| process.optimize(RunOnce));
                thread::sleep(Duration::from_millis(200));
                assert_eq!(sim.world().wallpaper, "");
                choose(&sim);
                tuning.join().unwrap()
            });
            check(&sim, tuning);
        }
    }

    #[test]
    fn si_se_repone_algun_monitor_se_da_por_hecho() {
        for outcome in [SetOutcome::Gone, SetOutcome::Failed] {
            let sim = Sim::per_monitor("uno-falla", IMAGES, [true, true]);
            let profile = sim.world().profile.clone();
            let tuning = sim.process(10, 1).optimize(RunOnce);
            sim.world().set_outcomes = [(IDS[0].to_string(), outcome)].into();
            drop(tuning);
            assert_eq!(sim.world().wallpaper, IMAGES[1]);
            assert_eq!(sim.world().profile, profile);
            assert!(!sim.logged("fondo repuesto"));
            assert!(!sim.dir().exists());
        }
    }

    #[test]
    fn si_ya_no_existe_ninguna_imagen_se_muestra_la_general() {
        let sim = Sim::per_monitor("ninguna-existe", IMAGES, [true, true]);
        let profile = sim.world().profile.clone();
        let tuning = sim.process(10, 1).optimize(RunOnce);
        sim.world().set_outcomes = IDS.map(|id| (id.to_string(), SetOutcome::Gone)).into();
        drop(tuning);
        assert_eq!(sim.world().wallpaper, GENERAL);
        assert_eq!(sim.world().profile, profile);
        assert!(!sim.dir().exists());
    }

    /// Como se va un monitor: sigue en la lista sin area, o desaparece de ella.
    fn disconnect(sim: &Sim, id: &str, listed: bool) {
        let mut world = sim.world();
        if listed {
            world.connections.insert(id.to_string(), Some(false));
        } else {
            let info = world.info.as_mut().unwrap();
            info.monitors.retain(|(m, _)| m.id != id);
        }
    }

    #[test]
    fn si_se_desconecta_el_unico_monitor_con_imagen_propia_vuelve_la_general() {
        for listed in [true, false] {
            let sim = Sim::per_monitor("desconectado", [GENERAL, IMAGES[1]], [false, true]);
            let profile = sim.world().profile.clone();
            let process = sim.process(10, 1);
            let tuning = process.optimize(RunOnce);
            sim.assert_optimized();
            disconnect(&sim, IDS[1], listed);
            drop(tuning);
            assert_eq!(sim.world().wallpaper, GENERAL);
            assert_eq!(sim.world().profile, profile);
            assert!(!sim.dir().exists());
            // La sesion siguiente se optimiza.
            let tuning = process.optimize(RunOnce);
            sim.assert_optimized();
            drop(tuning);
            assert_eq!(sim.world().wallpaper, GENERAL);
            assert_eq!(sim.world().profile, profile);
        }
    }

    #[test]
    fn si_se_desconecta_un_monitor_los_demas_se_reponen() {
        for listed in [true, false] {
            let sim = Sim::per_monitor("otro-desconectado", IMAGES, [true, true]);
            let profile = sim.world().profile.clone();
            let tuning = sim.process(10, 1).optimize(RunOnce);
            disconnect(&sim, IDS[1], listed);
            drop(tuning);
            assert_eq!(sim.world().wallpaper, IMAGES[0]);
            assert_eq!(sim.world().profile, profile);
            assert!(!sim.logged("fondo repuesto"));
            assert!(!sim.dir().exists());
        }
    }

    #[test]
    fn con_un_monitor_desconectado_y_otro_que_falla_queda_pendiente() {
        let sim = Sim::per_monitor("falla-y-desconectado", IMAGES, [true, true]);
        let tuning = sim.process(10, 1).optimize(RunOnce);
        disconnect(&sim, IDS[1], true);
        sim.world().set_outcomes = [(IDS[0].to_string(), SetOutcome::Failed)].into();
        drop(tuning);
        assert_eq!(sim.world().wallpaper, "");
        assert!(sim.file(1).exists());
    }

    #[test]
    fn si_no_se_sabe_si_un_monitor_esta_conectado_se_reintenta() {
        let sim = Sim::per_monitor("no-se-sabe", [GENERAL, IMAGES[1]], [false, true]);
        let desktop = sim.desktop();
        let process = sim.process(10, 1);
        let tuning = process.optimize(RunOnce);
        sim.world().connections.insert(IDS[1].to_string(), None);
        drop(tuning);
        assert_eq!(sim.world().wallpaper, "");
        assert!(sim.file(1).exists());
        sim.world().connections.clear();
        process.recover_bounded(false);
        sim.assert_restored(&desktop);
    }

    #[test]
    fn un_error_pasajero_no_es_un_monitor_desconectado() {
        use super::windows_desktop::is_connected;
        use windows::Win32::Foundation::{E_FAIL, E_INVALIDARG, RECT};

        let area = |right, bottom| RECT {
            left: -1920,
            top: 0,
            right,
            bottom,
        };
        assert_eq!(is_connected(Ok(area(0, 1200))), Some(true));
        assert_eq!(is_connected(Ok(RECT::default())), Some(false));
        assert_eq!(is_connected(Ok(area(-1920, 1200))), Some(false));
        assert_eq!(is_connected(Ok(area(0, 0))), Some(false));
        assert_eq!(is_connected(Err(E_INVALIDARG.into())), Some(false));
        assert_eq!(is_connected(Err(E_FAIL.into())), None);
    }

    #[test]
    fn si_el_explorador_no_repone_los_monitores_queda_pendiente_y_se_reintenta() {
        let failed = |world: &mut World| {
            let outcomes = [SetOutcome::Gone, SetOutcome::Failed];
            world.set_outcomes = IDS.map(str::to_string).into_iter().zip(outcomes).collect();
        };
        // Cuando por fin vuelve, el tope ya vencio y no repone nada.
        let silent = |world: &mut World| {
            world.hang = Some(("monitores", Duration::from_millis(1500)));
            world.explorer_gone = true;
        };
        let without_com = |world: &mut World| world.explorer_gone = true;
        let unreadable = |world: &mut World| world.profile_unreadable = true;
        let failures: [&dyn Fn(&mut World); 4] = [&failed, &silent, &without_com, &unreadable];
        for fail in failures {
            let sim = Sim::per_monitor("reintento", IMAGES, [true, true]);
            let desktop = sim.desktop();
            let process = sim.process(10, 1);
            let tuning = process.optimize(RunOnce);
            fail(&mut sim.world());
            let start = Instant::now();
            drop(tuning);
            assert!(start.elapsed() < Duration::from_millis(1400));
            assert_eq!(sim.world().wallpaper, "");
            assert_eq!(sim.flag(Flag::Transparency), ON);
            assert!(sim.world().run_once.is_empty());
            let saved = fs::read_to_string(sim.file(1)).unwrap();
            assert!(saved.contains("monitor ") && !saved.contains("transparencia"));

            // Mientras siga pendiente no se vuelve a optimizar.
            sim.world().log.clear();
            let other = process.optimize(RunOnce);
            assert_eq!(sim.flag(Flag::DragFullWindows), ON);
            assert!(!sim.logged("fondo quitado"));
            drop(other);

            // El propio proceso conserva los datos del perfil para el reintento.
            {
                let mut world = sim.world();
                world.hang = None;
                world.set_outcomes.clear();
                world.explorer_gone = false;
                world.profile_unreadable = false;
                world.erase();
            }
            process.recover_bounded(false);
            sim.assert_restored(&desktop);
        }
    }

    #[test]
    fn con_color_solido_elegido_y_un_archivo_pendiente_no_se_toca_nada() {
        let sim = Sim::per_monitor("color-solido", IMAGES, [true, true]);
        let process = sim.process(10, 1);
        let tuning = process.optimize(RunOnce);
        sim.world().explorer_gone = true;
        drop(tuning);
        assert!(sim.file(1).exists());
        {
            let mut world = sim.world();
            world.explorer_gone = false;
            world.profile_wallpaper.clear();
            world.erase();
            world.log.clear();
        }
        process.recover_bounded(false);
        assert!(sim.world().log.is_empty(), "{:?}", sim.world().log);
        assert_eq!(sim.world().wallpaper, "");
        assert!(sim.world().profile.is_empty());
        assert!(!sim.dir().exists());
    }

    #[test]
    fn los_monitores_se_reponen_si_el_proceso_murio() {
        let sim = Sim::per_monitor("monitor-muerto", IMAGES, [true, true]);
        let desktop = sim.desktop();
        sim.crashed(10, 2, RunOnce);
        // Desde otra sesion de Windows solo vuelve la transparencia.
        sim.process(20, 1).recover_bounded(false);
        assert_eq!(sim.world().wallpaper, "");
        assert_eq!(sim.flag(Flag::Transparency), ON);
        assert!(!sim.logged("monitores repuestos"));
        sim.process(30, 2).recover_bounded(false);
        sim.assert_restored(&desktop);
    }

    #[test]
    fn al_recuperar_de_otro_proceso_no_se_toca_el_perfil() {
        let sim = Sim::slideshow("sin-datos");
        sim.crashed(10, 1, RunOnce);
        // Windows los borro de nuevo, y el proceso que los tenia ya no esta.
        sim.world().erase();
        sim.process(20, 1).recover_bounded(false);
        assert_ne!(sim.world().wallpaper, "");
        assert!(sim.world().profile.is_empty());
        let last_updated = sim.world().profile.last_updated;
        assert_eq!(last_updated, Some(LAST_UPDATED_NONE));
    }

    #[test]
    fn aplicar_tras_una_caida_vuelve_a_quitar_el_fondo_por_monitor() {
        let sim = Sim::per_monitor("caida-y-aplica", IMAGES, [true, true]);
        let desktop = sim.desktop();
        sim.crashed(10, 1, RunOnce);
        let tuning = sim.process(20, 1).optimize(RunOnce);
        sim.assert_optimized();
        drop(tuning);
        sim.assert_restored(&desktop);
    }

    #[test]
    fn al_explorador_se_le_espera_con_todo_lo_demas_restaurado_y_anotado() {
        for sim in [
            Sim::new("orden-una"),
            Sim::per_monitor("orden-monitor", IMAGES, [true, true]),
        ] {
            let tuning = sim.process(10, 1).optimize(RunOnce);
            drop(tuning);
            let world = sim.world();
            let [(saved, run_once)] = world.at_explorer.as_slice() else {
                panic!("{:?}", world.at_explorer);
            };
            assert!(saved.contains("fondo "), "{saved}");
            assert!(!saved.contains("transparencia"), "{saved}");
            assert!(!saved.contains("arrastre"), "{saved}");
            assert!(!run_once, "RunOnce");
        }
    }

    #[test]
    fn el_archivo_guarda_y_recupera_varios_monitores() {
        let record = Record {
            owner: Owner {
                pid: 10,
                created: 100,
            },
            wallpaper: Some(SavedWallpaper {
                path: IMAGES[1].to_string(),
                monitors: (0..2)
                    .map(|i| Monitor {
                        id: IDS[i].to_string(),
                        image: IMAGES[i].to_string(),
                    })
                    .collect(),
            }),
            changes: vec![Change {
                flag: Flag::Transparency,
                previous: FlagValue::Absent,
                placed: OFF,
            }],
        };
        let text = record.to_text();
        let body = text.split_once('\n').unwrap().1;
        assert_eq!(Record::parse(body), Some(record));
        // Una linea de monitor sin su fondo, o sin imagen, es un archivo danado.
        assert_eq!(Record::parse("dueno 10 100\nmonitor a\tb\nfin\n"), None);
        assert_eq!(
            Record::parse("dueno 10 100\nfondo a\nmonitor b\nfin\n"),
            None
        );
    }

    #[test]
    fn la_espera_larga_es_solo_con_presentacion() {
        let time = |sim: Sim| {
            let start = Instant::now();
            let _tuning = sim.process(10, 1).optimize(RunOnce);
            start.elapsed()
        };
        let one = time(Sim::new("espera-una"));
        assert!(one >= WALLPAPER_SETTLE && one < PROFILE_WATCH, "{one:?}");
        let monitors = time(Sim::per_monitor("espera-monitor", IMAGES, [true, true]));
        assert!(monitors >= Duration::from_millis(750), "{monitors:?}");
        assert!(monitors < Duration::from_millis(1400), "{monitors:?}");
        let slideshow = time(Sim::slideshow("espera-presentacion"));
        assert!(slideshow >= Duration::from_millis(1750), "{slideshow:?}");
    }

    #[test]
    fn el_texto_se_busca_alineado_y_completo() {
        let data = cached(IMAGES[0], IDS[0]);
        assert!(has_text(&data, IMAGES[0]) && has_text(&data, IDS[0]));
        assert!(!has_text(&data, r"C:\fondos\mar"), "sin terminador");
        assert!(!has_text(&data, &IMAGES[0].to_uppercase()));
        assert!(!has_text(&data, ""));
        assert!(!has_text(&data[1..], IMAGES[0]), "sin alinear");
        assert!(!has_text(&[], IMAGES[0]));
    }

    /// Clave y carpeta propias de la prueba, con la forma de las del perfil.
    struct TestProfile {
        profile: super::windows_desktop::Profile,
        _sim: Sim,
    }

    impl TestProfile {
        fn new(test: &str) -> Self {
            let sim = Sim::new(test);
            let key = format!(r"Software\AwawaPrueba-{test}-{}", std::process::id());
            let test = Self {
                profile: super::windows_desktop::Profile {
                    key: key.into(),
                    themes: sim.root.clone(),
                },
                _sim: sim,
            };
            // Crea la clave.
            assert!(test.profile.set_last_updated(Some(7)));
            test
        }

        fn add(&self, name: &str, kind: u32, data: &[u8]) -> bool {
            self.profile.add_value(&ProfileValue {
                name: name.to_string(),
                kind,
                data: data.to_vec(),
            })
        }
    }

    impl Drop for TestProfile {
        fn drop(&mut self) {
            use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteTreeW};
            // SAFETY: cadena terminada en NUL; la clave es solo de esta prueba.
            let _ = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, &self.profile.key) };
        }
    }

    #[test]
    fn el_perfil_se_lee_y_se_devuelve_de_verdad() {
        let test = TestProfile::new("perfil");
        let (profile, themes) = (&test.profile, &test.profile.themes);
        assert!(profile.read().unwrap().is_empty());
        assert_eq!(profile.has_image(), Ok(false), "sin WallPaper");
        assert!(test.add("WallPaper", 1, &[0, 0]));
        assert_eq!(profile.has_image(), Ok(false), "WallPaper vacio");

        let cache = cached(IMAGES[0], IDS[0]);
        assert!(test.add("TranscodedImageCache", 3, &cached(GENERAL, "")));
        assert!(test.add("TranscodedImageCache_000", 3, &cache));
        // El tipo se conserva, sea el que sea.
        assert!(test.add("TranscodedImageCache_001", 1, b"a\0\0\0"));
        // Nada de esto es del fondo.
        assert!(test.add("TranscodedImageCache_", 3, b"x"));
        assert!(test.add("TranscodedImageCache_0a", 3, b"x"));
        assert!(test.add(&"N".repeat(200), 3, b"x"));
        fs::write(themes.join("Transcoded_000"), b"imagen").unwrap();
        fs::write(themes.join("TranscodedWallpaper"), b"x").unwrap();

        let data = profile.read().unwrap();
        assert_eq!(data.last_updated, Some(7));
        assert_eq!(data.general, cached(GENERAL, ""));
        assert_eq!(
            data.files,
            [("Transcoded_000".to_string(), b"imagen".to_vec())]
        );
        let mut values = data.values.clone();
        values.sort_by(|a, b| a.name.cmp(&b.name));
        let value = |name: &str, kind, data: &[u8]| ProfileValue {
            name: name.to_string(),
            kind,
            data: data.to_vec(),
        };
        assert_eq!(
            values,
            [
                value("TranscodedImageCache_000", 3, &cache),
                value("TranscodedImageCache_001", 1, b"a\0\0\0"),
            ]
        );

        // Lo que existe no se reemplaza.
        assert!(test.add("TranscodedImageCache_000", 3, b"otro"));
        assert!(profile.add_file("Transcoded_000", b"otro"));
        assert_eq!(profile.read().unwrap(), data);

        // Lo que falta vuelve igual, aunque quedara un temporal abandonado.
        fs::remove_file(themes.join("Transcoded_000")).unwrap();
        fs::write(themes.join("awawa-fondo.tmp"), b"a medias").unwrap();
        assert!(profile.add_file("Transcoded_000", b"imagen"));
        assert!(!themes.join("awawa-fondo.tmp").exists());
        assert_eq!(profile.read().unwrap(), data);

        assert!(profile.set_last_updated(None));
        assert_eq!(profile.last_updated(), Ok(None));
        assert!(profile.set_last_updated(Some(LAST_UPDATED_NONE)));
        assert_eq!(profile.last_updated(), Ok(Some(LAST_UPDATED_NONE)));
    }

    #[test]
    fn has_image_reconoce_una_ruta() {
        let test = TestProfile::new("con-imagen");
        assert!(test.add("WallPaper", 1, &[b'C', 0, b':', 0, 0, 0]));
        assert_eq!(test.profile.has_image(), Ok(true));
    }

    #[test]
    fn renombrar_no_reemplaza() {
        use super::windows_desktop::rename_new;
        let sim = Sim::new("renombrar");
        let (from, to) = (sim.root.join("a"), sim.root.join("b"));
        fs::write(&from, b"a").unwrap();
        fs::write(&to, b"b").unwrap();
        assert!(!rename_new(&from, &to));
        assert_eq!(fs::read(&to).unwrap(), b"b");
        fs::remove_file(&to).unwrap();
        assert!(rename_new(&from, &to));
        assert_eq!(fs::read(&to).unwrap(), b"a");
    }

    #[test]
    fn un_perfil_ilegible_o_demasiado_grande_no_se_acepta() {
        let test = TestProfile::new("perfil-limites");
        let (profile, themes) = (&test.profile, &test.profile.themes);
        let sized = |name: &str, megabytes: u64, extra: u64| {
            let file = fs::File::create(themes.join(name)).unwrap();
            file.set_len(megabytes * 1024 * 1024 + extra).unwrap();
        };
        // 64 MB por archivo y 128 MB en total.
        sized("Transcoded_000", 64, 0);
        assert!(profile.read().is_some());
        sized("Transcoded_000", 64, 1);
        assert!(profile.read().is_none());
        sized("Transcoded_000", 64, 0);
        sized("Transcoded_001", 64, 0);
        assert!(profile.read().is_some());
        sized("Transcoded_002", 0, 1);
        assert!(profile.read().is_none());
        for name in ["Transcoded_001", "Transcoded_002"] {
            fs::remove_file(themes.join(name)).unwrap();
        }
        sized("Transcoded_000", 0, 1);
        assert!(profile.read().is_some());

        // Un archivo que es punto de reanalisis no se sigue.
        mark_reparse_point(&themes.join("Transcoded_000"));
        assert!(profile.read().is_none());
        fs::remove_file(themes.join("Transcoded_000")).unwrap();

        // 64 KB por valor.
        assert!(test.add("TranscodedImageCache_000", 3, &vec![1; 64 * 1024]));
        assert!(profile.read().is_some());
        assert!(test.add("TranscodedImageCache_001", 3, &vec![1; 64 * 1024 + 1]));
        assert!(profile.read().is_none());

        // `LastUpdated` de otro tipo existe, pero no se puede leer.
        let test = TestProfile::new("last-updated-ilegible");
        assert!(test.profile.set_last_updated(None));
        assert!(test.add("LastUpdated", 3, b"abc"));
        assert_eq!(test.profile.last_updated(), Err(()));
        assert!(test.profile.read().is_none());
    }

    // -------------------------------------------------------------- situaciones del archivo

    #[test]
    fn de_esta_sesion_con_dueno_vivo_no_se_aplica_ni_se_restaura() {
        let sim = Sim::new("vivo");
        let owner = sim.process(10, 1).optimize(RunOnce);
        let changes = sim.world().log.len();
        let other = sim.process(20, 1);
        other.recover_bounded(false);
        sim.assert_optimized();
        // El usuario reactiva un ajuste: queda algo que aplicar.
        sim.set(Flag::DragFullWindows, ON);
        drop(other.optimize(RunOnce));
        assert_eq!(sim.world().log.len(), changes);
        assert_eq!(sim.flag(Flag::DragFullWindows), ON);
        assert!(sim.file(1).exists());
        drop(owner);
        sim.assert_untouched();
    }

    #[test]
    fn un_dueno_inaccesible_cuenta_como_vivo_con_la_misma_hora_o_sin_lista_fiable() {
        for listed in [Ok([(10, 100)].into()), Err(())] {
            let sim = Sim::new("denegado");
            sim.crashed(10, 1, RunOnce);
            sim.world().processes.insert(10, ProcessProbe::Denied);
            sim.world().listed = listed;
            sim.process(20, 1).recover_bounded(false);
            sim.assert_optimized();
            assert!(sim.file(1).exists());
        }
    }

    #[test]
    fn un_pid_inaccesible_reutilizado_o_ausente_de_la_lista_es_un_dueno_muerto() {
        for listed in [Ok([(10, 999)].into()), Ok([(11, 100)].into())] {
            let sim = Sim::new("denegado-reutilizado");
            sim.crashed(10, 1, RunOnce);
            sim.world().processes.insert(10, ProcessProbe::Denied);
            sim.world().listed = listed;
            let process = sim.process(20, 1);
            process.recover_bounded(false);
            sim.assert_untouched();
            let tuning = process.optimize(RunOnce);
            sim.assert_optimized();
            drop(tuning);
            sim.assert_untouched();
        }
    }

    #[test]
    fn de_otra_sesion_con_pid_inaccesible_reutilizado_vuelve_la_transparencia() {
        let sim = Sim::new("otra-denegada");
        sim.crashed(10, 2, RunOnce);
        sim.world().processes.insert(10, ProcessProbe::Denied);
        sim.world().listed = Ok([(10, 999)].into());
        sim.process(20, 1).recover_bounded(true);
        assert_eq!(sim.flag(Flag::Transparency), ON);
        assert!(sim.world().run_once.is_empty());
    }

    #[test]
    fn de_esta_sesion_con_dueno_muerto_se_recupera_todo() {
        let reused = ProcessProbe::Open {
            created: 999,
            exited: false,
        };
        let exited = ProcessProbe::Open {
            created: 100,
            exited: true,
        };
        for probe in [ProcessProbe::Missing, reused, exited] {
            let sim = Sim::new("muerto");
            sim.crashed(10, 1, RunOnce);
            sim.world().processes.insert(10, probe);
            sim.process(20, 1).recover_bounded(false);
            sim.assert_untouched();
        }
    }

    #[test]
    fn la_recuperacion_solo_toca_lo_que_conserva_el_valor_de_awawa() {
        let sim = Sim::new("comparar");
        sim.crashed(10, 1, RunOnce);
        sim.world().wallpaper = "otro.jpg".to_string();
        sim.set(Flag::WindowAnimation, FlagValue::Number(7));
        sim.process(20, 1).recover_bounded(false);
        assert_eq!(sim.world().wallpaper, "otro.jpg");
        assert_eq!(sim.flag(Flag::WindowAnimation), FlagValue::Number(7));
        assert_eq!(sim.flag(Flag::Transparency), ON);
        assert!(!sim.dir().exists());
    }

    #[test]
    fn aplicar_empieza_por_recuperar() {
        let sim = Sim::new("recupera-y-aplica");
        sim.crashed(10, 1, RunOnce);
        let tuning = sim.process(20, 1).optimize(RunOnce);
        sim.assert_optimized();
        drop(tuning);
        sim.assert_untouched();
    }

    #[test]
    fn de_otra_sesion_con_dueno_vivo_no_se_toca() {
        let sim = Sim::new("otra-viva");
        let _owner = sim.process(10, 2).optimize(RunOnce);
        let saved = fs::read(sim.file(2)).unwrap();
        sim.process(20, 1).recover_bounded(false);
        sim.assert_optimized();
        assert_eq!(fs::read(sim.file(2)).unwrap(), saved);
    }

    #[test]
    fn de_otra_sesion_con_dueno_muerto_vuelve_solo_la_transparencia_y_una_vez() {
        let sim = Sim::new("otra-muerta");
        sim.crashed(10, 2, RunOnce);
        let other = sim.process(20, 1);
        other.recover_bounded(false);
        assert_eq!(sim.flag(Flag::Transparency), ON);
        assert_eq!(sim.flag(Flag::DragFullWindows), OFF);
        assert_eq!(sim.world().wallpaper, "");
        assert!(sim.world().run_once.is_empty());
        // El usuario la desactiva despues: no se repite.
        sim.set(Flag::Transparency, OFF);
        other.recover_bounded(false);
        assert_eq!(sim.flag(Flag::Transparency), OFF);
        // El resto queda para esa sesion.
        sim.process(30, 2).recover_bounded(false);
        assert_eq!(sim.world().wallpaper, WALLPAPER);
        assert_eq!(sim.flag(Flag::DragFullWindows), ON);
        assert_eq!(sim.flag(Flag::Transparency), OFF);
        assert!(!sim.dir().exists());
    }

    #[test]
    fn de_otra_sesion_sin_nada_mas_pendiente_se_borra() {
        let sim = Sim::new("otra-solo-transparencia");
        sim.world().info = None;
        for flag in FLAGS.into_iter().filter(|f| *f != Flag::Transparency) {
            sim.set(flag, OFF);
        }
        sim.crashed(10, 2, RunOnce);
        sim.process(20, 1).recover_bounded(false);
        assert_eq!(sim.flag(Flag::Transparency), ON);
        assert!(!sim.dir().exists());
    }

    #[test]
    fn un_archivo_danado_se_borra_sin_restaurar() {
        let sim = Sim::new("danado");
        sim.crashed(10, 1, RunOnce);
        let good = fs::read_to_string(sim.file(1)).unwrap();
        let mut long = good.clone();
        long.push_str(&"x".repeat(MAX_FILE_LEN as usize));
        for bad in [
            "",
            "cualquier cosa",
            good.strip_suffix("fin\n").unwrap(),
            &good.replace("arrastre", "desconocido"),
            &good.replace("dueno 10", "dueno x"),
            &long,
        ] {
            fs::write(sim.file(1), bad).unwrap();
            sim.process(20, 1).recover_bounded(false);
            assert!(!sim.dir().exists(), "{bad:?}");
            sim.assert_optimized();
            fs::create_dir(sim.dir()).unwrap();
        }
    }

    #[test]
    fn un_archivo_de_otra_version_ni_se_toca_ni_se_aplica() {
        for session in [1, 2] {
            let sim = Sim::new("version");
            fs::create_dir(sim.dir()).unwrap();
            fs::write(sim.file(session), "awawa-escritorio 2\nalgo nuevo\n").unwrap();
            let process = sim.process(20, 1);
            process.recover_bounded(false);
            drop(process.optimize(RunOnce));
            assert!(sim.world().log.is_empty());
            assert_eq!(
                fs::read_to_string(sim.file(session)).unwrap(),
                "awawa-escritorio 2\nalgo nuevo\n"
            );
        }
    }

    #[test]
    fn una_restauracion_a_medias_conserva_el_archivo_y_se_reintenta() {
        let sim = Sim::new("a-medias");
        let process = sim.process(10, 1);
        let tuning = process.optimize(RunOnce);
        sim.world().rejected = vec![Flag::Transparency, Flag::UiEffects];
        drop(tuning);
        assert_eq!(sim.world().wallpaper, WALLPAPER);
        assert_eq!(sim.flag(Flag::DragFullWindows), ON);
        assert_eq!(sim.flag(Flag::Transparency), OFF);
        assert!(sim.file(1).exists());
        assert!(sim.world().run_once.contains(&1), "aun hace falta");
        // El propio proceso, sin objetos vivos, no cuenta como dueno vivo.
        sim.world().rejected.clear();
        process.recover_bounded(false);
        sim.assert_untouched();
    }

    #[test]
    fn lo_que_no_se_puede_leer_al_restaurar_queda_pendiente() {
        let sim = Sim::new("ilegible");
        let process = sim.process(10, 1);
        let tuning = process.optimize(RunOnce);
        sim.world().flags.remove(&Flag::UiEffects);
        sim.world().wallpaper_unreadable = true;
        drop(tuning);
        assert_eq!(sim.flag(Flag::DragFullWindows), ON);
        // Vuelven a leerse, con el valor que puso Awawa.
        sim.set(Flag::UiEffects, OFF);
        sim.world().wallpaper_unreadable = false;
        process.recover_bounded(false);
        sim.assert_untouched();
    }

    #[test]
    fn no_se_recupera_lo_que_este_proceso_tiene_aplicado() {
        let sim = Sim::new("propio");
        let process = sim.process(10, 1);
        let tuning = process.optimize(RunOnce);
        process.recover_bounded(false);
        sim.assert_optimized();
        assert!(sim.file(1).exists());
        drop(tuning);
        sim.assert_untouched();
    }

    #[test]
    fn sin_transparencia_pendiente_no_se_vuelve_a_crear_run_once() {
        let sim = Sim::new("recrear-no");
        sim.set(Flag::Transparency, OFF);
        let _owner = sim.process(10, 1).optimize(RunOnce);
        assert!(sim.file(1).exists());
        sim.process(20, 2).recover_bounded(true);
        assert!(sim.world().run_once.is_empty());
    }

    #[test]
    fn si_el_dueno_sigue_vivo_restore_desktop_vuelve_a_crear_run_once() {
        let sim = Sim::new("recrear");
        let owner = sim.process(10, 1).optimize(RunOnce);
        // Windows la consume al ejecutarla.
        sim.world().run_once.clear();
        sim.process(20, 2).recover_bounded(false);
        assert!(sim.world().run_once.is_empty());
        sim.process(20, 2).recover_bounded(true);
        assert!(sim.world().run_once.contains(&1));
        drop(owner);
        sim.assert_untouched();
    }

    // -------------------------------------------------------------- exclusion y cierre

    #[test]
    fn sin_el_mutex_no_se_aplica_pero_si_se_restaura() {
        let sim = Sim::new("mutex");
        sim.world().mutex_busy = true;
        drop(sim.process(10, 1).optimize(RunOnce));
        assert!(sim.world().log.is_empty());
        sim.world().mutex_busy = false;
        let tuning = sim.process(10, 1).optimize(RunOnce);
        sim.assert_optimized();
        sim.world().mutex_busy = true;
        drop(tuning);
        sim.assert_untouched();
    }

    #[test]
    fn un_mutex_abandonado_cuenta_como_obtenido() {
        use super::windows_desktop::NamedMutex;
        use windows::core::{HSTRING, PCWSTR};

        let name = HSTRING::from(format!(r"Local\AwawaPrueba{}", std::process::id()));
        let acquire = |wait| NamedMutex::acquire(PCWSTR(name.as_ptr()), wait);
        let wait = Duration::from_millis(50);
        // Mantiene vivo el objeto del kernel entre hilos.
        drop(acquire(wait).unwrap());
        let (held_tx, held) = mpsc::channel();
        let (end, end_rx) = mpsc::channel::<()>();
        thread::scope(|s| {
            let holder = s.spawn(move || {
                // Muere sin soltarlo.
                std::mem::forget(acquire(wait).unwrap());
                held_tx.send(()).unwrap();
                let _ = end_rx.recv();
            });
            held.recv().unwrap();
            assert!(acquire(wait).is_none(), "ocupado");
            drop(end);
            holder.join().unwrap();
            assert!(acquire(wait).is_some(), "abandonado");
        });
    }

    #[test]
    fn la_sonda_de_procesos_distingue_vivo_terminado_e_inexistente() {
        use super::windows_desktop::probe_process;

        let own = probe_process(std::process::id());
        assert!(matches!(own, ProcessProbe::Open { exited: false, .. }));
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "exit"])
            .spawn()
            .unwrap();
        child.wait().unwrap();
        // `child` conserva el manejador: el PID aun no se reutiliza.
        let ended = probe_process(child.id());
        assert!(matches!(ended, ProcessProbe::Open { exited: true, .. }));
        assert_eq!(probe_process(u32::MAX - 3), ProcessProbe::Missing);
    }

    #[test]
    fn la_lista_de_procesos_da_la_hora_de_creacion_sin_abrirlos() {
        use super::windows_desktop::{
            WindowsDesktop, listed_creation, probe_process, process_list, query_processes,
        };

        let own = WindowsDesktop.identity().unwrap();
        assert_eq!(
            WindowsDesktop.listed_creation(own.pid),
            Ok(Some(own.created))
        );
        assert_eq!(WindowsDesktop.listed_creation(u32::MAX - 3), Ok(None));

        let denied: Vec<u32> = (4..4000)
            .step_by(4)
            .filter(|pid| probe_process(*pid) == ProcessProbe::Denied)
            .collect();
        let list = process_list(query_processes).unwrap();
        // Elevado puede no haber ninguno inaccesible.
        assert!(
            denied.is_empty()
                || denied
                    .iter()
                    .any(|pid| matches!(listed_creation(&list, own, *pid), Ok(Some(1..)))),
            "{denied:?}"
        );

        // Si la hora de este proceso no coincide, la lista no es fiable.
        let moved = Owner {
            created: own.created + 1,
            ..own
        };
        assert_eq!(listed_creation(&list, moved, 4), Err(()));
    }

    #[test]
    fn una_lista_de_procesos_cortada_no_es_fiable() {
        use super::windows_desktop::listed_creation;
        use std::mem::offset_of;
        use windows::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION as Entry;

        let own = Owner {
            pid: 10,
            created: 100,
        };
        let entry = |next: u32| {
            let mut bytes = vec![0u8; size_of::<Entry>()];
            bytes[..4].copy_from_slice(&next.to_ne_bytes());
            let created = offset_of!(Entry, Reserved1) + 24;
            bytes[created..created + 8].copy_from_slice(&own.created.to_ne_bytes());
            let pid = offset_of!(Entry, UniqueProcessId);
            bytes[pid..pid + 4].copy_from_slice(&own.pid.to_ne_bytes());
            bytes
        };
        let size = size_of::<Entry>() as u32;
        assert_eq!(listed_creation(&entry(0), own, 20), Ok(None));
        // La entrada siguiente empieza en el final, o mas alla.
        assert_eq!(listed_creation(&entry(size), own, 20), Err(()));
        assert_eq!(listed_creation(&entry(size + 1), own, 20), Err(()));
        assert_eq!(listed_creation(&[], own, 20), Err(()));
    }

    #[test]
    fn la_lista_de_procesos_se_vuelve_a_pedir_con_tope() {
        use super::windows_desktop::process_list;
        use windows::Win32::Foundation::{
            STATUS_ACCESS_DENIED, STATUS_INFO_LENGTH_MISMATCH, STATUS_SUCCESS,
        };

        // Crece a lo que pide Windows y devuelve solo lo escrito.
        let list = process_list(|buffer, needed| {
            *needed = 1_000_000;
            if size_of_val(buffer) < 1_000_000 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            *needed = 3;
            STATUS_SUCCESS
        });
        assert_eq!(list, Ok(vec![0; 3]));

        let mut calls = 0;
        let list = process_list(|_, _| {
            calls += 1;
            assert!(calls <= 5, "sin tope");
            STATUS_INFO_LENGTH_MISMATCH
        });
        assert_eq!((list, calls), (Err(()), 5));
        assert_eq!(process_list(|_, _| STATUS_ACCESS_DENIED), Err(()));
    }

    #[test]
    fn dos_objetos_solapados_restauran_con_el_ultimo() {
        let sim = Sim::new("solapados");
        let process = sim.process(10, 1);
        let first = process.optimize(RunOnce);
        let second = process.optimize(RunOnce);
        assert_eq!(sim.world().log.len(), 6, "se aplica una sola vez");
        drop(first);
        sim.assert_optimized();
        drop(second);
        sim.assert_untouched();
    }

    #[test]
    fn el_cierre_global_restaura_con_objetos_vivos_e_impide_volver_a_aplicar() {
        let sim = Sim::new("cierre");
        let process = sim.process(10, 1);
        let tuning = process.optimize(RunOnce);
        process.shutdown();
        sim.assert_untouched();
        let late = process.optimize(RunOnce);
        sim.assert_untouched();
        drop((tuning, late));
        sim.assert_untouched();
    }

    #[test]
    fn el_cierre_global_espera_a_la_operacion_en_curso() {
        let sim = Sim::new("cierre-espera");
        sim.world().hang = Some(("arrastre", Duration::from_millis(800)));
        let process = sim.process(10, 1);
        thread::scope(|s| {
            s.spawn(|| std::mem::forget(process.optimize(RunOnce)));
            thread::sleep(Duration::from_millis(300));
            assert_eq!(sim.world().wallpaper, "", "operacion en curso");
            process.shutdown();
            sim.assert_untouched();
        });
    }

    #[test]
    fn el_cierre_global_sale_al_agotar_el_tope() {
        let sim = Sim::new("cierre-tope");
        sim.world().hang = Some(("arrastre", Duration::from_secs(4)));
        let process = sim.process(10, 1);
        thread::scope(|s| {
            s.spawn(|| std::mem::forget(process.optimize(RunOnce)));
            thread::sleep(Duration::from_millis(300));
            let start = Instant::now();
            process.shutdown();
            let elapsed = start.elapsed();
            assert!(elapsed >= Duration::from_millis(1900), "{elapsed:?}");
            assert!(elapsed < Duration::from_millis(2700), "{elapsed:?}");
            // Queda el archivo para la recuperacion.
            assert!(sim.file(1).exists());
        });
    }
}
