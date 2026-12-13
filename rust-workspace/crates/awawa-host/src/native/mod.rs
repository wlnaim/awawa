//! Interfaz nativa Win32 del host: ultimo recurso cuando ni wgpu ni OpenGL pueden iniciar (por
//! ejemplo, una maquina virtual sin adaptador grafico). Misma funcionalidad que la interfaz egui de
//! `app.rs` (ventana principal, modal de consentimiento y banner de revocacion), sin splash ni
//! estilos.
//!
//! - `model`: estado, reglas, textos y diseno, sin manejadores Win32 (probado aparte).
//! - `banner`: banner de revocacion y utilidades de dibujo; el agente de sesion lo incluye por
//!   `#[path]`.
//! - `win`: ventanas y bucle de mensajes.

pub(crate) mod banner;
mod model;
mod win;

/// Abre la interfaz nativa y vuelve al cerrarla. `Err` con la causa si no se pudo crear.
pub fn run(args: &[String]) -> Result<(), String> {
    win::run(args)
}
