//! Interfaz nativa Win32 del instalador: ultimo recurso cuando ni wgpu ni OpenGL pueden iniciar
//! (por ejemplo, una maquina virtual sin adaptador grafico). Misma funcionalidad que la interfaz
//! egui de `app.rs`, sin su splash ni sus estilos.
//!
//! - `model`: estado, reglas y textos, sin manejadores Win32 (probado aparte).
//! - `worker`: ejecucion del plan en otro hilo, generica sobre `System`.
//! - `win`: ventana, controles y bucle de mensajes.

mod model;
mod win;
mod worker;

/// Abre la interfaz nativa y vuelve al cerrarla. `Err` con la causa si no se pudo crear.
pub fn run() -> Result<(), String> {
    win::run()
}
