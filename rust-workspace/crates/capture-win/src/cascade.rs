//! Cascada de backends de Windows: DXGI Desktop Duplication y, si falla o no es útil, GDI `BitBlt`.
//!
//! - En sesión remota (RDP) se usa GDI directamente.
//! - Fuera de RDP, un fallo de capacidad de DXGI (factory, enumeración, dispositivo o
//!   `DuplicateOutput`) cambia a GDI solo mientras DXGI no haya entregado ningún fotograma.
//! - Después del primer fotograma de DXGI solo `DxgiFailure::Unsupported` cambia a GDI; el resto
//!   se devuelve como error y el llamador reintenta.
//! - Los fallos por fotograma, el escritorio seguro y ACCESS_LOST nunca cambian a GDI por esta
//!   política.
//! - El primer fotograma de DXGI se somete a una prueba de pantalla negra: si es negro y GDI
//!   entrega imagen, se cambia a GDI de forma permanente.

use awawa_protocol::MonitorDescriptor;

use crate::dxgi::{DxgiDesktopDuplication, DxgiFailure};
use crate::gdi::GdiBitBltCapture;
use crate::remote_session::is_remote_session;
use crate::{CaptureError, CapturedDesktopFrame, DesktopCaptureBackend};

enum Active {
    Dxgi(DxgiDesktopDuplication),
    Gdi(GdiBitBltCapture),
}

/// Backend real de Windows. Se obtiene con `ConsentGatedCapturer::open_windows`.
pub struct WindowsDesktopCapture {
    active: Active,
    /// DXGI aún no ha entregado ningún fotograma: queda pendiente la prueba de pantalla negra y
    /// los fallos de capacidad todavía pueden cambiar a GDI.
    first_dxgi_frame_pending: bool,
}

/// `true` si el fallo de DXGI debe cambiar a GDI. `Unsupported` siempre; un fallo de capacidad
/// solo si DXGI no ha entregado aún ningún fotograma; el resto (por fotograma, escritorio seguro,
/// ACCESS_LOST) nunca.
fn falls_back_to_gdi(failure: &DxgiFailure, frame_delivered: bool) -> bool {
    match failure {
        DxgiFailure::Unsupported => true,
        DxgiFailure::Capability(_) => !frame_delivered,
        DxgiFailure::Capture(_) => false,
    }
}

/// `true` si todos los píxeles BGRA tienen B, G y R en 0 (el alfa se ignora).
fn is_black_frame(bgra: &[u8]) -> bool {
    !bgra.is_empty()
        && bgra
            .as_chunks::<4>()
            .0
            .iter()
            .all(|pixel| pixel[0] == 0 && pixel[1] == 0 && pixel[2] == 0)
}

/// Captura un fotograma GDI del mismo monitor; solo lo entrega si no es negro.
fn non_black_gdi_frame(monitor_index: u8) -> Option<(GdiBitBltCapture, CapturedDesktopFrame)> {
    let mut gdi = GdiBitBltCapture::open().ok()?;
    let frame = gdi.grab_next_frame(monitor_index).ok()?;
    (!is_black_frame(&frame.bgra_payload)).then_some((gdi, frame))
}

impl WindowsDesktopCapture {
    pub(crate) fn open() -> Result<Self, CaptureError> {
        if is_remote_session() {
            return Ok(Self {
                active: Active::Gdi(GdiBitBltCapture::open()?),
                first_dxgi_frame_pending: false,
            });
        }
        let (active, first_dxgi_frame_pending) = match DxgiDesktopDuplication::open() {
            Ok(dxgi) => (Active::Dxgi(dxgi), true),
            Err(_) => (Active::Gdi(GdiBitBltCapture::open()?), false),
        };
        Ok(Self {
            active,
            first_dxgi_frame_pending,
        })
    }
}

impl DesktopCaptureBackend for WindowsDesktopCapture {
    fn enumerate_monitors(&self) -> Result<Vec<MonitorDescriptor>, CaptureError> {
        match &self.active {
            Active::Dxgi(dxgi) => dxgi.enumerate_monitors(),
            Active::Gdi(gdi) => gdi.enumerate_monitors(),
        }
    }

    fn grab_next_frame(&mut self, monitor_index: u8) -> Result<CapturedDesktopFrame, CaptureError> {
        let dxgi = match &mut self.active {
            Active::Dxgi(dxgi) => dxgi,
            Active::Gdi(gdi) => return gdi.grab_next_frame(monitor_index),
        };
        match dxgi.grab(monitor_index) {
            Ok(frame) => {
                // La prueba de pantalla negra se hace una sola vez, con el primer fotograma.
                if !std::mem::take(&mut self.first_dxgi_frame_pending)
                    || !is_black_frame(&frame.bgra_payload)
                {
                    return Ok(frame);
                }
                match non_black_gdi_frame(monitor_index) {
                    Some((gdi, gdi_frame)) => {
                        self.active = Active::Gdi(gdi);
                        Ok(gdi_frame)
                    }
                    None => Ok(frame),
                }
            }
            Err(failure) if falls_back_to_gdi(&failure, !self.first_dxgi_frame_pending) => {
                self.active = Active::Gdi(GdiBitBltCapture::open()?);
                self.grab_next_frame(monitor_index)
            }
            // Fallos por fotograma, escritorio seguro y ACCESS_LOST se devuelven tal cual.
            Err(failure) => Err(CaptureError::from(failure)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{falls_back_to_gdi, is_black_frame};
    use crate::CaptureError;
    use crate::dxgi::DxgiFailure;

    #[test]
    fn black_frame_detection() {
        assert!(is_black_frame(&[0, 0, 0, 255, 0, 0, 0, 255]));
        assert!(is_black_frame(&[0; 16]));
        assert!(!is_black_frame(&[0, 0, 0, 255, 0, 0, 1, 255]));
        assert!(!is_black_frame(&[1, 0, 0, 0]));
        assert!(!is_black_frame(&[0, 1, 0, 0]));
        assert!(!is_black_frame(&[
            0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255
        ]));
        assert!(!is_black_frame(&[]));
    }

    #[test]
    fn dxgi_failure_policy_for_gdi_fallback() {
        let text = |text: &str| CaptureError::BackendFailure(text.into());
        let capability =
            |text: &str| DxgiFailure::Capability(CaptureError::BackendFailure(text.into()));
        let per_frame =
            |text: &str| DxgiFailure::Capture(CaptureError::BackendFailure(text.into()));

        // Unsupported cambia a GDI siempre.
        assert!(falls_back_to_gdi(&DxgiFailure::Unsupported, false));
        assert!(falls_back_to_gdi(&DxgiFailure::Unsupported, true));

        // Capacidad: GDI solo antes del primer fotograma entregado.
        for call in [
            "CreateDXGIFactory1: 0x80004005",
            "D3D11CreateDevice: 0x887a0004",
            "DuplicateOutput: 0x887a0022",
        ] {
            assert!(falls_back_to_gdi(&capability(call), false));
            assert!(!falls_back_to_gdi(&capability(call), true));
        }

        // Fallos por fotograma, escritorio seguro y ACCESS_LOST: nunca.
        for delivered in [false, true] {
            for failure in [
                per_frame("AcquireNextFrame: 0x887a0027"),
                per_frame("DXGI: sin fotograma inicial"),
                per_frame("DXGI: monitor inexistente"),
                per_frame("DXGI: duplicacion no disponible"),
                DxgiFailure::Capture(CaptureError::SecureDesktopOrUacActive),
                DxgiFailure::Capture(CaptureError::AccessLostNeedReinit),
            ] {
                assert!(!falls_back_to_gdi(&failure, delivered));
            }
        }

        // La conversión pública conserva el error original.
        let original = text("DuplicateOutput: 0x887a0022");
        assert_eq!(
            CaptureError::from(DxgiFailure::Capability(original.clone())),
            original
        );
    }
}
