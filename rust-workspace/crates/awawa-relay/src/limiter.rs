//! Limite de tasa por IP de origen con `governor` y reloj inyectable.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use governor::clock::Clock;
#[cfg(any(test, feature = "test-support"))]
use governor::clock::FakeRelativeClock;
use governor::middleware::NoOpMiddleware;
use governor::nanos::Nanos;
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};

/// Reloj del limitador: el del sistema en produccion, o uno manual en pruebas (feature `test-support`).
#[derive(Clone, Debug)]
pub enum RelayClock {
    System {
        start: Instant,
    },
    #[cfg(any(test, feature = "test-support"))]
    Manual(FakeRelativeClock),
}

impl RelayClock {
    pub fn system() -> Self {
        Self::System {
            start: Instant::now(),
        }
    }

    /// Reloj manual (comienza en 0); avanza con `FakeRelativeClock::advance`. Los clones comparten hora.
    #[cfg(any(test, feature = "test-support"))]
    pub fn manual(clock: FakeRelativeClock) -> Self {
        Self::Manual(clock)
    }
}

impl Clock for RelayClock {
    type Instant = Nanos;

    fn now(&self) -> Nanos {
        match self {
            Self::System { start } => start.elapsed().into(),
            #[cfg(any(test, feature = "test-support"))]
            Self::Manual(clock) => clock.now(),
        }
    }
}

/// Clave de limitacion: IPv4 tal cual, IPv4 mapeada en IPv6 como IPv4 y el resto de IPv6 por /64
/// (un atacante controla normalmente un prefijo completo, no una sola direccion).
pub(crate) fn limiter_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
    }
}

pub(crate) struct IpLimiter {
    inner: RateLimiter<IpAddr, DefaultKeyedStateStore<IpAddr>, RelayClock, NoOpMiddleware<Nanos>>,
}

impl IpLimiter {
    /// `per_minute` intentos por minuto y por origen (rafaga igual a `per_minute`).
    pub(crate) fn per_minute(per_minute: NonZeroU32, clock: RelayClock) -> Self {
        Self {
            inner: RateLimiter::dashmap_with_clock(Quota::per_minute(per_minute), clock),
        }
    }

    /// Cuenta un intento de `ip`; `false` si excede el limite.
    pub(crate) fn check(&self, ip: IpAddr) -> bool {
        self.inner.check_key(&limiter_key(ip)).is_ok()
    }

    /// Libera el estado de los origenes que ya recuperaron todo su cupo.
    pub(crate) fn prune(&self) {
        self.inner.retain_recent();
        self.inner.shrink_to_fit();
    }

    #[cfg(test)]
    pub(crate) fn tracked_keys(&self) -> usize {
        self.inner.len()
    }
}

/// Configuración de límites de autenticación del relay (`support-relay/2`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct AuthLimitConfig {
    pub max_inflight_per_origin: usize,
    pub max_inflight_total: usize,
    pub failures_before_throttle: usize,
    pub failure_window: Duration,
    pub throttle_duration: Duration,
    pub throttle_spacing: Duration,
}

#[derive(Debug, Default)]
struct OriginAuthState {
    inflight: usize,
    failures: VecDeque<Nanos>,
    throttled_until: Option<Nanos>,
    next_allowed_at: Option<Nanos>,
}

struct AuthLimiterInner {
    total_inflight: usize,
    origins: HashMap<IpAddr, OriginAuthState>,
}

/// Limitador de intercambios de autenticación del relay:
/// - Intercambios en curso por origen y totales (RAII guard).
/// - Tras `failures_before_throttle` fallos de vuelo 3 en `failure_window`, limita ese origen a
///   un intercambio cada `throttle_spacing` durante `throttle_duration`. Sin bloqueo global.
pub(crate) struct AuthLimiter {
    cfg: AuthLimitConfig,
    clock: RelayClock,
    inner: Arc<Mutex<AuthLimiterInner>>,
}

/// Guardia RAII de un intercambio de autenticación en curso. Al soltarse libera el cupo.
pub(crate) struct AuthInflightGuard {
    key: IpAddr,
    inner: Arc<Mutex<AuthLimiterInner>>,
}

impl Drop for AuthInflightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.total_inflight = guard.total_inflight.saturating_sub(1);
            if let Some(st) = guard.origins.get_mut(&self.key) {
                st.inflight = st.inflight.saturating_sub(1);
            }
        }
    }
}

impl AuthLimiter {
    pub(crate) fn new(cfg: AuthLimitConfig, clock: RelayClock) -> Self {
        Self {
            cfg,
            clock,
            inner: Arc::new(Mutex::new(AuthLimiterInner {
                total_inflight: 0,
                origins: HashMap::new(),
            })),
        }
    }

    /// Intenta admitir un nuevo intercambio para `ip`. Si excede concurrencia o está limitado por
    /// fallos previos, devuelve `Err(retry_after_secs)`.
    pub(crate) fn try_acquire(&self, ip: IpAddr) -> Result<AuthInflightGuard, u32> {
        let key = limiter_key(ip);
        let now = self.clock.now();
        let mut guard = self.inner.lock().expect("AuthLimiter mutex envenenado");

        if guard.total_inflight >= self.cfg.max_inflight_total {
            return Err(1);
        }

        let origin = guard.origins.entry(key).or_default();

        // Comprobar si el origen está en periodo de limitación tras 10 fallos en 1 min.
        if let Some(until) = origin.throttled_until {
            if now < until {
                if let Some(next_at) = origin.next_allowed_at
                    && now < next_at
                {
                    let rem = Duration::from_nanos(next_at.as_u64().saturating_sub(now.as_u64()));
                    let secs = u32::try_from(rem.as_secs().max(1)).unwrap_or(u32::MAX);
                    return Err(secs);
                }
            } else {
                origin.throttled_until = None;
                origin.next_allowed_at = None;
            }
        }

        if origin.inflight >= self.cfg.max_inflight_per_origin {
            return Err(1);
        }

        // Si sigue dentro de la ventana de limitación, reservar el espaciado (1 cada 5 s).
        if origin.throttled_until.is_some() {
            let spacing = Nanos::from(self.cfg.throttle_spacing);
            origin.next_allowed_at = Some(now + spacing);
        }

        origin.inflight += 1;
        guard.total_inflight += 1;
        Ok(AuthInflightGuard {
            key,
            inner: Arc::clone(&self.inner),
        })
    }

    /// Cuenta un vuelo 3 inválido para `ip`. Nunca aplica bloqueo global.
    pub(crate) fn record_failure(&self, ip: IpAddr) {
        let key = limiter_key(ip);
        let now = self.clock.now();
        let window_ns = Nanos::from(self.cfg.failure_window).as_u64();
        let mut guard = self.inner.lock().expect("AuthLimiter mutex envenenado");
        let origin = guard.origins.entry(key).or_default();

        while let Some(&oldest) = origin.failures.front() {
            if now.as_u64().saturating_sub(oldest.as_u64()) >= window_ns {
                origin.failures.pop_front();
            } else {
                break;
            }
        }
        origin.failures.push_back(now);
        if origin.failures.len() >= self.cfg.failures_before_throttle {
            origin.throttled_until = Some(now + Nanos::from(self.cfg.throttle_duration));
            origin.next_allowed_at = Some(now + Nanos::from(self.cfg.throttle_spacing));
            origin.failures.clear();
        }
    }

    /// Libera orígenes sin actividad reciente ni intercambios en curso.
    pub(crate) fn prune(&self) {
        let now = self.clock.now();
        let window_ns = Nanos::from(self.cfg.failure_window).as_u64();
        if let Ok(mut guard) = self.inner.lock() {
            guard.origins.retain(|_, st| {
                if st.inflight > 0 {
                    return true;
                }
                if st.throttled_until.is_some_and(|u| now < u) {
                    return true;
                }
                while let Some(&oldest) = st.failures.front() {
                    if now.as_u64().saturating_sub(oldest.as_u64()) >= window_ns {
                        st.failures.pop_front();
                    } else {
                        break;
                    }
                }
                !st.failures.is_empty()
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn limiter(clock: &FakeRelativeClock) -> IpLimiter {
        IpLimiter::per_minute(
            NonZeroU32::new(5).unwrap(),
            RelayClock::manual(clock.clone()),
        )
    }

    #[test]
    fn sixth_attempt_within_a_minute_is_rejected() {
        let clock = FakeRelativeClock::default();
        let l = limiter(&clock);
        for n in 1..=5 {
            assert!(l.check(ip(1)), "intento {n} debe pasar");
        }
        assert!(!l.check(ip(1)), "el sexto debe rechazarse");
        assert!(!l.check(ip(1)));
    }

    #[test]
    fn other_origins_are_independent() {
        let clock = FakeRelativeClock::default();
        let l = limiter(&clock);
        for _ in 0..5 {
            assert!(l.check(ip(1)));
        }
        assert!(!l.check(ip(1)));
        assert!(l.check(ip(2)));
    }

    #[test]
    fn quota_refills_over_time() {
        let clock = FakeRelativeClock::default();
        let l = limiter(&clock);
        for _ in 0..5 {
            assert!(l.check(ip(1)));
        }
        assert!(!l.check(ip(1)));
        clock.advance(Duration::from_secs(11));
        assert!(!l.check(ip(1)), "una celda cada 12 s");
        clock.advance(Duration::from_secs(1));
        assert!(l.check(ip(1)));
        assert!(!l.check(ip(1)));
        clock.advance(Duration::from_secs(60));
        for _ in 0..5 {
            assert!(l.check(ip(1)));
        }
        assert!(!l.check(ip(1)));
    }

    #[test]
    fn ipv6_is_limited_per_prefix_64_and_mapped_v4_equals_v4() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(limiter_key(a), limiter_key(b));
        assert_ne!(limiter_key(a), limiter_key(c));
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(limiter_key(mapped), ip(1));
    }

    #[test]
    fn prune_drops_recovered_origins() {
        let clock = FakeRelativeClock::default();
        let l = limiter(&clock);
        assert!(l.check(ip(1)));
        assert_eq!(l.tracked_keys(), 1);
        clock.advance(Duration::from_secs(120));
        l.prune();
        assert_eq!(l.tracked_keys(), 0);
    }
}
