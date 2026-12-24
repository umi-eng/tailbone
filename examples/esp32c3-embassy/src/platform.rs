use embassy_time::Duration as EmbassyDuration;
use embassy_time::Instant as EmbassyInstant;
use embassy_time::Timer;
use esp_hal::rng::Trng;
use tailbone_proto::Clock;
use wg_proto::Duration as WgDuration;
use wg_proto::Instant as WgInstant;
use wg_proto::Random;
use wg_proto::RandomError;
use wg_proto::Tai64n;

/// ESP32-C3 true random number generator for Tailscale and TLS.
///
/// Backed by the hardware RNG with the SAR ADC entropy source enabled, which
/// makes its output true random even when the radio is off. Bare
/// `esp_hal::rng::Rng` is documented as only pseudo-random unless an RF
/// subsystem or an ADC entropy source is active.
///
/// Requires a live [`esp_hal::rng::TrngSource`]; `main` keeps one alive for the
/// lifetime of the program.
pub(crate) struct EspRng(Trng);

impl EspRng {
    pub(crate) fn new() -> Self {
        Self(Trng::try_new().expect("TrngSource must be enabled before creating EspRng"))
    }
}

impl Random for EspRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
        self.0.read(dest);
        Ok(())
    }
}

impl rand_core::RngCore for EspRng {
    fn next_u32(&mut self) -> u32 {
        self.0.random()
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.0.read(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.read(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.read(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for EspRng {}

/// Monotonic clock backed by `embassy-time`.
pub(crate) struct EmbassyClock;

impl Clock for EmbassyClock {
    fn now(&self) -> WgInstant {
        WgInstant::from_millis(EmbassyInstant::now().as_millis())
    }

    fn tai64n(&self) -> Tai64n {
        let us = EmbassyInstant::now().as_micros();
        // Fixed base + uptime. WireGuard peers reject non-increasing timestamps,
        // so a reboot can delay the next handshake until uptime catches up.
        // Persist a boot counter or use an RTC for production.
        Tai64n::from_unix(1_700_000_000 + (us / 1_000_000), ((us % 1_000_000) * 1_000) as u32)
    }

    async fn sleep(&self, dur: WgDuration) {
        Timer::after(EmbassyDuration::from_millis(dur.as_millis().max(1))).await;
    }
}
