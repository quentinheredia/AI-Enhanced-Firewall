//! The data-plane daemon. Everything outside [`linux`] is portable and unit-tested on any
//! host.
pub mod delivery;
pub mod dns;
pub mod features;
pub mod hello;
pub mod identity;
pub mod kernel;
pub mod quic;
pub mod reassembly;
pub mod stats;
pub mod store;
pub mod telemetry;
pub mod wire;

#[cfg(target_os = "linux")]
pub mod linux;

pub const DEFAULT_SOCKET: &str = "/run/ngfw/sensord.sock";

/// One JSON object per line on stderr. `detail` must not come from network data.
pub fn log(level: &str, event: &str, detail: &str) {
    eprintln!(
        "{}",
        serde_json::json!({ "level": level, "event": event, "detail": detail })
    );
}
