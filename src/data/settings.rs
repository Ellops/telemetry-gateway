use loco_rs::{app::AppContext, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct GatewaySettings {
    #[serde(default)]
    pub tcp_enabled: bool,
    /// Lets devices without a command key of their own use the published development key.
    /// Off unless a config turns it on; never turn it on in production.
    #[serde(default)]
    pub dev_mode: bool,
    #[serde(default = "default_tcp_bind")]
    pub tcp_bind: String,
    #[serde(default = "default_max_temp_c")]
    pub max_temp_c: f64,
    #[serde(default = "default_max_current_a")]
    pub max_current_a: f64,
    #[serde(default = "default_max_vibration_g")]
    pub max_vibration_g: f64,
    #[serde(default = "default_min_battery_mv")]
    pub min_battery_mv: i32,
}

fn default_tcp_bind() -> String {
    "127.0.0.1:9000".to_string()
}

const fn default_max_temp_c() -> f64 {
    75.0
}

const fn default_max_current_a() -> f64 {
    15.0
}

const fn default_max_vibration_g() -> f64 {
    2.5
}

const fn default_min_battery_mv() -> i32 {
    3300
}

impl Default for GatewaySettings {
    fn default() -> Self {
        Self {
            tcp_enabled: false,
            dev_mode: false,
            tcp_bind: default_tcp_bind(),
            max_temp_c: default_max_temp_c(),
            max_current_a: default_max_current_a(),
            max_vibration_g: default_max_vibration_g(),
            min_battery_mv: default_min_battery_mv(),
        }
    }
}

impl GatewaySettings {
    /// Deserializes gateway threshold and TCP listener settings from `ctx.config`.
    ///
    /// # Errors
    /// Returns an error if the `settings:` YAML block fails to deserialize.
    pub fn from_context(ctx: &AppContext) -> Result<Self> {
        ctx.config.settings::<Self>()
    }
}
