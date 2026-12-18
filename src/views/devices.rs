use serde::{Deserialize, Serialize};

use crate::models::_entities::devices;
use crate::views::telemetry::TelemetryReadingResponse;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DeviceResponse {
    pub pid: String,
    pub hardware_uid: i64,
    pub name: String,
    pub firmware_version: String,
    pub status: String,
    pub last_sequence: i64,
    pub last_seen_at: Option<String>,
    pub max_temp_c: Option<f64>,
    pub max_current_a: Option<f64>,
    pub max_vibration_g: Option<f64>,
    pub created_at: String,
}

impl From<&devices::Model> for DeviceResponse {
    fn from(d: &devices::Model) -> Self {
        Self {
            pid: d.pid.to_string(),
            hardware_uid: d.hardware_uid,
            name: d.name.clone(),
            firmware_version: d.firmware_version.clone(),
            status: d.status.clone(),
            last_sequence: d.last_sequence,
            last_seen_at: d.last_seen_at.map(|ts| ts.to_rfc3339()),
            max_temp_c: d.max_temp_c,
            max_current_a: d.max_current_a,
            max_vibration_g: d.max_vibration_g,
            created_at: d.created_at.to_rfc3339(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DeviceDetailResponse {
    pub device: DeviceResponse,
    /// Whether the device has its own command key. The key itself is never returned.
    pub command_key_set: bool,
    pub open_alerts: u64,
    pub latest_reading: Option<TelemetryReadingResponse>,
}
