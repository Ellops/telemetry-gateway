use serde::{Deserialize, Serialize};

use crate::models::{_entities::telemetry_readings, telemetry_readings::DeviceTelemetryStats};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TelemetryReadingResponse {
    pub id: i64,
    pub device_id: i64,
    pub sequence: i64,
    pub device_timestamp_ms: i64,
    pub temperature_c: f64,
    pub current_a: f64,
    pub vibration_g: f64,
    pub battery_mv: i64,
    pub rssi_dbm: i64,
    pub flags: i64,
    pub created_at: String,
}

impl From<&telemetry_readings::Model> for TelemetryReadingResponse {
    fn from(r: &telemetry_readings::Model) -> Self {
        Self {
            id: r.id,
            device_id: r.device_id,
            sequence: r.sequence,
            device_timestamp_ms: r.device_timestamp_ms,
            temperature_c: r.temperature_c,
            current_a: r.current_a,
            vibration_g: r.vibration_g,
            battery_mv: r.battery_mv,
            rssi_dbm: r.rssi_dbm,
            flags: r.flags,
            created_at: r.created_at.to_rfc3339(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DeviceStatsResponse {
    pub device_pid: String,
    pub device_name: String,
    pub status: String,
    pub open_alerts: u64,
    pub stats: DeviceTelemetryStats,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct IngestFrameResponse {
    pub accepted: bool,
    pub status: String,
    pub device_pid: Option<String>,
    pub reading_id: Option<i64>,
    pub sequence: u32,
    pub ack_hex: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProtocolFieldSpec {
    pub offset: String,
    pub size_bytes: usize,
    pub name: String,
    pub encoding: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProtocolSpecResponse {
    pub protocol: String,
    pub magic: String,
    pub version: u8,
    pub header_bytes: usize,
    pub crc_bytes: usize,
    pub max_payload_bytes: usize,
    pub sample_telemetry_hex: String,
    pub fields: Vec<ProtocolFieldSpec>,
}
