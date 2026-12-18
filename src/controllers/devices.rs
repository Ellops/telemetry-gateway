use axum::http::StatusCode;
use loco_rs::prelude::*;
use serde::{Deserialize, Serialize};

use crate::{
    data::{
        command_keys::{self, CommandKey, SigningKey},
        protocol::{CommandOpcode, MAX_OTA_CHUNK_DATA},
        settings::GatewaySettings,
    },
    initializers::tcp_gateway::{parse_ota_package, TcpDeviceRegistry},
    models::{
        alerts, device_command_keys,
        devices::{self, RegisterDeviceParams, UpdateThresholdsParams},
        telemetry_readings,
    },
    views::{
        devices::{DeviceDetailResponse, DeviceResponse},
        telemetry::{DeviceStatsResponse, TelemetryReadingResponse},
    },
};

#[derive(Debug, Deserialize)]
pub struct DispatchCommandParams {
    pub opcode: String,
    #[serde(default)]
    pub target: u8,
    #[serde(default)]
    pub value: i32,
}

#[derive(Debug, Serialize)]
pub struct DispatchCommandResponse {
    pub dispatched: bool,
    pub device_uid: i64,
    pub cmd_nonce: u32,
    pub opcode: String,
    /// `"device"` for the device's own key, `"development"` for the dev-mode fallback.
    pub signed_with: &'static str,
}

#[derive(Deserialize)]
pub struct SetCommandKeyParams {
    /// 64 hex digits.
    pub command_key: String,
}

#[debug_handler]
pub async fn list(
    _auth: auth::JWT,
    State(ctx): State<AppContext>,
    Query(pagination): Query<query::PaginationQuery>,
) -> Result<Response> {
    let res = devices::Model::list_paginated(&ctx.db, &pagination).await?;
    let items: Vec<DeviceResponse> = res.page.iter().map(DeviceResponse::from).collect();
    format::json(Pager::new(items, res.meta))
}

#[debug_handler]
pub async fn register(
    _auth: auth::JWT,
    State(ctx): State<AppContext>,
    Json(params): Json<RegisterDeviceParams>,
) -> Result<Response> {
    let device = devices::Model::register(&ctx.db, &params).await?;
    format::render()
        .status(StatusCode::CREATED)
        .json(DeviceResponse::from(&device))
}

#[debug_handler]
pub async fn show(
    _auth: auth::JWT,
    Path(pid): Path<String>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    let device = devices::Model::find_by_pid(&ctx.db, &pid).await?;
    let open_alerts = alerts::Model::count_open_for_device(&ctx.db, device.id).await?;
    let latest_reading = telemetry_readings::Model::latest_for_device(&ctx.db, device.id)
        .await?
        .as_ref()
        .map(TelemetryReadingResponse::from);

    let command_key_set = device_command_keys::Model::exists_for_device(&ctx.db, device.id).await?;

    format::json(DeviceDetailResponse {
        device: DeviceResponse::from(&device),
        command_key_set,
        open_alerts,
        latest_reading,
    })
}

#[debug_handler]
pub async fn update_thresholds(
    _auth: auth::JWT,
    Path(pid): Path<String>,
    State(ctx): State<AppContext>,
    Json(params): Json<UpdateThresholdsParams>,
) -> Result<Response> {
    let device = devices::Model::find_by_pid(&ctx.db, &pid).await?;
    let updated = device
        .into_active_model()
        .update_thresholds(&ctx.db, &params)
        .await?;
    format::json(DeviceResponse::from(&updated))
}

#[debug_handler]
pub async fn telemetry(
    _auth: auth::JWT,
    Path(pid): Path<String>,
    State(ctx): State<AppContext>,
    Query(pagination): Query<query::PaginationQuery>,
) -> Result<Response> {
    let device = devices::Model::find_by_pid(&ctx.db, &pid).await?;
    let res = telemetry_readings::Model::list_for_device_paginated(&ctx.db, device.id, &pagination)
        .await?;
    let items: Vec<TelemetryReadingResponse> = res
        .page
        .iter()
        .map(TelemetryReadingResponse::from)
        .collect();
    format::json(Pager::new(items, res.meta))
}

#[debug_handler]
pub async fn stats(
    _auth: auth::JWT,
    Path(pid): Path<String>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    let device = devices::Model::find_by_pid(&ctx.db, &pid).await?;
    let open_alerts = alerts::Model::count_open_for_device(&ctx.db, device.id).await?;
    let stats = telemetry_readings::Model::stats_for_device(&ctx.db, device.id).await?;

    format::json(DeviceStatsResponse {
        device_pid: device.pid.to_string(),
        device_name: device.name,
        status: device.status,
        open_alerts,
        stats,
    })
}

#[debug_handler]
pub async fn remove(
    _auth: auth::JWT,
    Path(pid): Path<String>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    devices::Model::delete_with_relations(&ctx.db, &pid).await?;
    format::render().status(StatusCode::NO_CONTENT).empty()
}

/// Sets or rotates the device's command key. Write-only: no endpoint returns a key.
#[debug_handler]
pub async fn set_command_key(
    _auth: auth::JWT,
    Path(pid): Path<String>,
    State(ctx): State<AppContext>,
    Json(params): Json<SetCommandKeyParams>,
) -> Result<Response> {
    let key = match CommandKey::from_hex(&params.command_key) {
        Ok(key) => key,
        Err(err) => return bad_request(err.to_string()),
    };
    let device = devices::Model::find_by_pid(&ctx.db, &pid).await?;
    device_command_keys::Model::set_for_device(&ctx.db, device.id, &key).await?;
    tracing::info!(device_uid = device.hardware_uid, "command key set");
    format::render().status(StatusCode::NO_CONTENT).empty()
}

/// Revokes the device's command key: its commands are refused until a new key is set (or
/// signed with the development key while the gateway runs in dev mode).
#[debug_handler]
pub async fn remove_command_key(
    _auth: auth::JWT,
    Path(pid): Path<String>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    let device = devices::Model::find_by_pid(&ctx.db, &pid).await?;
    if device_command_keys::Model::remove_for_device(&ctx.db, device.id).await? {
        tracing::info!(device_uid = device.hardware_uid, "command key revoked");
    }
    format::render().status(StatusCode::NO_CONTENT).empty()
}

#[debug_handler]
pub async fn dispatch_command(
    _auth: auth::JWT,
    Path(pid): Path<String>,
    State(ctx): State<AppContext>,
    Json(params): Json<DispatchCommandParams>,
) -> Result<Response> {
    let opcode = match params.opcode.to_ascii_lowercase().as_str() {
        "set_relay" => CommandOpcode::SetRelay,
        "set_pwm" => CommandOpcode::SetPwm,
        "set_setpoint" => CommandOpcode::SetSetpoint,
        "reboot" => CommandOpcode::Reboot,
        "confirm_boot" => CommandOpcode::ConfirmBoot,
        other => return bad_request(format!("unsupported command opcode: {other}")),
    };

    let device = devices::Model::find_by_pid(&ctx.db, &pid).await?;
    let Ok(uid) = u32::try_from(device.hardware_uid) else {
        return bad_request("device hardware_uid is out of u32 range");
    };

    let dev_mode = GatewaySettings::from_context(&ctx)?.dev_mode;
    let device_key = device_command_keys::Model::find_for_device(&ctx.db, device.id).await?;
    let key = match command_keys::signing_key(device_key, dev_mode) {
        Ok(key) => key,
        Err(err) => {
            return format::render()
                .status(StatusCode::CONFLICT)
                .json(serde_json::json!({
                    "dispatched": false,
                    "error": err.to_string(),
                }))
        }
    };
    let signed_with = match key {
        SigningKey::Device(_) => "device",
        SigningKey::Development => {
            tracing::warn!(
                device_uid = uid,
                "signing a command with the development key (dev mode)"
            );
            "development"
        }
    };

    let registry = TcpDeviceRegistry::get_or_init(&ctx);
    match registry
        .send_command(uid, opcode, params.target, params.value, key.as_bytes())
        .await
    {
        Ok(cmd_nonce) => format::json(DispatchCommandResponse {
            dispatched: true,
            device_uid: device.hardware_uid,
            cmd_nonce,
            opcode: params.opcode,
            signed_with,
        }),
        Err(err) => format::render()
            .status(StatusCode::CONFLICT)
            .json(serde_json::json!({
                "dispatched": false,
                "error": err,
            })),
    }
}

/// Largest OTA package the gateway accepts: the biggest app slot a 4 MB ESP32-C3 can hold, plus headroom.
const OTA_MAX_PACKAGE_BYTES: usize = 4 * 1024 * 1024;

/// Relays a signed OTA package (written by `tgw-ota-cli package`) to a connected device.
///
/// The gateway never holds the signing key: it checks the package framing and size, then
/// streams the offer and chunks in the background. The device verifies the Ed25519
/// signature and SHA-256. Progress is at `GET /api/devices/{pid}/ota`.
#[debug_handler]
pub async fn push_ota(
    _auth: auth::JWT,
    Path(pid): Path<String>,
    State(ctx): State<AppContext>,
    body: bytes::Bytes,
) -> Result<Response> {
    let device = devices::Model::find_by_pid(&ctx.db, &pid).await?;
    let Ok(uid) = u32::try_from(device.hardware_uid) else {
        return bad_request("device hardware_uid is out of u32 range");
    };
    let (offer, image) = match parse_ota_package(&body) {
        Ok(parsed) => parsed,
        Err(err) => return bad_request(err),
    };

    let registry = TcpDeviceRegistry::get_or_init(&ctx);
    if !registry.is_online(uid).await {
        return format::render()
            .status(StatusCode::CONFLICT)
            .json(serde_json::json!({
                "started": false,
                "error": format!("device 0x{uid:08x} is offline"),
            }));
    }

    let chunks = image
        .len()
        .div_ceil(usize::from(offer.chunk_size).clamp(1, MAX_OTA_CHUNK_DATA));
    let image = image.to_vec();
    tokio::spawn(async move {
        match registry.push_ota(uid, offer, &image).await {
            Ok(sent) => tracing::info!(device_uid = uid, chunks = sent, "OTA image relayed"),
            Err(err) => tracing::warn!(device_uid = uid, error = %err, "OTA relay failed"),
        }
    });

    format::render()
        .status(StatusCode::ACCEPTED)
        .json(serde_json::json!({
            "started": true,
            "device_uid": device.hardware_uid,
            "version_code": offer.version_code,
            "image_size": offer.image_size,
            "chunks": chunks,
        }))
}

/// The latest OTA status the device reported since the last push (`null` if none yet).
#[debug_handler]
pub async fn ota_status(
    _auth: auth::JWT,
    Path(pid): Path<String>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    let device = devices::Model::find_by_pid(&ctx.db, &pid).await?;
    let Ok(uid) = u32::try_from(device.hardware_uid) else {
        return bad_request("device hardware_uid is out of u32 range");
    };
    let registry = TcpDeviceRegistry::get_or_init(&ctx);
    let status = registry.latest_ota_status(uid).await.map(|s| {
        serde_json::json!({
            "version_code": s.version_code,
            "state": s.state,
            "error_code": s.error_code,
            "bytes_received": s.bytes_received,
        })
    });
    format::json(serde_json::json!({
        "device_uid": device.hardware_uid,
        "online": registry.is_online(uid).await,
        "status": status,
    }))
}

pub fn routes() -> Routes {
    Routes::new()
        .prefix("/api/devices")
        .add("/", get(list))
        .add("/", post(register))
        .add("/{pid}", get(show))
        .add("/{pid}", delete(remove))
        .add("/{pid}/thresholds", patch(update_thresholds))
        .add("/{pid}/telemetry", get(telemetry))
        .add("/{pid}/stats", get(stats))
        .add("/{pid}/commands", post(dispatch_command))
        .add("/{pid}/command-key", put(set_command_key))
        .add("/{pid}/command-key", delete(remove_command_key))
        .add(
            "/{pid}/ota",
            post(push_ota).layer(axum::extract::DefaultBodyLimit::max(OTA_MAX_PACKAGE_BYTES)),
        )
        .add("/{pid}/ota", get(ota_status))
}
