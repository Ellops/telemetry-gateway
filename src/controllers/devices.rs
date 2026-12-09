use axum::http::StatusCode;
use loco_rs::prelude::*;
use serde::{Deserialize, Serialize};

use crate::{
    data::protocol::{CommandOpcode, DEFAULT_COMMAND_PSK},
    initializers::tcp_gateway::TcpDeviceRegistry,
    models::{
        alerts,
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

    format::json(DeviceDetailResponse {
        device: DeviceResponse::from(&device),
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

    let psk = std::env::var("TGW_COMMAND_PSK")
        .map_or_else(|_| DEFAULT_COMMAND_PSK.to_vec(), String::into_bytes);

    let registry = TcpDeviceRegistry::get_or_init(&ctx);
    match registry
        .send_command(uid, opcode, params.target, params.value, &psk)
        .await
    {
        Ok(cmd_nonce) => format::json(DispatchCommandResponse {
            dispatched: true,
            device_uid: device.hardware_uid,
            cmd_nonce,
            opcode: params.opcode,
        }),
        Err(err) => format::render()
            .status(StatusCode::CONFLICT)
            .json(serde_json::json!({
                "dispatched": false,
                "error": err,
            })),
    }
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
}
