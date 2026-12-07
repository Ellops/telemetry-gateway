use axum::http::StatusCode;
use loco_rs::prelude::*;

use crate::{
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
}
