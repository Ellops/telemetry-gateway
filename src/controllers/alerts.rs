use loco_rs::prelude::*;
use serde::Deserialize;

use crate::{models::alerts, views::alerts::AlertResponse};

#[derive(Debug, Default, Deserialize)]
pub struct AlertListQuery {
    #[serde(default)]
    pub open: bool,
    #[serde(flatten)]
    pub pagination: query::PaginationQuery,
}

#[debug_handler]
pub async fn list(
    _auth: auth::JWT,
    State(ctx): State<AppContext>,
    Query(query_params): Query<AlertListQuery>,
) -> Result<Response> {
    let res =
        alerts::Model::list_paginated(&ctx.db, query_params.open, &query_params.pagination).await?;
    let items: Vec<AlertResponse> = res.page.iter().map(AlertResponse::from).collect();
    format::json(Pager::new(items, res.meta))
}

#[debug_handler]
pub async fn acknowledge(
    _auth: auth::JWT,
    Path(id): Path<i64>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    let alert = alerts::Model::find_by_id(&ctx.db, id).await?;
    let updated = alert.into_active_model().acknowledge(&ctx.db).await?;
    format::json(AlertResponse::from(&updated))
}

pub fn routes() -> Routes {
    Routes::new()
        .prefix("/api/alerts")
        .add("/", get(list))
        .add("/{id}/ack", post(acknowledge))
}
