use chrono::Local;
use loco_rs::prelude::*;
use serde::{Deserialize, Serialize};

pub use super::_entities::alerts::{self, ActiveModel, Entity, Model};

pub type Alerts = Entity;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CreateAlertParams {
    pub device_id: i64,
    pub reading_id: Option<i64>,
    pub severity: String,
    pub metric: String,
    pub message: String,
    pub value: f64,
    pub threshold: f64,
}

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {
    async fn before_save<C>(self, _db: &C, insert: bool) -> std::result::Result<Self, DbErr>
    where
        C: ConnectionTrait,
    {
        if !insert && self.updated_at.is_unchanged() {
            let mut this = self;
            this.updated_at = ActiveValue::Set(chrono::Utc::now().into());
            Ok(this)
        } else {
            Ok(self)
        }
    }
}

impl Model {
    /// Persists a new threshold or fault alert.
    ///
    /// # Errors
    /// Returns an error if inserting the alert fails.
    pub async fn create(db: &DatabaseConnection, params: CreateAlertParams) -> ModelResult<Self> {
        let alert = alerts::ActiveModel {
            device_id: ActiveValue::Set(params.device_id),
            reading_id: ActiveValue::Set(params.reading_id),
            severity: ActiveValue::Set(params.severity),
            metric: ActiveValue::Set(params.metric),
            message: ActiveValue::Set(params.message),
            value: ActiveValue::Set(params.value),
            threshold: ActiveValue::Set(params.threshold),
            acknowledged: ActiveValue::Set(false),
            acknowledged_at: ActiveValue::Set(None),
            ..Default::default()
        }
        .insert(db)
        .await?;

        Ok(alert)
    }

    /// Finds an alert by primary key `id`.
    ///
    /// # Errors
    /// Returns [`ModelError::EntityNotFound`] if no alert matches `id`.
    pub async fn find_by_id(db: &DatabaseConnection, id: i64) -> ModelResult<Self> {
        alerts::Entity::find_by_id(id)
            .one(db)
            .await?
            .ok_or_else(|| ModelError::EntityNotFound)
    }

    /// Lists paginated alerts ordered newest first, optionally filtering to unacknowledged alerts.
    ///
    /// # Errors
    /// Returns an error if the database query fails.
    pub async fn list_paginated(
        db: &DatabaseConnection,
        only_open: bool,
        pagination: &query::PaginationQuery,
    ) -> loco_rs::Result<query::PageResponse<Self>> {
        let condition = if only_open {
            Some(
                model::query::condition()
                    .eq(alerts::Column::Acknowledged, false)
                    .build(),
            )
        } else {
            None
        };

        query::paginate(
            db,
            alerts::Entity::find().order_by_desc(alerts::Column::Id),
            condition,
            pagination,
        )
        .await
    }

    /// Counts open (unacknowledged) alerts for `device_id`.
    ///
    /// # Errors
    /// Returns an error if the count query fails.
    pub async fn count_open_for_device(
        db: &DatabaseConnection,
        device_id: i64,
    ) -> ModelResult<u64> {
        let count = alerts::Entity::find()
            .filter(
                model::query::condition()
                    .eq(alerts::Column::DeviceId, device_id)
                    .eq(alerts::Column::Acknowledged, false)
                    .build(),
            )
            .count(db)
            .await?;
        Ok(count)
    }
}

impl ActiveModel {
    /// Marks an alert as acknowledged and records the acknowledgement timestamp.
    ///
    /// # Errors
    /// Returns an error if updating the alert row fails.
    pub async fn acknowledge(mut self, db: &DatabaseConnection) -> ModelResult<Model> {
        if !*self.acknowledged.as_ref() {
            self.acknowledged = ActiveValue::Set(true);
            self.acknowledged_at = ActiveValue::Set(Some(Local::now().into()));
        }
        self.update(db).await.map_err(ModelError::from)
    }
}
