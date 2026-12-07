use loco_rs::prelude::*;
use serde::{Deserialize, Serialize};

pub use super::_entities::telemetry_readings::{self, ActiveModel, Entity, Model};
use crate::data::protocol::{Frame, TelemetrySample};

pub type TelemetryReadings = Entity;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceTelemetryStats {
    pub reading_count: u64,
    pub avg_temperature_c: Option<f64>,
    pub max_temperature_c: Option<f64>,
    pub avg_current_a: Option<f64>,
    pub max_current_a: Option<f64>,
    pub avg_vibration_g: Option<f64>,
    pub max_vibration_g: Option<f64>,
    pub latest_battery_mv: Option<i64>,
    pub latest_rssi_dbm: Option<i64>,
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
    /// Persists a decoded binary telemetry sample for `device_id`.
    ///
    /// # Errors
    /// Returns an error if the insert fails.
    pub async fn record_sample(
        db: &DatabaseConnection,
        device_id: i64,
        frame: &Frame,
        sample: &TelemetrySample,
    ) -> ModelResult<Self> {
        let device_ts = i64::try_from(frame.timestamp_ms).unwrap_or(i64::MAX);
        let reading = telemetry_readings::ActiveModel {
            device_id: ActiveValue::Set(device_id),
            sequence: ActiveValue::Set(i64::from(frame.sequence)),
            device_timestamp_ms: ActiveValue::Set(device_ts),
            temperature_c: ActiveValue::Set(f64::from(sample.temperature_c)),
            current_a: ActiveValue::Set(f64::from(sample.current_a)),
            vibration_g: ActiveValue::Set(f64::from(sample.vibration_g)),
            battery_mv: ActiveValue::Set(i64::from(sample.battery_mv)),
            rssi_dbm: ActiveValue::Set(i64::from(sample.rssi_dbm)),
            flags: ActiveValue::Set(i64::from(frame.flags)),
            ..Default::default()
        }
        .insert(db)
        .await?;

        Ok(reading)
    }

    /// Finds a telemetry reading by primary key `id`.
    ///
    /// # Errors
    /// Returns [`ModelError::EntityNotFound`] if no reading matches `id`.
    pub async fn find_by_id(db: &DatabaseConnection, id: i64) -> ModelResult<Self> {
        telemetry_readings::Entity::find_by_id(id)
            .one(db)
            .await?
            .ok_or_else(|| ModelError::EntityNotFound)
    }

    /// Lists paginated telemetry readings for `device_id`, newest first.
    ///
    /// # Errors
    /// Returns an error if the database query fails.
    pub async fn list_for_device_paginated(
        db: &DatabaseConnection,
        device_id: i64,
        pagination: &query::PaginationQuery,
    ) -> loco_rs::Result<query::PageResponse<Self>> {
        let cond = model::query::condition()
            .eq(telemetry_readings::Column::DeviceId, device_id)
            .build();

        query::paginate(
            db,
            telemetry_readings::Entity::find().order_by_desc(telemetry_readings::Column::Id),
            Some(cond),
            pagination,
        )
        .await
    }

    /// Returns the most recent telemetry reading for `device_id`, if any.
    ///
    /// # Errors
    /// Returns an error if the database query fails.
    pub async fn latest_for_device(
        db: &DatabaseConnection,
        device_id: i64,
    ) -> ModelResult<Option<Self>> {
        let latest = telemetry_readings::Entity::find()
            .filter(
                model::query::condition()
                    .eq(telemetry_readings::Column::DeviceId, device_id)
                    .build(),
            )
            .order_by_desc(telemetry_readings::Column::Id)
            .one(db)
            .await?;
        Ok(latest)
    }

    /// Computes summary statistics across all persisted readings for `device_id`.
    ///
    /// # Errors
    /// Returns an error if querying readings fails.
    pub async fn stats_for_device(
        db: &DatabaseConnection,
        device_id: i64,
    ) -> ModelResult<DeviceTelemetryStats> {
        let rows = telemetry_readings::Entity::find()
            .filter(
                model::query::condition()
                    .eq(telemetry_readings::Column::DeviceId, device_id)
                    .build(),
            )
            .order_by_desc(telemetry_readings::Column::Id)
            .all(db)
            .await?;

        if rows.is_empty() {
            return Ok(DeviceTelemetryStats {
                reading_count: 0,
                avg_temperature_c: None,
                max_temperature_c: None,
                avg_current_a: None,
                max_current_a: None,
                avg_vibration_g: None,
                max_vibration_g: None,
                latest_battery_mv: None,
                latest_rssi_dbm: None,
            });
        }

        let count = rows.len() as u64;
        let denom = rows.len() as f64;
        let mut sum_temp = 0.0;
        let mut sum_curr = 0.0;
        let mut sum_vib = 0.0;
        let mut max_temp = f64::NEG_INFINITY;
        let mut max_curr = f64::NEG_INFINITY;
        let mut max_vib = f64::NEG_INFINITY;

        for row in &rows {
            sum_temp += row.temperature_c;
            sum_curr += row.current_a;
            sum_vib += row.vibration_g;
            if row.temperature_c > max_temp {
                max_temp = row.temperature_c;
            }
            if row.current_a > max_curr {
                max_curr = row.current_a;
            }
            if row.vibration_g > max_vib {
                max_vib = row.vibration_g;
            }
        }

        let latest = &rows[0];
        Ok(DeviceTelemetryStats {
            reading_count: count,
            avg_temperature_c: Some(sum_temp / denom),
            max_temperature_c: Some(max_temp),
            avg_current_a: Some(sum_curr / denom),
            max_current_a: Some(max_curr),
            avg_vibration_g: Some(sum_vib / denom),
            max_vibration_g: Some(max_vib),
            latest_battery_mv: Some(latest.battery_mv),
            latest_rssi_dbm: Some(latest.rssi_dbm),
        })
    }
}
