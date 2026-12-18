use chrono::Local;
use loco_rs::prelude::*;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use super::_entities::devices::{self, ActiveModel, Entity, Model};
use super::_entities::{alerts, device_command_keys, telemetry_readings};

pub type Devices = Entity;

#[derive(Debug, Deserialize, Serialize)]
pub struct RegisterDeviceParams {
    pub hardware_uid: i64,
    pub name: String,
    pub firmware_version: String,
    pub max_temp_c: Option<f64>,
    pub max_current_a: Option<f64>,
    pub max_vibration_g: Option<f64>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct UpdateThresholdsParams {
    pub name: Option<String>,
    pub firmware_version: Option<String>,
    pub max_temp_c: Option<f64>,
    pub max_current_a: Option<f64>,
    pub max_vibration_g: Option<f64>,
}

#[derive(Debug, Validate, Deserialize)]
pub struct Validator {
    #[validate(length(
        min = 2,
        max = 80,
        message = "Device name must be between 2 and 80 characters."
    ))]
    pub name: String,
    #[validate(length(
        min = 1,
        max = 32,
        message = "Firmware version must be between 1 and 32 characters."
    ))]
    pub firmware_version: String,
    #[validate(range(
        min = 0,
        max = 4_294_967_295_i64,
        message = "hardware_uid must fit in an unsigned 32-bit integer."
    ))]
    pub hardware_uid: i64,
}

impl Validatable for ActiveModel {
    fn validator(&self) -> Box<dyn Validate> {
        Box::new(Validator {
            name: self.name.as_ref().to_owned(),
            firmware_version: self.firmware_version.as_ref().to_owned(),
            hardware_uid: *self.hardware_uid.as_ref(),
        })
    }
}

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {
    async fn before_save<C>(self, _db: &C, insert: bool) -> std::result::Result<Self, DbErr>
    where
        C: ConnectionTrait,
    {
        self.validate()?;
        let mut this = self;
        if insert {
            let needs_pid = match &this.pid {
                ActiveValue::Set(u) | ActiveValue::Unchanged(u) => u.is_nil(),
                ActiveValue::NotSet => true,
            };
            if needs_pid {
                this.pid = ActiveValue::Set(Uuid::new_v4());
            }
            if matches!(&this.status, ActiveValue::NotSet)
                || matches!(&this.status, ActiveValue::Set(s) if s.is_empty())
            {
                this.status = ActiveValue::Set("offline".to_string());
            }
            if matches!(&this.last_sequence, ActiveValue::NotSet) {
                this.last_sequence = ActiveValue::Set(0);
            }
        } else if this.updated_at.is_unchanged() {
            this.updated_at = ActiveValue::Set(chrono::Utc::now().into());
        }
        Ok(this)
    }
}

impl Model {
    /// Finds a device by primary key `id`.
    ///
    /// # Errors
    /// Returns [`ModelError::EntityNotFound`] when no device matches `id`.
    pub async fn find_by_id(db: &DatabaseConnection, id: i64) -> ModelResult<Self> {
        devices::Entity::find_by_id(id)
            .one(db)
            .await?
            .ok_or_else(|| ModelError::EntityNotFound)
    }

    /// Finds a device by its public UUID `pid`.
    ///
    /// # Errors
    /// Returns [`ModelError::EntityNotFound`] when `pid` is invalid or does not match a device.
    pub async fn find_by_pid(db: &DatabaseConnection, pid: &str) -> ModelResult<Self> {
        let Ok(parsed) = Uuid::parse_str(pid) else {
            return Err(ModelError::EntityNotFound);
        };
        devices::Entity::find()
            .filter(
                model::query::condition()
                    .eq(devices::Column::Pid, parsed)
                    .build(),
            )
            .one(db)
            .await?
            .ok_or_else(|| ModelError::EntityNotFound)
    }

    /// Finds a device by its 32-bit wire `hardware_uid`.
    ///
    /// # Errors
    /// Returns [`ModelError::EntityNotFound`] when no device owns `hardware_uid`.
    pub async fn find_by_hardware_uid(
        db: &DatabaseConnection,
        hardware_uid: i64,
    ) -> ModelResult<Self> {
        devices::Entity::find()
            .filter(
                model::query::condition()
                    .eq(devices::Column::HardwareUid, hardware_uid)
                    .build(),
            )
            .one(db)
            .await?
            .ok_or_else(|| ModelError::EntityNotFound)
    }

    /// Registers a new device inside a transaction, enforcing `hardware_uid` uniqueness.
    ///
    /// # Errors
    /// Returns [`ModelError::EntityAlreadyExists`] on duplicate `hardware_uid` or [`ModelError::Validation`] on invalid fields.
    pub async fn register(
        db: &DatabaseConnection,
        params: &RegisterDeviceParams,
    ) -> ModelResult<Self> {
        let txn = db.begin().await?;

        if devices::Entity::find()
            .filter(
                model::query::condition()
                    .eq(devices::Column::HardwareUid, params.hardware_uid)
                    .build(),
            )
            .one(&txn)
            .await?
            .is_some()
        {
            return Err(ModelError::EntityAlreadyExists {});
        }

        let device = devices::ActiveModel {
            pid: ActiveValue::Set(Uuid::new_v4()),
            hardware_uid: ActiveValue::Set(params.hardware_uid),
            name: ActiveValue::Set(params.name.trim().to_string()),
            firmware_version: ActiveValue::Set(params.firmware_version.trim().to_string()),
            status: ActiveValue::Set("offline".to_string()),
            last_sequence: ActiveValue::Set(0),
            max_temp_c: ActiveValue::Set(params.max_temp_c),
            max_current_a: ActiveValue::Set(params.max_current_a),
            max_vibration_g: ActiveValue::Set(params.max_vibration_g),
            ..Default::default()
        }
        .insert(&txn)
        .await?;

        txn.commit().await?;
        Ok(device)
    }

    /// Lists devices ordered newest first with pagination.
    ///
    /// # Errors
    /// Returns an error if the database query fails.
    pub async fn list_paginated(
        db: &DatabaseConnection,
        pagination: &query::PaginationQuery,
    ) -> loco_rs::Result<query::PageResponse<Self>> {
        query::paginate(
            db,
            devices::Entity::find().order_by_desc(devices::Column::Id),
            None,
            pagination,
        )
        .await
    }

    /// Deletes a device along with its readings, alerts and command key atomically.
    ///
    /// # Errors
    /// Returns [`ModelError::EntityNotFound`] if the device does not exist.
    pub async fn delete_with_relations(db: &DatabaseConnection, pid: &str) -> ModelResult<()> {
        let device = Self::find_by_pid(db, pid).await?;
        let txn = db.begin().await?;

        alerts::Entity::delete_many()
            .filter(
                model::query::condition()
                    .eq(alerts::Column::DeviceId, device.id)
                    .build(),
            )
            .exec(&txn)
            .await?;

        telemetry_readings::Entity::delete_many()
            .filter(
                model::query::condition()
                    .eq(telemetry_readings::Column::DeviceId, device.id)
                    .build(),
            )
            .exec(&txn)
            .await?;

        device_command_keys::Entity::delete_many()
            .filter(
                model::query::condition()
                    .eq(device_command_keys::Column::DeviceId, device.id)
                    .build(),
            )
            .exec(&txn)
            .await?;

        devices::Entity::delete_by_id(device.id).exec(&txn).await?;
        txn.commit().await?;
        Ok(())
    }
}

impl ActiveModel {
    /// Updates last contact timestamp, sequence number, and connection status.
    ///
    /// # Errors
    /// Returns an error if persisting the device update fails.
    pub async fn record_contact(
        mut self,
        db: &DatabaseConnection,
        sequence: i64,
        status: &str,
    ) -> ModelResult<Model> {
        self.last_seen_at = ActiveValue::Set(Some(Local::now().into()));
        self.last_sequence = ActiveValue::Set(sequence);
        self.status = ActiveValue::Set(status.to_string());
        self.update(db).await.map_err(ModelError::from)
    }

    /// Updates device metadata and optional per-device alert thresholds.
    ///
    /// # Errors
    /// Returns [`ModelError::Validation`] if updated metadata violates model constraints.
    pub async fn update_thresholds(
        mut self,
        db: &DatabaseConnection,
        params: &UpdateThresholdsParams,
    ) -> ModelResult<Model> {
        if let Some(name) = &params.name {
            self.name = ActiveValue::Set(name.trim().to_string());
        }
        if let Some(fw) = &params.firmware_version {
            self.firmware_version = ActiveValue::Set(fw.trim().to_string());
        }
        if params.max_temp_c.is_some() {
            self.max_temp_c = ActiveValue::Set(params.max_temp_c);
        }
        if params.max_current_a.is_some() {
            self.max_current_a = ActiveValue::Set(params.max_current_a);
        }
        if params.max_vibration_g.is_some() {
            self.max_vibration_g = ActiveValue::Set(params.max_vibration_g);
        }
        self.update(db).await.map_err(ModelError::from)
    }
}
