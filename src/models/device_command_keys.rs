//! Stored command keys, one per device.
//!
//! Rows hold the key as lowercase hex. The gateway needs the key itself to sign commands, so
//! the database file is as sensitive as the keys: keep it out of backups that others can read.
//! Keys leave this module only as [`CommandKey`], whose `Debug` output is redacted, and no API
//! returns them.

use loco_rs::prelude::*;

pub use super::_entities::device_command_keys::{self, ActiveModel, Column, Entity, Model};
use super::_entities::devices;
use crate::data::command_keys::CommandKey;

pub type DeviceCommandKeys = Entity;

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {
    async fn before_save<C>(self, _db: &C, insert: bool) -> std::result::Result<Self, DbErr>
    where
        C: ConnectionTrait,
    {
        let mut this = self;
        if !insert && this.updated_at.is_unchanged() {
            this.updated_at = ActiveValue::Set(chrono::Utc::now().into());
        }
        Ok(this)
    }
}

impl Model {
    /// The device's key, or `None` if it has none.
    ///
    /// # Errors
    /// Returns an error if the query fails or the stored value is not a usable key.
    pub async fn find_for_device<C: ConnectionTrait>(
        db: &C,
        device_id: i64,
    ) -> ModelResult<Option<CommandKey>> {
        let Some(row) = Entity::find()
            .filter(Column::DeviceId.eq(device_id))
            .one(db)
            .await?
        else {
            return Ok(None);
        };
        CommandKey::from_hex(&row.key_hex).map(Some).map_err(|err| {
            ModelError::Message(format!("stored command key for device {device_id}: {err}"))
        })
    }

    /// Whether the device has a key, without reading it.
    ///
    /// # Errors
    /// Returns an error if the query fails.
    pub async fn exists_for_device<C: ConnectionTrait>(
        db: &C,
        device_id: i64,
    ) -> ModelResult<bool> {
        Ok(Entity::find()
            .filter(Column::DeviceId.eq(device_id))
            .count(db)
            .await?
            > 0)
    }

    /// Sets the device's key, replacing any earlier one.
    ///
    /// # Errors
    /// Returns an error if the write fails.
    pub async fn set_for_device<C: ConnectionTrait>(
        db: &C,
        device_id: i64,
        key: &CommandKey,
    ) -> ModelResult<()> {
        let existing = Entity::find()
            .filter(Column::DeviceId.eq(device_id))
            .one(db)
            .await?;
        match existing {
            Some(row) => {
                let mut row = row.into_active_model();
                row.key_hex = ActiveValue::Set(key.to_hex());
                row.update(db).await?;
            }
            None => {
                ActiveModel {
                    device_id: ActiveValue::Set(device_id),
                    key_hex: ActiveValue::Set(key.to_hex()),
                    ..Default::default()
                }
                .insert(db)
                .await?;
            }
        }
        Ok(())
    }

    /// Removes the device's key. Returns whether it had one.
    ///
    /// # Errors
    /// Returns an error if the delete fails.
    pub async fn remove_for_device<C: ConnectionTrait>(
        db: &C,
        device_id: i64,
    ) -> ModelResult<bool> {
        let res = Entity::delete_many()
            .filter(Column::DeviceId.eq(device_id))
            .exec(db)
            .await?;
        Ok(res.rows_affected > 0)
    }

    /// Sets the keys for many devices, by hardware UID, in one transaction.
    ///
    /// If any UID is not a registered device, nothing is written and the error lists every
    /// unknown UID. Returns the number of keys written.
    ///
    /// # Errors
    /// Returns [`ModelError::Message`] for unknown UIDs, or an error if a write fails.
    pub async fn import(db: &DatabaseConnection, keys: &[(u32, CommandKey)]) -> ModelResult<usize> {
        let txn = db.begin().await?;
        let mut targets = Vec::with_capacity(keys.len());
        let mut unknown = Vec::new();
        for (uid, key) in keys {
            let device = devices::Entity::find()
                .filter(devices::Column::HardwareUid.eq(i64::from(*uid)))
                .one(&txn)
                .await?;
            match device {
                Some(device) => targets.push((device.id, key)),
                None => unknown.push(format!("0x{uid:08x}")),
            }
        }
        if !unknown.is_empty() {
            return Err(ModelError::Message(format!(
                "no device registered with UID {}: register them first, nothing was imported",
                unknown.join(", ")
            )));
        }
        for (device_id, key) in &targets {
            Self::set_for_device(&txn, *device_id, key).await?;
        }
        txn.commit().await?;
        Ok(targets.len())
    }
}
