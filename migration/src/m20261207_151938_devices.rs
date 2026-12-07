use loco_rs::schema::*;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        create_table(
            m,
            "devices",
            &[
                ("id", ColType::PkAuto),
                ("pid", ColType::Uuid),
                ("hardware_uid", ColType::BigIntegerUniq),
                ("name", ColType::String),
                ("firmware_version", ColType::String),
                ("status", ColType::String),
                ("last_seen_at", ColType::TimestampWithTimeZoneNull),
                ("last_sequence", ColType::BigInteger),
                ("max_temp_c", ColType::DoubleNull),
                ("max_current_a", ColType::DoubleNull),
                ("max_vibration_g", ColType::DoubleNull),
            ],
            &[],
        )
        .await
    }

    async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
        drop_table(m, "devices").await
    }
}
