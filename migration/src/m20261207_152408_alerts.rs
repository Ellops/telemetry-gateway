use loco_rs::schema::*;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        create_table(
            m,
            "alerts",
            &[
                ("id", ColType::PkAuto),
                ("reading_id", ColType::BigIntegerNull),
                ("severity", ColType::String),
                ("metric", ColType::String),
                ("message", ColType::String),
                ("value", ColType::Double),
                ("threshold", ColType::Double),
                ("acknowledged", ColType::Boolean),
                ("acknowledged_at", ColType::TimestampWithTimeZoneNull),
            ],
            &[("device", "")],
        )
        .await
    }

    async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
        drop_table(m, "alerts").await
    }
}
