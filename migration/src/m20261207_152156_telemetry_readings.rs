use loco_rs::schema::*;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        create_table(
            m,
            "telemetry_readings",
            &[
                ("id", ColType::PkAuto),
                ("sequence", ColType::BigInteger),
                ("device_timestamp_ms", ColType::BigInteger),
                ("temperature_c", ColType::Double),
                ("current_a", ColType::Double),
                ("vibration_g", ColType::Double),
                ("battery_mv", ColType::BigInteger),
                ("rssi_dbm", ColType::BigInteger),
                ("flags", ColType::BigInteger),
            ],
            &[("device", "")],
        )
        .await
    }

    async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
        drop_table(m, "telemetry_readings").await
    }
}
