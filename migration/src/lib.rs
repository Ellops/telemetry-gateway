#![allow(elided_lifetimes_in_paths)]
#![allow(clippy::wildcard_imports)]
pub use sea_orm_migration::prelude::*;
mod m20220101_000001_users;

mod m20261207_151938_devices;
mod m20261207_152156_telemetry_readings;
mod m20261207_152408_alerts;
mod m20261218_140000_device_command_keys;
pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20220101_000001_users::Migration),
            Box::new(m20261207_151938_devices::Migration),
            Box::new(m20261207_152156_telemetry_readings::Migration),
            Box::new(m20261207_152408_alerts::Migration),
            Box::new(m20261218_140000_device_command_keys::Migration),
            // inject-above (do not remove this comment)
        ]
    }
}
