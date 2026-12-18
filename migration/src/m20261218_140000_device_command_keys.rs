use loco_rs::schema::*;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

/// Command keys live in their own table, one row per device, so device rows (which get
/// logged and serialized) never carry a key.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        create_table(
            m,
            "device_command_keys",
            &[("id", ColType::PkAuto), ("key_hex", ColType::String)],
            &[("device", "")],
        )
        .await?;
        m.create_index(
            Index::create()
                .name("idx-device_command_keys-device_id")
                .table(Alias::new("device_command_keys"))
                .col(Alias::new("device_id"))
                .unique()
                .to_owned(),
        )
        .await
    }

    async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
        drop_table(m, "device_command_keys").await
    }
}
