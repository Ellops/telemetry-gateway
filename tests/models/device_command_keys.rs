use loco_rs::testing::prelude::*;
use sea_orm::{DatabaseConnection, EntityTrait, PaginatorTrait};
use serial_test::serial;
use telemetry_gateway::{
    app::App,
    data::command_keys::CommandKey,
    models::{
        device_command_keys,
        devices::{self, RegisterDeviceParams},
    },
};

fn key(last: u8) -> CommandKey {
    let mut bytes = [0x5a_u8; 32];
    bytes[31] = last;
    CommandKey::from_bytes(bytes).unwrap()
}

async fn register(db: &DatabaseConnection, uid: u32) -> devices::Model {
    devices::Model::register(
        db,
        &RegisterDeviceParams {
            hardware_uid: i64::from(uid),
            name: format!("Node-{uid:08x}"),
            firmware_version: "1.0.0".to_string(),
            max_temp_c: None,
            max_current_a: None,
            max_vibration_g: None,
        },
    )
    .await
    .unwrap()
}

#[tokio::test]
#[serial]
async fn sets_rotates_and_removes_one_key_per_device() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;
    let device = register(db, 0x3200_0001).await;

    assert_eq!(
        device_command_keys::Model::find_for_device(db, device.id)
            .await
            .unwrap(),
        None
    );
    assert!(
        !device_command_keys::Model::exists_for_device(db, device.id)
            .await
            .unwrap()
    );

    device_command_keys::Model::set_for_device(db, device.id, &key(1))
        .await
        .unwrap();
    device_command_keys::Model::set_for_device(db, device.id, &key(2))
        .await
        .unwrap();
    assert_eq!(
        device_command_keys::Model::find_for_device(db, device.id)
            .await
            .unwrap(),
        Some(key(2)),
        "setting a key again rotates it"
    );
    assert_eq!(
        device_command_keys::Entity::find().count(db).await.unwrap(),
        1,
        "rotation keeps one row per device"
    );

    assert!(device_command_keys::Model::remove_for_device(db, device.id)
        .await
        .unwrap());
    assert!(
        !device_command_keys::Model::remove_for_device(db, device.id)
            .await
            .unwrap()
    );
    assert!(
        !device_command_keys::Model::exists_for_device(db, device.id)
            .await
            .unwrap()
    );
}

#[tokio::test]
#[serial]
async fn deleting_a_device_deletes_its_key() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;
    let device = register(db, 0x3200_0002).await;
    device_command_keys::Model::set_for_device(db, device.id, &key(3))
        .await
        .unwrap();

    devices::Model::delete_with_relations(db, &device.pid.to_string())
        .await
        .unwrap();
    assert_eq!(
        device_command_keys::Entity::find().count(db).await.unwrap(),
        0
    );
}

#[tokio::test]
#[serial]
async fn import_writes_every_key_or_none() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;
    let a = register(db, 0x3200_0003).await;
    let b = register(db, 0x3200_0004).await;

    let err = device_command_keys::Model::import(
        db,
        &[
            (0x3200_0003, key(4)),
            (0x3200_0099, key(5)),
            (0x3200_0098, key(6)),
        ],
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("0x32000099") && err.contains("0x32000098"),
        "{err}"
    );
    assert_eq!(
        device_command_keys::Entity::find().count(db).await.unwrap(),
        0,
        "a file with an unknown UID imports nothing"
    );

    let written =
        device_command_keys::Model::import(db, &[(0x3200_0003, key(7)), (0x3200_0004, key(8))])
            .await
            .unwrap();
    assert_eq!(written, 2);
    assert_eq!(
        device_command_keys::Model::find_for_device(db, a.id)
            .await
            .unwrap(),
        Some(key(7))
    );
    assert_eq!(
        device_command_keys::Model::find_for_device(db, b.id)
            .await
            .unwrap(),
        Some(key(8))
    );
}
