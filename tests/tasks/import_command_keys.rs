use loco_rs::{boot::run_task, task, testing::prelude::*};
use serial_test::serial;
use telemetry_gateway::{
    app::App,
    models::{
        device_command_keys,
        devices::{self, RegisterDeviceParams},
    },
};

async fn register(ctx: &loco_rs::app::AppContext, uid: u32) -> devices::Model {
    devices::Model::register(
        &ctx.db,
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

fn write_key_file(name: &str, entries: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("tgw-{}-{name}.json", std::process::id()));
    std::fs::write(
        &path,
        format!(r#"{{"format":"tgw-command-keys","version":1,"keys":[{entries}]}}"#),
    )
    .unwrap();
    path
}

async fn import(ctx: &loco_rs::app::AppContext, path: &std::path::Path) -> loco_rs::Result<()> {
    run_task::<App>(
        ctx,
        Some(&"keys:import".to_string()),
        &task::Vars::from_cli_args(vec![(
            "file".to_string(),
            path.to_string_lossy().into_owned(),
        )]),
    )
    .await
}

#[tokio::test]
#[serial]
async fn imports_a_key_file_for_registered_devices() {
    let boot = boot_test::<App>().await.unwrap();
    let ctx = &boot.app_context;
    let a = register(ctx, 0x3200_0011).await;
    let b = register(ctx, 0x3200_0012).await;
    let key_a = "1a".repeat(32);
    let key_b = "2b".repeat(32);

    let path = write_key_file(
        "good",
        &format!(
            r#"{{"device_uid":"0x32000011","command_key":"{key_a}"}},
               {{"device_uid":838860818,"command_key":"{key_b}"}}"#
        ),
    );
    let result = import(ctx, &path).await;
    std::fs::remove_file(&path).unwrap();
    result.unwrap();

    let stored_a = device_command_keys::Model::find_for_device(&ctx.db, a.id)
        .await
        .unwrap()
        .unwrap();
    let stored_b = device_command_keys::Model::find_for_device(&ctx.db, b.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_a.to_hex(), key_a);
    assert_eq!(stored_b.to_hex(), key_b);
}

#[tokio::test]
#[serial]
async fn imports_nothing_from_a_file_with_a_bad_entry() {
    let boot = boot_test::<App>().await.unwrap();
    let ctx = &boot.app_context;
    let a = register(ctx, 0x3200_0013).await;

    let good = "3c".repeat(32);
    for (name, entries) in [
        (
            "unknown",
            format!(
                r#"{{"device_uid":"0x32000013","command_key":"{good}"}},
                   {{"device_uid":"0x320000ff","command_key":"{good}"}}"#
            ),
        ),
        (
            "weak",
            format!(
                r#"{{"device_uid":"0x32000013","command_key":"{good}"}},
                   {{"device_uid":"0x32000013","command_key":"{}"}}"#,
                "0".repeat(64)
            ),
        ),
    ] {
        let path = write_key_file(name, &entries);
        let result = import(ctx, &path).await;
        std::fs::remove_file(&path).unwrap();
        assert!(result.is_err(), "{name} file should be refused");
        assert!(
            !device_command_keys::Model::exists_for_device(&ctx.db, a.id)
                .await
                .unwrap(),
            "{name} file must import nothing"
        );
    }

    let missing = import(ctx, std::path::Path::new("no-such-keys.json")).await;
    assert!(missing.is_err());
}
