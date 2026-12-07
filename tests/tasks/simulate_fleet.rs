use loco_rs::{boot::run_task, task, testing::prelude::*};
use serial_test::serial;
use telemetry_gateway::{
    app::App,
    models::{alerts, devices},
};

#[tokio::test]
#[serial]
async fn test_can_run_simulate_fleet() {
    let boot = boot_test::<App>().await.unwrap();

    assert!(run_task::<App>(
        &boot.app_context,
        Some(&"fleet:simulate".to_string()),
        &task::Vars::default(),
    )
    .await
    .is_ok());

    let oven = devices::Model::find_by_hardware_uid(&boot.app_context.db, 0x2040_0002)
        .await
        .unwrap();
    assert_eq!(oven.name, "RP2040-Oven-02");
    assert_eq!(oven.status, "degraded");
    assert!(
        alerts::Model::count_open_for_device(&boot.app_context.db, oven.id)
            .await
            .unwrap()
            >= 1
    );
}
