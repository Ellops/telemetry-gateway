use loco_rs::{bgworker::BackgroundWorker, testing::prelude::*};
use serial_test::serial;
use telemetry_gateway::{
    app::App,
    data::protocol::{Frame, FramePayload, TelemetrySample, FLAG_CALIBRATED},
    models::{
        alerts,
        devices::{self, RegisterDeviceParams},
        telemetry_readings,
    },
    workers::alert_evaluator::{Worker, WorkerArgs},
};

#[tokio::test]
#[serial]
async fn test_run_alert_evaluator_worker() {
    let boot = boot_test::<App>().await.unwrap();

    let device = devices::Model::register(
        &boot.app_context.db,
        &RegisterDeviceParams {
            hardware_uid: 0x1122_3344,
            name: "Worker-Test-Motor".to_string(),
            firmware_version: "1.0.0".to_string(),
            max_temp_c: Some(70.0),
            max_current_a: None,
            max_vibration_g: None,
        },
    )
    .await
    .unwrap();

    let frame = Frame::telemetry(
        0x1122_3344,
        1,
        1_733_580_100_000,
        FLAG_CALIBRATED,
        TelemetrySample {
            temperature_c: 88.5,
            current_a: 4.0,
            vibration_g: 0.4,
            battery_mv: 3700,
            rssi_dbm: -60,
        },
    );
    let FramePayload::Telemetry(sample) = &frame.payload else {
        unreachable!();
    };

    let reading =
        telemetry_readings::Model::record_sample(&boot.app_context.db, device.id, &frame, sample)
            .await
            .unwrap();

    assert!(Worker::perform_later(
        &boot.app_context,
        WorkerArgs {
            device_id: device.id,
            reading_id: reading.id,
        },
    )
    .await
    .is_ok());

    let open_count = alerts::Model::count_open_for_device(&boot.app_context.db, device.id)
        .await
        .unwrap();
    assert_eq!(open_count, 1);

    let updated = devices::Model::find_by_id(&boot.app_context.db, device.id)
        .await
        .unwrap();
    assert_eq!(updated.status, "degraded");
}
