use futures_util::StreamExt;
use loco_rs::testing::prelude::*;
use serial_test::serial;
use telemetry_gateway::{
    app::App,
    data::protocol::{
        AckStatus, Frame, FrameCodec, FramePayload, TelemetrySample, FLAG_CALIBRATED,
    },
    initializers::tcp_gateway::serve_tcp_listener,
    models::{
        alerts,
        devices::{self, RegisterDeviceParams},
        telemetry_readings,
    },
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::watch,
    time::{timeout, Duration},
};
use tokio_util::codec::FramedRead;

#[tokio::test]
#[serial]
async fn tcp_gateway_streams_fragmented_frames_and_persists_telemetry() {
    let boot = boot_test::<App>().await.unwrap();

    let device = devices::Model::register(
        &boot.app_context.db,
        &RegisterDeviceParams {
            hardware_uid: 0x4455_6677,
            name: "TCP-Gateway-Node".to_string(),
            firmware_version: "3.0.1".to_string(),
            max_temp_c: Some(70.0),
            max_current_a: None,
            max_vibration_g: None,
        },
    )
    .await
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(serve_tcp_listener(
        listener,
        boot.app_context.clone(),
        shutdown_rx,
    ));

    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = FramedRead::new(read_half, FrameCodec);

    // 1. Send fragmented over-temp telemetry frame (1 byte at a time)
    let telemetry = Frame::telemetry(
        0x4455_6677,
        1,
        1_733_580_050_000,
        FLAG_CALIBRATED,
        TelemetrySample {
            temperature_c: 84.5,
            current_a: 6.25,
            vibration_g: 0.9,
            battery_mv: 3600,
            rssi_dbm: -64,
        },
    )
    .encode_to_bytes()
    .unwrap();

    for byte in telemetry.iter() {
        write_half.write_all(&[*byte]).await.unwrap();
    }
    write_half.flush().await.unwrap();

    let reply1 = timeout(Duration::from_secs(5), reader.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        reply1.payload,
        FramePayload::Ack {
            acked_seq: 1,
            status: AckStatus::Ok
        }
    );

    // 2. Send Heartbeat
    let hb = Frame::heartbeat(0x4455_6677, 2, 1_733_580_055_000, 900)
        .encode_to_bytes()
        .unwrap();
    write_half.write_all(&hb).await.unwrap();
    let reply2 = timeout(Duration::from_secs(5), reader.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        reply2.payload,
        FramePayload::Ack {
            acked_seq: 2,
            status: AckStatus::Ok
        }
    );

    // 3. Send corrupted-CRC frame -> expect NACK(BadCrc)
    let mut corrupted = Frame::heartbeat(0x4455_6677, 3, 1_733_580_060_000, 905)
        .encode_to_bytes()
        .unwrap()
        .to_vec();
    corrupted[12] ^= 0xFF;
    write_half.write_all(&corrupted).await.unwrap();
    let reply3 = timeout(Duration::from_secs(5), reader.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        reply3.payload,
        FramePayload::Nack {
            acked_seq: 0,
            status: AckStatus::BadCrc
        }
    );

    // 4. Send unknown device frame -> expect NACK(UnknownDevice)
    let unknown = Frame::heartbeat(0xDEAD_0001, 9, 1_733_580_065_000, 5)
        .encode_to_bytes()
        .unwrap();
    write_half.write_all(&unknown).await.unwrap();
    let reply4 = timeout(Duration::from_secs(5), reader.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        reply4.payload,
        FramePayload::Nack {
            acked_seq: 9,
            status: AckStatus::UnknownDevice
        }
    );

    drop(write_half);
    drop(reader);
    let _ = shutdown_tx.send(true);
    server_task.await.unwrap();

    let latest = telemetry_readings::Model::latest_for_device(&boot.app_context.db, device.id)
        .await
        .unwrap()
        .expect("TCP telemetry sample should be persisted");
    assert!((latest.temperature_c - 84.5).abs() < 0.01);

    let open_alerts = alerts::Model::count_open_for_device(&boot.app_context.db, device.id)
        .await
        .unwrap();
    assert_eq!(open_alerts, 1);

    let updated_dev = devices::Model::find_by_id(&boot.app_context.db, device.id)
        .await
        .unwrap();
    assert_eq!(updated_dev.status, "degraded");
    assert_eq!(updated_dev.last_sequence, 2);
}
