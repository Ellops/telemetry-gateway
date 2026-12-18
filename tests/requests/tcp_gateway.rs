use futures_util::StreamExt;
use loco_rs::testing::prelude::*;
use serial_test::serial;
use telemetry_gateway::{
    app::App,
    data::command_keys::CommandKey,
    data::protocol::{
        AckStatus, CommandOpcode, Frame, FrameCodec, FramePayload, TelemetrySample, TlvEntry,
        TlvTelemetry, TlvValue, CH_CURRENT_A, CH_POWER_WATTS, CH_RELAY_0, CH_TEMPERATURE_C,
        DEFAULT_COMMAND_PSK, FLAG_CALIBRATED,
    },
    initializers::tcp_gateway::{serve_tcp_listener, TcpDeviceRegistry},
    models::{
        alerts, device_command_keys,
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

#[tokio::test]
#[serial]
async fn tcp_gateway_accepts_v2_tlv_and_dispatches_signed_downlink_command() {
    let boot = boot_test::<App>().await.unwrap();

    let uid = 0x5566_7788u32;
    let device = devices::Model::register(
        &boot.app_context.db,
        &RegisterDeviceParams {
            hardware_uid: i64::from(uid),
            name: "TGW2-Node".to_string(),
            firmware_version: "2.0.0".to_string(),
            max_temp_c: Some(75.0),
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

    // 1. Send 0x05 TlvTelemetry frame
    let tlv = Frame::tlv_telemetry(
        uid,
        1,
        1_733_590_000_000,
        FLAG_CALIBRATED,
        TlvTelemetry {
            entries: vec![
                TlvEntry {
                    channel_id: CH_TEMPERATURE_C,
                    value: TlvValue::F32(29.25),
                },
                TlvEntry {
                    channel_id: CH_CURRENT_A,
                    value: TlvValue::F32(2.1),
                },
                TlvEntry {
                    channel_id: CH_RELAY_0,
                    value: TlvValue::Bool(false),
                },
                TlvEntry {
                    channel_id: CH_POWER_WATTS,
                    value: TlvValue::U16(462),
                },
            ],
        },
    )
    .encode_to_bytes()
    .unwrap();
    write_half.write_all(&tlv).await.unwrap();
    write_half.flush().await.unwrap();

    let ack = timeout(Duration::from_secs(5), reader.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        ack.payload,
        FramePayload::Ack {
            acked_seq: 1,
            status: AckStatus::Ok,
        }
    );

    // 2. Dispatch signed SetRelay(0, 1) command via TcpDeviceRegistry
    let registry = TcpDeviceRegistry::get_or_init(&boot.app_context);
    let nonce = registry
        .send_command(uid, CommandOpcode::SetRelay, 0, 1, DEFAULT_COMMAND_PSK)
        .await
        .expect("dispatch signed command");
    assert_eq!(nonce, 1);

    let cmd_frame = timeout(Duration::from_secs(5), reader.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .unwrap();
    match cmd_frame.payload {
        FramePayload::Command(cmd) => {
            assert_eq!(cmd.cmd_nonce, 1);
            assert_eq!(cmd.opcode, CommandOpcode::SetRelay);
            assert_eq!(cmd.target, 0);
            assert_eq!(cmd.param_i32, 1);
            assert!(cmd.verify_hmac(uid, DEFAULT_COMMAND_PSK));
        }
        other => panic!("expected Command frame, got {other:?}"),
    }

    // 3. Device sends ACK(Ok) back for cmd_nonce=1 and gateway handles cleanly
    let cmd_ack = Frame::ack(uid, 1, AckStatus::Ok).encode_to_bytes().unwrap();
    write_half.write_all(&cmd_ack).await.unwrap();
    write_half.flush().await.unwrap();

    // Send one more heartbeat to confirm connection remained clean (no spurious NACK)
    let hb = Frame::heartbeat(uid, 2, 1_733_590_005_000, 120)
        .encode_to_bytes()
        .unwrap();
    write_half.write_all(&hb).await.unwrap();
    let hb_ack = timeout(Duration::from_secs(5), reader.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        hb_ack.payload,
        FramePayload::Ack {
            acked_seq: 2,
            status: AckStatus::Ok,
        }
    );

    drop(write_half);
    drop(reader);
    let _ = shutdown_tx.send(true);
    server_task.await.unwrap();

    let latest = telemetry_readings::Model::latest_for_device(&boot.app_context.db, device.id)
        .await
        .unwrap()
        .expect("TLV telemetry should persist to SQLite");
    assert!((latest.temperature_c - 29.25).abs() < 0.01);
}

#[tokio::test]
#[serial]
async fn rest_dispatch_signs_with_the_device_key() {
    request::<App, _, _>(|request, ctx| async move {
        let logged = super::prepare_data::init_user_login(&request, &ctx).await;
        let (auth_name, auth_val) = super::prepare_data::auth_header(&logged.token);

        let uid = 0x6677_8899_u32;
        let device = devices::Model::register(
            &ctx.db,
            &RegisterDeviceParams {
                hardware_uid: i64::from(uid),
                name: "Keyed-Node".to_string(),
                firmware_version: "2.0.0".to_string(),
                max_temp_c: None,
                max_current_a: None,
                max_vibration_g: None,
            },
        )
        .await
        .unwrap();
        let key = CommandKey::from_hex(&"5a".repeat(32)).unwrap();
        device_command_keys::Model::set_for_device(&ctx.db, device.id, &key)
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(serve_tcp_listener(listener, ctx.clone(), shutdown_rx));

        let stream = TcpStream::connect(addr).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = FramedRead::new(read_half, FrameCodec);
        let hb = Frame::heartbeat(uid, 1, 1_733_590_000_000, 5)
            .encode_to_bytes()
            .unwrap();
        write_half.write_all(&hb).await.unwrap();
        let ack = timeout(Duration::from_secs(5), reader.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(
            ack.payload,
            FramePayload::Ack { acked_seq: 1, .. }
        ));

        let res = request
            .post(&format!("/api/devices/{}/commands", device.pid))
            .add_header(auth_name, auth_val)
            .json(&serde_json::json!({"opcode": "set_relay", "target": 0, "value": 1}))
            .await;
        assert_eq!(res.status_code(), 200, "{}", res.text());
        let body: serde_json::Value = serde_json::from_str(&res.text()).unwrap();
        assert_eq!(body["signed_with"], "device");

        let cmd_frame = timeout(Duration::from_secs(5), reader.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        match cmd_frame.payload {
            FramePayload::Command(cmd) => {
                assert!(cmd.verify_hmac(uid, key.as_bytes()));
                assert!(
                    !cmd.verify_hmac(uid, DEFAULT_COMMAND_PSK),
                    "a keyed device must not get development-key commands"
                );
            }
            other => panic!("expected Command frame, got {other:?}"),
        }

        drop(write_half);
        drop(reader);
        let _ = shutdown_tx.send(true);
        server_task.await.unwrap();
    })
    .await;
}
