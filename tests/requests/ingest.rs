use axum::http::StatusCode;
use loco_rs::testing::prelude::*;
use serial_test::serial;
use telemetry_gateway::{
    app::App,
    data::protocol::{Frame, TelemetrySample, FLAG_CALIBRATED},
    views::telemetry::{IngestFrameResponse, ProtocolSpecResponse},
};

use super::prepare_data;

#[tokio::test]
#[serial]
async fn binary_ingest_validates_crc_persists_readings_and_triggers_alerts() {
    request::<App, _, _>(|request, ctx| async move {
        let spec_res = request.get("/api/ingest/protocol").await;
        assert_eq!(spec_res.status_code(), StatusCode::OK);
        let spec: ProtocolSpecResponse = serde_json::from_str(&spec_res.text()).unwrap();
        assert_eq!(spec.protocol, "TGW1");
        assert_eq!(spec.header_bytes, 23);

        let logged = prepare_data::init_user_login(&request, &ctx).await;
        let (auth_name, auth_val) = prepare_data::auth_header(&logged.token);

        let dev_res = request
            .post("/api/devices")
            .add_header(auth_name.clone(), auth_val.clone())
            .json(&serde_json::json!({
                "hardware_uid": 0x4000_0001_i64,
                "name": "RP2040-Inverter",
                "firmware_version": "2.0.0",
                "max_temp_c": 75.0
            }))
            .await;
        assert_eq!(dev_res.status_code(), StatusCode::CREATED);
        let dev_json: serde_json::Value = serde_json::from_str(&dev_res.text()).unwrap();
        let pid = dev_json["pid"].as_str().unwrap().to_string();

        // 1. Valid normal reading
        let normal_frame = Frame::telemetry(
            0x4000_0001,
            1,
            1_733_580_010_000,
            FLAG_CALIBRATED,
            TelemetrySample {
                temperature_c: 48.0,
                current_a: 3.5,
                vibration_g: 0.4,
                battery_mv: 3800,
                rssi_dbm: -55,
            },
        )
        .encode_to_bytes()
        .unwrap();

        let ingest_ok = request.post("/api/ingest/frame").bytes(normal_frame).await;
        assert_eq!(ingest_ok.status_code(), StatusCode::ACCEPTED);
        let ok_body: IngestFrameResponse = serde_json::from_str(&ingest_ok.text()).unwrap();
        assert!(ok_body.accepted);
        assert_eq!(ok_body.sequence, 1);

        // 2. Corrupted CRC -> 400 Bad Request
        let mut bad_crc = Frame::heartbeat(0x4000_0001, 2, 1_733_580_011_000, 120)
            .encode_to_bytes()
            .unwrap()
            .to_vec();
        bad_crc[10] ^= 0x80;
        let crc_res = request
            .post("/api/ingest/frame")
            .bytes(bytes::Bytes::from(bad_crc))
            .await;
        assert_eq!(crc_res.status_code(), StatusCode::BAD_REQUEST);

        // 3. Unknown device -> 404 Not Found
        let unknown = Frame::heartbeat(0x9999_9999, 1, 1_733_580_012_000, 10)
            .encode_to_bytes()
            .unwrap();
        let unknown_res = request.post("/api/ingest/frame").bytes(unknown).await;
        assert_eq!(unknown_res.status_code(), StatusCode::NOT_FOUND);

        // 4. Over-temperature anomaly -> triggers critical alert & degraded device status
        let hot_frame = Frame::telemetry(
            0x4000_0001,
            3,
            1_733_580_015_000,
            FLAG_CALIBRATED,
            TelemetrySample {
                temperature_c: 91.2,
                current_a: 4.0,
                vibration_g: 0.5,
                battery_mv: 3750,
                rssi_dbm: -57,
            },
        )
        .encode_to_bytes()
        .unwrap();
        let hot_res = request.post("/api/ingest/frame").bytes(hot_frame).await;
        assert_eq!(hot_res.status_code(), StatusCode::ACCEPTED);

        let tel_res = request
            .get(&format!("/api/devices/{pid}/telemetry"))
            .add_header(auth_name.clone(), auth_val.clone())
            .await;
        assert_eq!(tel_res.status_code(), StatusCode::OK);
        let tel_json: serde_json::Value = serde_json::from_str(&tel_res.text()).unwrap();
        assert_eq!(tel_json["pagination"]["total_items"], 2);

        let dev_after = request
            .get(&format!("/api/devices/{pid}"))
            .add_header(auth_name, auth_val)
            .await;
        assert_eq!(dev_after.status_code(), StatusCode::OK);
        let dev_after_json: serde_json::Value = serde_json::from_str(&dev_after.text()).unwrap();
        assert_eq!(dev_after_json["device"]["status"], "degraded");
        assert_eq!(dev_after_json["open_alerts"], 1);
    })
    .await;
}

#[tokio::test]
#[serial]
async fn duplicate_and_stale_sequences_are_acknowledged_but_not_stored() {
    request::<App, _, _>(|request, ctx| async move {
        let logged = prepare_data::init_user_login(&request, &ctx).await;
        let (auth_name, auth_val) = prepare_data::auth_header(&logged.token);
        let dev_res = request
            .post("/api/devices")
            .add_header(auth_name, auth_val)
            .json(&serde_json::json!({
                "hardware_uid": 0x4000_0002_i64,
                "name": "Replay-Probe",
                "firmware_version": "1.0.0",
                "max_temp_c": 75.0
            }))
            .await;
        assert_eq!(dev_res.status_code(), StatusCode::CREATED);

        let frame = |seq: u32| {
            Frame::telemetry(
                0x4000_0002,
                seq,
                1_733_580_020_000 + u64::from(seq),
                FLAG_CALIBRATED,
                TelemetrySample {
                    temperature_c: 40.0,
                    current_a: 2.0,
                    vibration_g: 0.2,
                    battery_mv: 3700,
                    rssi_dbm: -50,
                },
            )
            .encode_to_bytes()
            .unwrap()
        };
        let post = |seq: u32| {
            let body = frame(seq);
            let request = &request;
            async move {
                let res = request.post("/api/ingest/frame").bytes(body).await;
                assert_eq!(res.status_code(), StatusCode::ACCEPTED, "seq {seq}");
                let parsed: IngestFrameResponse = serde_json::from_str(&res.text()).unwrap();
                assert!(parsed.accepted, "seq {seq} must be acknowledged");
                parsed.reading_id
            }
        };

        assert!(post(5).await.is_some(), "a new sequence is stored");
        assert!(
            post(5).await.is_none(),
            "a duplicate is acknowledged but not stored"
        );
        assert!(
            post(3).await.is_none(),
            "a stale sequence is acknowledged but not stored"
        );
        assert!(post(6).await.is_some(), "the next sequence is stored");
        // Each HTTP request is its own session, so sequence 1 counts as a device reboot.
        assert!(post(1).await.is_some(), "a restart at 1 is stored");
        assert!(
            post(2).await.is_some(),
            "the counter continues after the restart"
        );
    })
    .await;
}
