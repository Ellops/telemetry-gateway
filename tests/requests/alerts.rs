use axum::http::StatusCode;
use loco_rs::testing::prelude::*;
use serial_test::serial;
use telemetry_gateway::{
    app::App,
    data::protocol::{Frame, TelemetrySample, FLAG_FAULT},
    views::alerts::AlertResponse,
};

use super::prepare_data;

#[tokio::test]
#[serial]
async fn lists_open_alerts_and_acknowledges_alert() {
    request::<App, _, _>(|request, ctx| async move {
        let logged = prepare_data::init_user_login(&request, &ctx).await;
        let (auth_name, auth_val) = prepare_data::auth_header(&logged.token);

        let unauth = request.get("/api/alerts").await;
        assert_eq!(unauth.status_code(), StatusCode::UNAUTHORIZED);

        request
            .post("/api/devices")
            .add_header(auth_name.clone(), auth_val.clone())
            .json(&serde_json::json!({
                "hardware_uid": 0x5000_0001_i64,
                "name": "STM32-Servo-01",
                "firmware_version": "1.0.0"
            }))
            .await;

        let fault_frame = Frame::telemetry(
            0x5000_0001,
            10,
            1_733_580_020_000,
            FLAG_FAULT,
            TelemetrySample {
                temperature_c: 42.0,
                current_a: 2.0,
                vibration_g: 0.2,
                battery_mv: 3800,
                rssi_dbm: -50,
            },
        )
        .encode_to_bytes()
        .unwrap();

        let ingest = request.post("/api/ingest/frame").bytes(fault_frame).await;
        assert_eq!(ingest.status_code(), StatusCode::ACCEPTED);

        let open_res = request
            .get("/api/alerts?open=true")
            .add_header(auth_name.clone(), auth_val.clone())
            .await;
        assert_eq!(open_res.status_code(), StatusCode::OK);
        let open_json: serde_json::Value = serde_json::from_str(&open_res.text()).unwrap();
        assert_eq!(open_json["pagination"]["total_items"], 1);

        let alert_id = open_json["results"][0]["id"].as_i64().unwrap();
        let ack_res = request
            .post(&format!("/api/alerts/{alert_id}/ack"))
            .add_header(auth_name.clone(), auth_val.clone())
            .await;
        assert_eq!(ack_res.status_code(), StatusCode::OK);
        let acked: AlertResponse = serde_json::from_str(&ack_res.text()).unwrap();
        assert!(acked.acknowledged);
        assert!(acked.acknowledged_at.is_some());

        let open_after = request
            .get("/api/alerts?open=true")
            .add_header(auth_name, auth_val)
            .await;
        assert_eq!(open_after.status_code(), StatusCode::OK);
        let open_after_json: serde_json::Value = serde_json::from_str(&open_after.text()).unwrap();
        assert_eq!(open_after_json["pagination"]["total_items"], 0);
    })
    .await;
}
