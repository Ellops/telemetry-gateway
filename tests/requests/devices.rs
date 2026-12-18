use axum::http::StatusCode;
use loco_rs::testing::prelude::*;
use serial_test::serial;
use telemetry_gateway::{
    app::App,
    views::devices::{DeviceDetailResponse, DeviceResponse},
};

use super::prepare_data;

#[tokio::test]
#[serial]
async fn requires_jwt_and_supports_device_crud() {
    request::<App, _, _>(|request, ctx| async move {
        let unauth = request.get("/api/devices").await;
        assert_eq!(unauth.status_code(), StatusCode::UNAUTHORIZED);

        let logged = prepare_data::init_user_login(&request, &ctx).await;
        let (auth_name, auth_val) = prepare_data::auth_header(&logged.token);

        let create_payload = serde_json::json!({
            "hardware_uid": 0x3200_1001_i64,
            "name": "ESP32-Drive-A",
            "firmware_version": "1.2.3",
            "max_temp_c": 70.0,
            "max_current_a": 12.5,
            "max_vibration_g": 1.8
        });

        let created = request
            .post("/api/devices")
            .add_header(auth_name.clone(), auth_val.clone())
            .json(&create_payload)
            .await;
        assert_eq!(created.status_code(), StatusCode::CREATED);
        let dev: DeviceResponse = serde_json::from_str(&created.text()).unwrap();
        assert_eq!(dev.name, "ESP32-Drive-A");
        assert_eq!(dev.status, "offline");
        assert_eq!(dev.hardware_uid, 0x3200_1001);

        let dup = request
            .post("/api/devices")
            .add_header(auth_name.clone(), auth_val.clone())
            .json(&create_payload)
            .await;
        assert_eq!(dup.status_code(), StatusCode::CONFLICT);

        let list_res = request
            .get("/api/devices")
            .add_header(auth_name.clone(), auth_val.clone())
            .await;
        assert_eq!(list_res.status_code(), StatusCode::OK);
        let list_json: serde_json::Value = serde_json::from_str(&list_res.text()).unwrap();
        assert_eq!(list_json["pagination"]["total_items"], 1);

        let show_res = request
            .get(&format!("/api/devices/{}", dev.pid))
            .add_header(auth_name.clone(), auth_val.clone())
            .await;
        assert_eq!(show_res.status_code(), StatusCode::OK);
        let detail: DeviceDetailResponse = serde_json::from_str(&show_res.text()).unwrap();
        assert_eq!(detail.open_alerts, 0);
        assert!(detail.latest_reading.is_none());

        let patched = request
            .patch(&format!("/api/devices/{}/thresholds", dev.pid))
            .add_header(auth_name.clone(), auth_val.clone())
            .json(&serde_json::json!({
                "firmware_version": "1.3.0",
                "max_temp_c": 82.5
            }))
            .await;
        assert_eq!(patched.status_code(), StatusCode::OK);
        let patched_dev: DeviceResponse = serde_json::from_str(&patched.text()).unwrap();
        assert_eq!(patched_dev.firmware_version, "1.3.0");
        assert_eq!(patched_dev.max_temp_c, Some(82.5));

        let stats_res = request
            .get(&format!("/api/devices/{}/stats", dev.pid))
            .add_header(auth_name.clone(), auth_val.clone())
            .await;
        assert_eq!(stats_res.status_code(), StatusCode::OK);
        let stats_json: serde_json::Value = serde_json::from_str(&stats_res.text()).unwrap();
        assert_eq!(stats_json["stats"]["reading_count"], 0);

        let deleted = request
            .delete(&format!("/api/devices/{}", dev.pid))
            .add_header(auth_name.clone(), auth_val.clone())
            .await;
        assert_eq!(deleted.status_code(), StatusCode::NO_CONTENT);

        let missing = request
            .get(&format!("/api/devices/{}", dev.pid))
            .add_header(auth_name, auth_val)
            .await;
        assert_eq!(missing.status_code(), StatusCode::NOT_FOUND);
    })
    .await;
}

#[tokio::test]
#[serial]
async fn command_keys_are_write_only_and_gate_dispatch() {
    request::<App, _, _>(|request, ctx| async move {
        let logged = prepare_data::init_user_login(&request, &ctx).await;
        let (auth_name, auth_val) = prepare_data::auth_header(&logged.token);

        let created = request
            .post("/api/devices")
            .add_header(auth_name.clone(), auth_val.clone())
            .json(&serde_json::json!({
                "hardware_uid": 0x3200_2001_i64,
                "name": "ESP32-Keyed",
                "firmware_version": "1.0.0"
            }))
            .await;
        assert_eq!(created.status_code(), StatusCode::CREATED);
        let dev: DeviceResponse = serde_json::from_str(&created.text()).unwrap();
        let key_url = format!("/api/devices/{}/command-key", dev.pid);
        let command = serde_json::json!({"opcode": "set_relay", "target": 0, "value": 1});

        // No key and no dev mode (test config): the command is refused before anything is sent.
        let refused = request
            .post(&format!("/api/devices/{}/commands", dev.pid))
            .add_header(auth_name.clone(), auth_val.clone())
            .json(&command)
            .await;
        assert_eq!(refused.status_code(), StatusCode::CONFLICT);
        assert!(
            refused.text().contains("no command key"),
            "{}",
            refused.text()
        );

        let key_hex = "c0ffee".repeat(10) + "abcd";
        let unauth = request
            .put(&key_url)
            .json(&serde_json::json!({ "command_key": key_hex }))
            .await;
        assert_eq!(unauth.status_code(), StatusCode::UNAUTHORIZED);

        let dev_key_hex: String = b"tgw2-dev-psk-change-in-prod-0001"
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        for bad in ["abc", &"zz".repeat(32), &"0".repeat(64), &dev_key_hex] {
            let res = request
                .put(&key_url)
                .add_header(auth_name.clone(), auth_val.clone())
                .json(&serde_json::json!({ "command_key": bad }))
                .await;
            assert_eq!(res.status_code(), StatusCode::BAD_REQUEST, "{bad}");
        }

        let set = request
            .put(&key_url)
            .add_header(auth_name.clone(), auth_val.clone())
            .json(&serde_json::json!({ "command_key": key_hex }))
            .await;
        assert_eq!(set.status_code(), StatusCode::NO_CONTENT);

        let show = request
            .get(&format!("/api/devices/{}", dev.pid))
            .add_header(auth_name.clone(), auth_val.clone())
            .await;
        let detail: DeviceDetailResponse = serde_json::from_str(&show.text()).unwrap();
        assert!(detail.command_key_set);
        assert!(
            !show.text().contains("c0ffee"),
            "the key must never be returned"
        );

        // With a key the command gets past signing and fails only because the node is offline.
        let offline = request
            .post(&format!("/api/devices/{}/commands", dev.pid))
            .add_header(auth_name.clone(), auth_val.clone())
            .json(&command)
            .await;
        assert_eq!(offline.status_code(), StatusCode::CONFLICT);
        assert!(offline.text().contains("offline"), "{}", offline.text());

        let removed = request
            .delete(&key_url)
            .add_header(auth_name.clone(), auth_val.clone())
            .await;
        assert_eq!(removed.status_code(), StatusCode::NO_CONTENT);
        let show = request
            .get(&format!("/api/devices/{}", dev.pid))
            .add_header(auth_name, auth_val)
            .await;
        let detail: DeviceDetailResponse = serde_json::from_str(&show.text()).unwrap();
        assert!(!detail.command_key_set);
    })
    .await;
}
