use loco_rs::prelude::*;

use crate::{
    data::protocol::{Frame, TelemetrySample, FLAG_CALIBRATED, FLAG_FAULT},
    initializers::tcp_gateway::handle_binary_frame,
    models::{
        alerts,
        devices::{self, RegisterDeviceParams},
    },
};

struct SimNode {
    hardware_uid: u32,
    name: &'static str,
    firmware_version: &'static str,
    max_temp_c: Option<f64>,
    sample: TelemetrySample,
    flags: u8,
}

pub struct SimulateFleet;

#[async_trait]
impl Task for SimulateFleet {
    fn task(&self) -> TaskInfo {
        TaskInfo {
            name: "fleet:simulate".to_string(),
            detail: "Registers 3 embedded nodes and ingests simulated TGW1 binary telemetry frames"
                .to_string(),
        }
    }

    async fn run(&self, ctx: &AppContext, _vars: &task::Vars) -> Result<()> {
        let nodes = [
            SimNode {
                hardware_uid: 0x3200_0001,
                name: "ESP32-Motor-01",
                firmware_version: "1.4.2",
                max_temp_c: Some(75.0),
                flags: FLAG_CALIBRATED,
                sample: TelemetrySample {
                    temperature_c: 44.8,
                    current_a: 3.4,
                    vibration_g: 0.42,
                    battery_mv: 3780,
                    rssi_dbm: -56,
                },
            },
            SimNode {
                hardware_uid: 0x2040_0002,
                name: "RP2040-Oven-02",
                firmware_version: "2.1.0",
                max_temp_c: Some(75.0),
                flags: FLAG_CALIBRATED | FLAG_FAULT,
                sample: TelemetrySample {
                    temperature_c: 92.4,
                    current_a: 11.2,
                    vibration_g: 0.85,
                    battery_mv: 3650,
                    rssi_dbm: -63,
                },
            },
            SimNode {
                hardware_uid: 0x3200_0003,
                name: "STM32-Pump-03",
                firmware_version: "1.0.9",
                max_temp_c: Some(80.0),
                flags: FLAG_CALIBRATED,
                sample: TelemetrySample {
                    temperature_c: 39.1,
                    current_a: 5.1,
                    vibration_g: 0.61,
                    battery_mv: 3820,
                    rssi_dbm: -61,
                },
            },
        ];

        println!("=== Telemetry Gateway Fleet Simulation (TGW1) ===");

        for (idx, node) in nodes.iter().enumerate() {
            let device =
                match devices::Model::find_by_hardware_uid(&ctx.db, i64::from(node.hardware_uid))
                    .await
                {
                    Ok(existing) => existing,
                    Err(ModelError::EntityNotFound) => {
                        devices::Model::register(
                            &ctx.db,
                            &RegisterDeviceParams {
                                hardware_uid: i64::from(node.hardware_uid),
                                name: node.name.to_string(),
                                firmware_version: node.firmware_version.to_string(),
                                max_temp_c: node.max_temp_c,
                                max_current_a: None,
                                max_vibration_g: None,
                            },
                        )
                        .await?
                    }
                    Err(err) => return Err(err.into()),
                };

            let seq = u32::try_from(device.last_sequence + 1).unwrap_or(1);
            let frame = Frame::telemetry(
                node.hardware_uid,
                seq,
                1_733_580_000_000 + (idx as u64) * 1000,
                node.flags,
                node.sample.clone(),
            );
            let wire_bytes = frame
                .encode_to_bytes()
                .or_err("failed to encode simulated frame")?;
            let decoded =
                Frame::decode_slice(&wire_bytes).or_err("failed to decode simulated frame")?;
            // The simulator always sends last_sequence + 1, so it never needs a counter reset.
            let outcome = handle_binary_frame(ctx, decoded, false).await?;

            let refreshed = devices::Model::find_by_id(&ctx.db, device.id).await?;
            let open_alerts = alerts::Model::count_open_for_device(&ctx.db, device.id).await?;
            println!(
                "Node {:<16} (uid={:#010x}) seq={} bytes={} reading_id={:?} status={} open_alerts={}",
                refreshed.name,
                node.hardware_uid,
                seq,
                wire_bytes.len(),
                outcome.reading_id,
                refreshed.status,
                open_alerts
            );
        }

        Ok(())
    }
}
