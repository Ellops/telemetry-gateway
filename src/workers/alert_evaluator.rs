use loco_rs::prelude::*;
use serde::{Deserialize, Serialize};

use crate::{
    data::{protocol::FLAG_FAULT, settings::GatewaySettings},
    models::{
        alerts::{self, CreateAlertParams},
        devices, telemetry_readings,
    },
};

pub struct Worker {
    pub ctx: AppContext,
}

#[derive(Deserialize, Debug, Serialize)]
pub struct WorkerArgs {
    pub device_id: i64,
    pub reading_id: i64,
}

#[async_trait]
impl BackgroundWorker<WorkerArgs> for Worker {
    fn build(ctx: &AppContext) -> Self {
        Self { ctx: ctx.clone() }
    }

    fn class_name() -> String {
        "AlertEvaluator".to_string()
    }

    fn tags() -> Vec<String> {
        vec!["telemetry".to_string(), "alerts".to_string()]
    }

    async fn perform(&self, args: WorkerArgs) -> Result<()> {
        let device = devices::Model::find_by_id(&self.ctx.db, args.device_id).await?;
        let reading = telemetry_readings::Model::find_by_id(&self.ctx.db, args.reading_id).await?;
        let settings = GatewaySettings::from_context(&self.ctx)?;

        let max_temp_c = device.max_temp_c.unwrap_or(settings.max_temp_c);
        let max_current_a = device.max_current_a.unwrap_or(settings.max_current_a);
        let max_vibration_g = device.max_vibration_g.unwrap_or(settings.max_vibration_g);
        let min_battery_mv = i64::from(settings.min_battery_mv);

        let mut triggered = false;

        if reading.temperature_c > max_temp_c {
            triggered = true;
            alerts::Model::create(
                &self.ctx.db,
                CreateAlertParams {
                    device_id: device.id,
                    reading_id: Some(reading.id),
                    severity: "critical".to_string(),
                    metric: "temperature_c".to_string(),
                    message: format!(
                        "Temperature {:.2} C exceeded threshold {:.2} C",
                        reading.temperature_c, max_temp_c
                    ),
                    value: reading.temperature_c,
                    threshold: max_temp_c,
                },
            )
            .await?;
        }

        if reading.current_a > max_current_a {
            triggered = true;
            alerts::Model::create(
                &self.ctx.db,
                CreateAlertParams {
                    device_id: device.id,
                    reading_id: Some(reading.id),
                    severity: "critical".to_string(),
                    metric: "current_a".to_string(),
                    message: format!(
                        "Current {:.2} A exceeded threshold {:.2} A",
                        reading.current_a, max_current_a
                    ),
                    value: reading.current_a,
                    threshold: max_current_a,
                },
            )
            .await?;
        }

        if reading.vibration_g > max_vibration_g {
            triggered = true;
            alerts::Model::create(
                &self.ctx.db,
                CreateAlertParams {
                    device_id: device.id,
                    reading_id: Some(reading.id),
                    severity: "warning".to_string(),
                    metric: "vibration_g".to_string(),
                    message: format!(
                        "Vibration {:.2} g exceeded threshold {:.2} g",
                        reading.vibration_g, max_vibration_g
                    ),
                    value: reading.vibration_g,
                    threshold: max_vibration_g,
                },
            )
            .await?;
        }

        if reading.battery_mv < min_battery_mv {
            triggered = true;
            alerts::Model::create(
                &self.ctx.db,
                CreateAlertParams {
                    device_id: device.id,
                    reading_id: Some(reading.id),
                    severity: "warning".to_string(),
                    metric: "battery_mv".to_string(),
                    message: format!(
                        "Battery {} mV dropped below minimum {} mV",
                        reading.battery_mv, min_battery_mv
                    ),
                    value: reading.battery_mv as f64,
                    threshold: min_battery_mv as f64,
                },
            )
            .await?;
        }

        if (reading.flags & i64::from(FLAG_FAULT)) != 0 {
            triggered = true;
            alerts::Model::create(
                &self.ctx.db,
                CreateAlertParams {
                    device_id: device.id,
                    reading_id: Some(reading.id),
                    severity: "critical".to_string(),
                    metric: "hardware_fault".to_string(),
                    message: format!(
                        "Device hardware fault flag asserted (flags={:#04x})",
                        reading.flags
                    ),
                    value: 1.0,
                    threshold: 0.0,
                },
            )
            .await?;
        }

        let has_open_alerts =
            triggered || alerts::Model::count_open_for_device(&self.ctx.db, device.id).await? > 0;
        let next_status = if has_open_alerts {
            "degraded"
        } else {
            "online"
        };
        let seq = device.last_sequence;

        device
            .into_active_model()
            .record_contact(&self.ctx.db, seq, next_status)
            .await?;

        Ok(())
    }
}
