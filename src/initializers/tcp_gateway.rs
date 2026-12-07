use futures_util::{SinkExt, StreamExt};
use loco_rs::{
    app::{AppContext, Initializer},
    bgworker::BackgroundWorker,
    prelude::*,
    Result,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_util::codec::Framed;
use uuid::Uuid;

use crate::{
    data::{
        protocol::{AckStatus, Frame, FrameCodec, FramePayload, ProtocolError},
        settings::GatewaySettings,
    },
    models::{alerts, devices, telemetry_readings},
    workers::alert_evaluator::{Worker as AlertEvaluatorWorker, WorkerArgs as AlertEvaluatorArgs},
};

#[derive(Debug, Clone)]
pub struct TcpGatewayShutdown(pub watch::Sender<bool>);

#[derive(Debug, Clone)]
pub struct IngestOutcome {
    pub reply: Frame,
    pub device_pid: Option<Uuid>,
    pub reading_id: Option<i64>,
}

/// Validates and persists a decoded binary `TGW1` frame, returning the protocol `ACK`/`NACK` reply.
///
/// # Errors
/// Returns an error if database persistence or worker enqueueing fails.
pub async fn handle_binary_frame(ctx: &AppContext, frame: Frame) -> Result<IngestOutcome> {
    let device =
        match devices::Model::find_by_hardware_uid(&ctx.db, i64::from(frame.device_uid)).await {
            Ok(device) => device,
            Err(ModelError::EntityNotFound) => {
                return Ok(IngestOutcome {
                    reply: Frame::nack(frame.device_uid, frame.sequence, AckStatus::UnknownDevice),
                    device_pid: None,
                    reading_id: None,
                });
            }
            Err(err) => return Err(err.into()),
        };

    let device_pid = device.pid;
    let has_open_alerts = alerts::Model::count_open_for_device(&ctx.db, device.id).await? > 0;
    let contact_status = if has_open_alerts {
        "degraded"
    } else {
        "online"
    };

    match &frame.payload {
        FramePayload::Telemetry(sample) => {
            let reading =
                telemetry_readings::Model::record_sample(&ctx.db, device.id, &frame, sample)
                    .await?;
            device
                .clone()
                .into_active_model()
                .record_contact(&ctx.db, i64::from(frame.sequence), contact_status)
                .await?;

            AlertEvaluatorWorker::perform_later(
                ctx,
                AlertEvaluatorArgs {
                    device_id: device.id,
                    reading_id: reading.id,
                },
            )
            .await?;

            Ok(IngestOutcome {
                reply: Frame::ack(frame.device_uid, frame.sequence, AckStatus::Ok),
                device_pid: Some(device_pid),
                reading_id: Some(reading.id),
            })
        }
        FramePayload::Heartbeat { uptime_secs } => {
            tracing::debug!(
                device_pid = %device_pid,
                uptime_secs = uptime_secs,
                sequence = frame.sequence,
                "received device heartbeat"
            );
            device
                .into_active_model()
                .record_contact(&ctx.db, i64::from(frame.sequence), contact_status)
                .await?;

            Ok(IngestOutcome {
                reply: Frame::ack(frame.device_uid, frame.sequence, AckStatus::Ok),
                device_pid: Some(device_pid),
                reading_id: None,
            })
        }
        FramePayload::Ack { .. } | FramePayload::Nack { .. } => Ok(IngestOutcome {
            reply: Frame::nack(frame.device_uid, frame.sequence, AckStatus::Malformed),
            device_pid: Some(device_pid),
            reading_id: None,
        }),
    }
}

async fn handle_tcp_connection(
    stream: TcpStream,
    ctx: AppContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut framed = Framed::new(stream, FrameCodec);

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            next = framed.next() => {
                match next {
                    Some(Ok(Ok(frame))) => {
                        match handle_binary_frame(&ctx, frame).await {
                            Ok(outcome) => {
                                if let Err(err) = framed.send(outcome.reply).await {
                                    tracing::warn!(error = %err, "failed to send binary frame reply");
                                    break;
                                }
                            }
                            Err(err) => {
                                tracing::error!(error = %err, "failed to process binary telemetry frame");
                                break;
                            }
                        }
                    }
                    Some(Ok(Err(ProtocolError::CrcMismatch { expected, actual }))) => {
                        tracing::warn!(expected, actual, "binary frame failed CRC-16 check");
                        let nack = Frame::nack(0, 0, AckStatus::BadCrc);
                        if let Err(err) = framed.send(nack).await {
                            tracing::warn!(error = %err, "failed to send CRC NACK");
                            break;
                        }
                    }
                    Some(Ok(Err(err))) => {
                        tracing::warn!(error = %err, "malformed binary telemetry frame");
                        let nack = Frame::nack(0, 0, AckStatus::Malformed);
                        if let Err(err) = framed.send(nack).await {
                            tracing::warn!(error = %err, "failed to send Malformed NACK");
                            break;
                        }
                    }
                    Some(Err(err)) => {
                        tracing::debug!(error = %err, "TCP client I/O closed");
                        break;
                    }
                    None => break,
                }
            }
        }
    }
}

/// Runs the async TCP binary telemetry accept loop until `shutdown` signals `true`.
pub async fn serve_tcp_listener(
    listener: TcpListener,
    ctx: AppContext,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    tracing::info!("shutting down TCP telemetry listener");
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer_addr)) => {
                        tracing::debug!(peer = %peer_addr, "accepted telemetry TCP client");
                        let conn_ctx = ctx.clone();
                        let conn_shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            handle_tcp_connection(stream, conn_ctx, conn_shutdown).await;
                        });
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "TCP telemetry accept failed");
                        break;
                    }
                }
            }
        }
    }
}

pub struct TcpGatewayInitializer;

#[async_trait]
impl Initializer for TcpGatewayInitializer {
    fn name(&self) -> String {
        "tcp-telemetry-gateway".to_string()
    }

    async fn before_run(&self, ctx: &AppContext) -> Result<()> {
        let settings = GatewaySettings::from_context(ctx)?;
        if !settings.tcp_enabled {
            tracing::info!("TCP binary telemetry listener disabled by config");
            return Ok(());
        }

        let listener = TcpListener::bind(&settings.tcp_bind)
            .await
            .or_err("failed to bind TCP telemetry gateway listener")?;
        let local_addr = listener
            .local_addr()
            .or_err("failed to query TCP listener address")?;
        let (tx, rx) = watch::channel(false);
        ctx.shared_store.insert(TcpGatewayShutdown(tx));

        let loop_ctx = ctx.clone();
        tokio::spawn(async move {
            serve_tcp_listener(listener, loop_ctx, rx).await;
        });

        tracing::info!(addr = %local_addr, "TCP binary telemetry gateway listening");
        Ok(())
    }
}
