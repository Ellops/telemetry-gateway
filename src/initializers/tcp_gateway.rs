use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc,
};

use futures_util::{SinkExt, StreamExt};
use loco_rs::{
    app::{AppContext, Initializer},
    bgworker::BackgroundWorker,
    prelude::*,
    Result,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch, RwLock},
};
use tokio_util::codec::Framed;
use uuid::Uuid;

use crate::{
    data::{
        protocol::{
            AckStatus, CommandOpcode, CommandPayload, Frame, FrameCodec, FramePayload,
            OtaChunkPayload, OtaOfferPayload, OtaStatusPayload, ProtocolError, CRC_LEN, HEADER_LEN,
            MAX_OTA_CHUNK_DATA, OTA_OFFER_PAYLOAD_LEN,
        },
        settings::GatewaySettings,
    },
    models::{alerts, devices, telemetry_readings},
    workers::alert_evaluator::{Worker as AlertEvaluatorWorker, WorkerArgs as AlertEvaluatorArgs},
};

#[derive(Debug, Clone)]
pub struct TcpGatewayShutdown(pub watch::Sender<bool>);

#[derive(Debug)]
struct DeviceChannel {
    tx: mpsc::Sender<Frame>,
    next_nonce: AtomicU32,
}

/// Thread-safe registry of live TCP device connections for bidirectional command & OTA dispatch.
#[derive(Debug, Clone, Default)]
pub struct TcpDeviceRegistry {
    channels: Arc<RwLock<HashMap<u32, Arc<DeviceChannel>>>>,
    ota_status: Arc<RwLock<HashMap<u32, OtaStatusPayload>>>,
}

/// `OtaState` codes reported in device `OtaStatus` frames (see the `TGW1` protocol).
const OTA_STATE_DOWNLOADING: u8 = 1;
const OTA_STATE_REJECTED: u8 = 6;
/// A device reads downlink frames between telemetry samples, so allow a few sample periods.
const OTA_OFFER_ANSWER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
/// How often (in chunks) the relay checks whether the device rejected the image mid-transfer.
const OTA_ABORT_CHECK_EVERY: usize = 32;

/// Magic bytes at the start of an OTA package written by `tgw-ota-cli package`.
pub const OTA_PACKAGE_MAGIC: [u8; 8] = *b"TGWPKG01";
/// Length of the encoded `OtaOffer` frame that follows the magic in an OTA package.
pub const OTA_PACKAGE_OFFER_FRAME_LEN: usize = HEADER_LEN + OTA_OFFER_PAYLOAD_LEN + CRC_LEN;

/// Splits an OTA package (`magic || OtaOffer frame || image`) into its signed offer and image.
///
/// The gateway only relays: it checks the framing and the declared image size, while the
/// device verifies the Ed25519 signature and the SHA-256 of what it receives.
///
/// # Errors
/// Returns a message if the magic, the offer frame or the image size is wrong.
pub fn parse_ota_package(package: &[u8]) -> std::result::Result<(OtaOfferPayload, &[u8]), String> {
    let offer_end = OTA_PACKAGE_MAGIC.len() + OTA_PACKAGE_OFFER_FRAME_LEN;
    if package.len() <= offer_end || package[..OTA_PACKAGE_MAGIC.len()] != OTA_PACKAGE_MAGIC {
        return Err("not an OTA package (missing TGWPKG01 header or no image)".to_string());
    }
    let frame = Frame::decode_slice(&package[OTA_PACKAGE_MAGIC.len()..offer_end])
        .map_err(|err| format!("invalid OtaOffer frame in package: {err}"))?;
    let FramePayload::OtaOffer(offer) = frame.payload else {
        return Err("package header frame is not an OtaOffer".to_string());
    };
    let image = &package[offer_end..];
    if usize::try_from(offer.image_size).ok() != Some(image.len()) {
        return Err(format!(
            "offer declares {} image bytes but the package carries {}",
            offer.image_size,
            image.len()
        ));
    }
    if offer.chunk_size == 0 {
        return Err("offer chunk_size is 0".to_string());
    }
    Ok((offer, image))
}

impl TcpDeviceRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn get_or_init(ctx: &AppContext) -> Self {
        let existing = ctx
            .shared_store
            .get_ref::<Self>()
            .map(|entry| (*entry).clone());
        if let Some(reg) = existing {
            return reg;
        }
        let reg = Self::new();
        ctx.shared_store.insert(reg.clone());
        reg
    }

    pub async fn register(&self, device_uid: u32, tx: mpsc::Sender<Frame>) {
        let mut map = self.channels.write().await;
        let prev_nonce = map
            .get(&device_uid)
            .map_or(1, |ch| ch.next_nonce.load(Ordering::Relaxed));
        map.insert(
            device_uid,
            Arc::new(DeviceChannel {
                tx,
                next_nonce: AtomicU32::new(prev_nonce),
            }),
        );
    }

    /// Removes a device's channel, but only if it is still the one owned by `tx`'s connection.
    ///
    /// A device that resets or loses Wi-Fi reconnects before its old TCP connection times out;
    /// when that stale connection finally closes, it must not unregister the live one.
    pub async fn unregister(&self, device_uid: u32, tx: &mpsc::Sender<Frame>) {
        let mut channels = self.channels.write().await;
        if channels
            .get(&device_uid)
            .is_some_and(|ch| ch.tx.same_channel(tx))
        {
            channels.remove(&device_uid);
        }
    }

    #[must_use]
    pub async fn is_online(&self, device_uid: u32) -> bool {
        self.channels.read().await.contains_key(&device_uid)
    }

    pub async fn send_frame(
        &self,
        device_uid: u32,
        frame: Frame,
    ) -> std::result::Result<(), String> {
        let ch = self
            .channels
            .read()
            .await
            .get(&device_uid)
            .cloned()
            .ok_or_else(|| format!("device 0x{device_uid:08x} is offline"))?;
        ch.tx
            .send(frame)
            .await
            .map_err(|_| format!("device 0x{device_uid:08x} TCP channel closed"))
    }

    pub async fn send_command(
        &self,
        device_uid: u32,
        opcode: CommandOpcode,
        target: u8,
        param_i32: i32,
        psk: &[u8],
    ) -> std::result::Result<u32, String> {
        let ch = self
            .channels
            .read()
            .await
            .get(&device_uid)
            .cloned()
            .ok_or_else(|| format!("device 0x{device_uid:08x} is offline"))?;
        let nonce = ch.next_nonce.fetch_add(1, Ordering::Relaxed);
        let cmd = CommandPayload::new_signed(device_uid, nonce, opcode, target, param_i32, psk);
        let frame = Frame::command(device_uid, nonce, 0, cmd);
        ch.tx
            .send(frame)
            .await
            .map_err(|_| format!("device 0x{device_uid:08x} TCP channel closed"))?;
        Ok(nonce)
    }

    /// Streams a pre-signed OTA image to a connected device: one `OtaOffer`, then `OtaChunk`
    /// frames of up to `offer.chunk_size` bytes (capped at [`MAX_OTA_CHUNK_DATA`]).
    ///
    /// Each send waits while the device's downlink queue is full, so the device paces the
    /// transfer as it writes flash. Returns the number of chunks sent.
    ///
    /// # Errors
    /// Returns a message if the device is offline or disconnects during the transfer.
    pub async fn push_ota(
        &self,
        device_uid: u32,
        offer: OtaOfferPayload,
        image: &[u8],
    ) -> std::result::Result<u32, String> {
        let ch = self
            .channels
            .read()
            .await
            .get(&device_uid)
            .cloned()
            .ok_or_else(|| format!("device 0x{device_uid:08x} is offline"))?;
        let closed = || format!("device 0x{device_uid:08x} disconnected during OTA");

        self.ota_status.write().await.remove(&device_uid);
        ch.tx
            .send(Frame::ota_offer(device_uid, 1, 0, offer))
            .await
            .map_err(|_| closed())?;
        // Stream nothing until the device accepts the offer, so a rejected offer
        // (bad signature, downgrade, wrong hardware) doesn't leave chunks queued.
        self.wait_for_offer_answer(device_uid, offer.version_code)
            .await?;

        let chunk_size = usize::from(offer.chunk_size).clamp(1, MAX_OTA_CHUNK_DATA);
        let mut sequence = 2u32;
        for (index, data) in image.chunks(chunk_size).enumerate() {
            let offset =
                u32::try_from(index * chunk_size).map_err(|_| "image too large".to_string())?;
            let chunk = OtaChunkPayload {
                version_code: offer.version_code,
                offset,
                data: data.to_vec(),
            };
            ch.tx
                .send(Frame::ota_chunk(device_uid, sequence, 0, chunk))
                .await
                .map_err(|_| closed())?;
            sequence = sequence.wrapping_add(1);
            if index % OTA_ABORT_CHECK_EVERY == 0 {
                if let Some(status) = self.latest_ota_status(device_uid).await {
                    if status.state == OTA_STATE_REJECTED {
                        return Err(format!(
                            "device rejected the image at {} bytes (error code {})",
                            status.bytes_received, status.error_code
                        ));
                    }
                }
            }
        }
        Ok(sequence - 2)
    }

    /// Waits until the device answers an `OtaOffer`: `Ok` once it starts downloading.
    async fn wait_for_offer_answer(
        &self,
        device_uid: u32,
        version_code: u32,
    ) -> std::result::Result<(), String> {
        let deadline = tokio::time::Instant::now() + OTA_OFFER_ANSWER_TIMEOUT;
        loop {
            match self.latest_ota_status(device_uid).await {
                Some(s) if s.version_code == version_code && s.state == OTA_STATE_DOWNLOADING => {
                    return Ok(());
                }
                Some(s) if s.state == OTA_STATE_REJECTED => {
                    return Err(format!(
                        "device rejected the offer for v{version_code} (error code {})",
                        s.error_code
                    ));
                }
                _ if tokio::time::Instant::now() >= deadline => {
                    return Err(format!(
                        "device did not answer the offer for v{version_code} in {}s",
                        OTA_OFFER_ANSWER_TIMEOUT.as_secs()
                    ));
                }
                _ => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
            }
        }
    }

    /// Records the latest OTA status a device reported.
    pub async fn record_ota_status(&self, device_uid: u32, status: OtaStatusPayload) {
        self.ota_status.write().await.insert(device_uid, status);
    }

    /// The latest OTA status a device reported since its last OTA push, if any.
    pub async fn latest_ota_status(&self, device_uid: u32) -> Option<OtaStatusPayload> {
        self.ota_status.read().await.get(&device_uid).copied()
    }
}

#[derive(Debug, Clone)]
pub struct IngestOutcome {
    pub reply: Frame,
    pub device_pid: Option<Uuid>,
    pub reading_id: Option<i64>,
}

/// Where an uplink frame's sequence number falls relative to the last one stored for its device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceCheck {
    /// Higher than the last stored sequence: a new frame.
    Fresh,
    /// Sequence 1 as the first frame of a session: the device rebooted and restarted its counter.
    Restart,
    /// A duplicate or an older frame (a retransmission or a replay): acknowledge it, don't store it.
    Stale,
}

/// Classifies an uplink sequence number against the device's last stored sequence.
///
/// A counter reset is accepted only at `sequence == 1` on the first frame of a session
/// (a new TCP connection or a single HTTP request). This drops duplicates and stale frames;
/// it is not authentication, since `TGW1` telemetry frames carry only a CRC-16.
#[must_use]
pub fn check_sequence(last_sequence: i64, sequence: u32, session_start: bool) -> SequenceCheck {
    let sequence = i64::from(sequence);
    if sequence > last_sequence {
        SequenceCheck::Fresh
    } else if session_start && sequence == 1 {
        SequenceCheck::Restart
    } else {
        SequenceCheck::Stale
    }
}

/// Validates and persists a decoded binary `TGW1` frame, returning the protocol `ACK`/`NACK` reply.
///
/// `session_start` is true for the first frame of a session; see [`check_sequence`].
/// Duplicate and stale telemetry, heartbeat and TLV frames are acknowledged but not stored.
///
/// # Errors
/// Returns an error if database persistence or worker enqueueing fails.
pub async fn handle_binary_frame(
    ctx: &AppContext,
    frame: Frame,
    session_start: bool,
) -> Result<IngestOutcome> {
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

    let is_uplink_data = matches!(
        frame.payload,
        FramePayload::Telemetry(_) | FramePayload::Heartbeat { .. } | FramePayload::TlvTelemetry(_)
    );
    if is_uplink_data
        && check_sequence(device.last_sequence, frame.sequence, session_start)
            == SequenceCheck::Stale
    {
        tracing::warn!(
            device_pid = %device_pid,
            sequence = frame.sequence,
            last_sequence = device.last_sequence,
            "dropped duplicate or stale frame (acknowledged, not stored)"
        );
        return Ok(IngestOutcome {
            reply: Frame::ack(frame.device_uid, frame.sequence, AckStatus::Ok),
            device_pid: Some(device_pid),
            reading_id: None,
        });
    }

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
        FramePayload::TlvTelemetry(tlv) => {
            let sample = tlv.to_telemetry_sample();
            let reading =
                telemetry_readings::Model::record_sample(&ctx.db, device.id, &frame, &sample)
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
        FramePayload::OtaStatus(status) => {
            tracing::info!(
                device_pid = %device_pid,
                version_code = status.version_code,
                state = status.state,
                error_code = status.error_code,
                bytes_received = status.bytes_received,
                "received device OTA status"
            );
            TcpDeviceRegistry::get_or_init(ctx)
                .record_ota_status(frame.device_uid, *status)
                .await;
            // OTA status frames don't advance the telemetry sequence, so keep last_sequence.
            let last_sequence = device.last_sequence;
            device
                .into_active_model()
                .record_contact(&ctx.db, last_sequence, contact_status)
                .await?;

            Ok(IngestOutcome {
                reply: Frame::ack(frame.device_uid, frame.sequence, AckStatus::Ok),
                device_pid: Some(device_pid),
                reading_id: None,
            })
        }
        FramePayload::Ack { .. }
        | FramePayload::Nack { .. }
        | FramePayload::Command(_)
        | FramePayload::OtaOffer(_)
        | FramePayload::OtaChunk(_) => Ok(IngestOutcome {
            reply: Frame::nack(frame.device_uid, frame.sequence, AckStatus::Malformed),
            device_pid: Some(device_pid),
            reading_id: None,
        }),
    }
}

async fn handle_tcp_connection(
    stream: TcpStream,
    ctx: AppContext,
    registry: TcpDeviceRegistry,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut framed = Framed::new(stream, FrameCodec);
    let (down_tx, mut down_rx) = mpsc::channel::<Frame>(64);
    let mut registered_uid: Option<u32> = None;
    let mut session_start = true;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            Some(down_frame) = down_rx.recv() => {
                if let Err(err) = framed.send(down_frame).await {
                    tracing::warn!(error = %err, "failed to send downlink frame");
                    break;
                }
            }
            next = framed.next() => {
                match next {
                    Some(Ok(Ok(frame))) => {
                        if registered_uid.is_none() && frame.device_uid != 0 {
                            registry.register(frame.device_uid, down_tx.clone()).await;
                            registered_uid = Some(frame.device_uid);
                        }
                        if matches!(frame.payload, FramePayload::Ack { .. } | FramePayload::Nack { .. }) {
                            tracing::debug!(
                                device_uid = frame.device_uid,
                                payload = ?frame.payload,
                                "received device reply for downlink command"
                            );
                            continue;
                        }
                        let result = handle_binary_frame(&ctx, frame, session_start).await;
                        session_start = false;
                        match result {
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

    if let Some(uid) = registered_uid {
        registry.unregister(uid, &down_tx).await;
    }
}

/// Runs the async TCP binary telemetry accept loop until `shutdown` signals `true`.
pub async fn serve_tcp_listener(
    listener: TcpListener,
    ctx: AppContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let registry = TcpDeviceRegistry::get_or_init(&ctx);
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
                        let conn_reg = registry.clone();
                        let conn_shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            handle_tcp_connection(stream, conn_ctx, conn_reg, conn_shutdown).await;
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
        let _ = TcpDeviceRegistry::get_or_init(ctx);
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

#[cfg(test)]
mod registry_tests {
    use super::TcpDeviceRegistry;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn stale_connection_does_not_unregister_the_live_one() {
        let registry = TcpDeviceRegistry::new();
        let (stale_tx, _stale_rx) = mpsc::channel(1);
        let (live_tx, _live_rx) = mpsc::channel(1);
        registry.register(7, stale_tx.clone()).await;
        registry.register(7, live_tx.clone()).await; // device reconnected
        registry.unregister(7, &stale_tx).await; // old connection finally times out
        assert!(
            registry.is_online(7).await,
            "the live connection must stay registered"
        );
        registry.unregister(7, &live_tx).await;
        assert!(!registry.is_online(7).await);
    }
}

#[cfg(test)]
mod sequence_tests {
    use super::{check_sequence, SequenceCheck};

    #[test]
    fn higher_sequence_is_fresh() {
        assert_eq!(check_sequence(0, 1, false), SequenceCheck::Fresh);
        assert_eq!(check_sequence(41, 42, false), SequenceCheck::Fresh);
    }

    #[test]
    fn duplicates_and_older_frames_are_stale() {
        assert_eq!(check_sequence(42, 42, false), SequenceCheck::Stale);
        assert_eq!(check_sequence(42, 7, false), SequenceCheck::Stale);
        assert_eq!(check_sequence(42, 7, true), SequenceCheck::Stale);
    }

    #[test]
    fn restart_at_one_only_at_session_start() {
        assert_eq!(check_sequence(42, 1, true), SequenceCheck::Restart);
        assert_eq!(check_sequence(42, 1, false), SequenceCheck::Stale);
    }

    #[test]
    fn works_past_the_i32_range() {
        assert_eq!(
            check_sequence(i64::from(u32::MAX) - 1, u32::MAX, false),
            SequenceCheck::Fresh
        );
    }
}

#[cfg(test)]
mod ota_package_tests {
    use super::{parse_ota_package, OTA_PACKAGE_MAGIC};
    use crate::data::protocol::{Frame, OtaOfferPayload};

    fn package(image: &[u8], declared_size: u32) -> Vec<u8> {
        let offer = OtaOfferPayload {
            version_code: 2,
            image_size: declared_size,
            chunk_size: 256,
            hw_rev: 1,
            flags: 0,
            sha256: [0xAB; 32],
            ed25519_sig: [0xCD; 64],
        };
        let mut out = OTA_PACKAGE_MAGIC.to_vec();
        out.extend_from_slice(&Frame::ota_offer(0, 1, 0, offer).encode_to_bytes().unwrap());
        out.extend_from_slice(image);
        out
    }

    #[test]
    fn parses_offer_and_image() {
        let image = vec![0x5A; 1000];
        let pkg = package(&image, 1000);
        let (offer, body) = parse_ota_package(&pkg).unwrap();
        assert_eq!(offer.version_code, 2);
        assert_eq!(offer.sha256, [0xAB; 32]);
        assert_eq!(body, image.as_slice());
    }

    #[test]
    fn rejects_wrong_magic_size_and_empty_image() {
        let mut bad_magic = package(&[1, 2, 3], 3);
        bad_magic[0] = b'X';
        assert!(parse_ota_package(&bad_magic).is_err());
        assert!(parse_ota_package(&package(&[1, 2, 3], 4)).is_err());
        assert!(parse_ota_package(&package(&[], 0)).is_err());
    }
}
