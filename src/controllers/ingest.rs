use axum::http::StatusCode;
use bytes::Bytes;
use loco_rs::prelude::*;
use std::fmt::Write;

use crate::{
    data::protocol::{
        AckStatus, Frame, FramePayload, TelemetrySample, CRC_LEN, FLAG_CALIBRATED, HEADER_LEN,
        MAX_PAYLOAD_LEN, PROTOCOL_VERSION,
    },
    initializers::tcp_gateway::handle_binary_frame,
    views::telemetry::{IngestFrameResponse, ProtocolFieldSpec, ProtocolSpecResponse},
};

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[debug_handler]
pub async fn protocol_spec() -> Result<Response> {
    let sample = Frame::telemetry(
        0x3200_0001,
        1,
        1_733_580_000_000,
        FLAG_CALIBRATED,
        TelemetrySample {
            temperature_c: 42.5,
            current_a: 3.25,
            vibration_g: 0.35,
            battery_mv: 3720,
            rssi_dbm: -58,
        },
    );
    let sample_bytes = sample
        .encode_to_bytes()
        .or_err("failed to encode sample protocol frame")?;

    format::json(ProtocolSpecResponse {
        protocol: "TGW1".to_string(),
        magic: "TG (0x5447)".to_string(),
        version: PROTOCOL_VERSION,
        header_bytes: HEADER_LEN,
        crc_bytes: CRC_LEN,
        max_payload_bytes: MAX_PAYLOAD_LEN,
        sample_telemetry_hex: encode_hex(&sample_bytes),
        fields: vec![
            ProtocolFieldSpec {
                offset: "0..2".to_string(),
                size_bytes: 2,
                name: "magic".to_string(),
                encoding: "ASCII 'TG' (0x54, 0x47)".to_string(),
            },
            ProtocolFieldSpec {
                offset: "2".to_string(),
                size_bytes: 1,
                name: "version".to_string(),
                encoding: "u8 (0x01)".to_string(),
            },
            ProtocolFieldSpec {
                offset: "3".to_string(),
                size_bytes: 1,
                name: "msg_type".to_string(),
                encoding: "u8 (1=Telemetry, 2=Heartbeat, 3=Ack, 4=Nack, 5=TlvTelemetry, 6=Command, 7=OtaOffer, 8=OtaChunk, 9=OtaStatus)"
                    .to_string(),
            },
            ProtocolFieldSpec {
                offset: "4..8".to_string(),
                size_bytes: 4,
                name: "device_uid".to_string(),
                encoding: "u32 big-endian".to_string(),
            },
            ProtocolFieldSpec {
                offset: "8..12".to_string(),
                size_bytes: 4,
                name: "sequence".to_string(),
                encoding: "u32 big-endian".to_string(),
            },
            ProtocolFieldSpec {
                offset: "12..20".to_string(),
                size_bytes: 8,
                name: "timestamp_ms".to_string(),
                encoding: "u64 big-endian".to_string(),
            },
            ProtocolFieldSpec {
                offset: "20".to_string(),
                size_bytes: 1,
                name: "flags".to_string(),
                encoding: "u8 bitmask (0x01 LowBatt, 0x02 Fault, 0x04 Calibrated)".to_string(),
            },
            ProtocolFieldSpec {
                offset: "21..23".to_string(),
                size_bytes: 2,
                name: "payload_len".to_string(),
                encoding: "u16 big-endian (<= 1024)".to_string(),
            },
            ProtocolFieldSpec {
                offset: "23..23+N".to_string(),
                size_bytes: 16,
                name: "payload (Telemetry)".to_string(),
                encoding: "temp_c:f32, current_a:f32, vib_g:f32, batt_mv:u16, rssi:i16 (BE)"
                    .to_string(),
            },
            ProtocolFieldSpec {
                offset: "23+N..25+N".to_string(),
                size_bytes: 2,
                name: "crc16".to_string(),
                encoding: "u16 big-endian CRC-16/CCITT-FALSE over bytes [2..23+N]".to_string(),
            },
        ],
    })
}

#[debug_handler]
pub async fn ingest_frame(State(ctx): State<AppContext>, body: Bytes) -> Result<Response> {
    let frame = match Frame::decode_slice(&body) {
        Ok(frame) => frame,
        Err(err) => return bad_request(format!("invalid binary TGW1 frame: {err}")),
    };

    let sequence = frame.sequence;
    // Each HTTP request is its own session: a device that rebooted may restart at sequence 1.
    let outcome = handle_binary_frame(&ctx, frame, true).await?;
    let ack_bytes = outcome
        .reply
        .encode_to_bytes()
        .or_err("failed to encode protocol reply")?;
    let ack_hex = encode_hex(&ack_bytes);

    match outcome.reply.payload {
        FramePayload::Ack {
            status: AckStatus::Ok,
            ..
        } => format::render()
            .status(StatusCode::ACCEPTED)
            .json(IngestFrameResponse {
                accepted: true,
                status: "ok".to_string(),
                device_pid: outcome.device_pid.map(|p| p.to_string()),
                reading_id: outcome.reading_id,
                sequence,
                ack_hex,
            }),
        FramePayload::Nack {
            status: AckStatus::UnknownDevice,
            ..
        } => not_found(),
        _ => bad_request("malformed or unsupported frame type"),
    }
}

pub fn routes() -> Routes {
    Routes::new()
        .prefix("/api/ingest")
        .add("/protocol", get(protocol_spec))
        .add("/frame", post(ingest_frame))
}
