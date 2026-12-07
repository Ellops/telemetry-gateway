use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::io;
use thiserror::Error;
use tokio_util::codec::{Decoder, Encoder};

pub const MAGIC: [u8; 2] = *b"TG";
pub const PROTOCOL_VERSION: u8 = 0x01;
pub const HEADER_LEN: usize = 23;
pub const CRC_LEN: usize = 2;
pub const MAX_PAYLOAD_LEN: usize = 1024;

pub const MSG_TYPE_TELEMETRY: u8 = 0x01;
pub const MSG_TYPE_HEARTBEAT: u8 = 0x02;
pub const MSG_TYPE_ACK: u8 = 0x03;
pub const MSG_TYPE_NACK: u8 = 0x04;

pub const FLAG_LOW_BATTERY: u8 = 0x01;
pub const FLAG_FAULT: u8 = 0x02;
pub const FLAG_CALIBRATED: u8 = 0x04;

const fn build_crc16_table() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = (i as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC16_TABLE: [u16; 256] = build_crc16_table();

/// Computes CRC-16/CCITT-FALSE (`poly = 0x1021`, `init = 0xFFFF`) over `data`.
#[must_use]
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        let idx = ((crc >> 8) ^ u16::from(byte)) as usize;
        crc = (crc << 8) ^ CRC16_TABLE[idx];
    }
    crc
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AckStatus {
    Ok = 0,
    BadCrc = 1,
    UnknownDevice = 2,
    Malformed = 3,
}

impl TryFrom<u8> for AckStatus {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Ok),
            1 => Ok(Self::BadCrc),
            2 => Ok(Self::UnknownDevice),
            3 => Ok(Self::Malformed),
            _ => Err(ProtocolError::MalformedPayload(format!(
                "unknown ack status byte: {value:#04x}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TelemetrySample {
    pub temperature_c: f32,
    pub current_a: f32,
    pub vibration_g: f32,
    pub battery_mv: u16,
    pub rssi_dbm: i16,
}

impl TelemetrySample {
    pub const WIRE_LEN: usize = 16;

    pub fn encode_into(&self, dst: &mut BytesMut) {
        dst.put_f32(self.temperature_c);
        dst.put_f32(self.current_a);
        dst.put_f32(self.vibration_g);
        dst.put_u16(self.battery_mv);
        dst.put_i16(self.rssi_dbm);
    }

    /// Decodes a 16-byte big-endian telemetry sample payload.
    ///
    /// # Errors
    /// Returns [`ProtocolError::MalformedPayload`] if the payload length is not 16 bytes or floats are non-finite.
    pub fn decode_from(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() != Self::WIRE_LEN {
            return Err(ProtocolError::MalformedPayload(format!(
                "telemetry payload must be {} bytes, got {}",
                Self::WIRE_LEN,
                buf.len()
            )));
        }

        let temperature_c = f32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let current_a = f32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let vibration_g = f32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let battery_mv = u16::from_be_bytes([buf[12], buf[13]]);
        let rssi_dbm = i16::from_be_bytes([buf[14], buf[15]]);

        if !temperature_c.is_finite() || !current_a.is_finite() || !vibration_g.is_finite() {
            return Err(ProtocolError::MalformedPayload(
                "telemetry sample contains NaN or infinite float".to_string(),
            ));
        }

        Ok(Self {
            temperature_c,
            current_a,
            vibration_g,
            battery_mv,
            rssi_dbm,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum FramePayload {
    Telemetry(TelemetrySample),
    Heartbeat { uptime_secs: u32 },
    Ack { acked_seq: u32, status: AckStatus },
    Nack { acked_seq: u32, status: AckStatus },
}

impl FramePayload {
    #[must_use]
    pub const fn msg_type(&self) -> u8 {
        match self {
            Self::Telemetry(_) => MSG_TYPE_TELEMETRY,
            Self::Heartbeat { .. } => MSG_TYPE_HEARTBEAT,
            Self::Ack { .. } => MSG_TYPE_ACK,
            Self::Nack { .. } => MSG_TYPE_NACK,
        }
    }

    #[must_use]
    pub const fn wire_len(&self) -> usize {
        match self {
            Self::Telemetry(_) => TelemetrySample::WIRE_LEN,
            Self::Heartbeat { .. } => 4,
            Self::Ack { .. } | Self::Nack { .. } => 5,
        }
    }

    fn encode_into(&self, dst: &mut BytesMut) {
        match self {
            Self::Telemetry(sample) => sample.encode_into(dst),
            Self::Heartbeat { uptime_secs } => dst.put_u32(*uptime_secs),
            Self::Ack { acked_seq, status } | Self::Nack { acked_seq, status } => {
                dst.put_u32(*acked_seq);
                dst.put_u8(*status as u8);
            }
        }
    }

    fn decode_from(msg_type: u8, payload: &[u8]) -> Result<Self, ProtocolError> {
        match msg_type {
            MSG_TYPE_TELEMETRY => Ok(Self::Telemetry(TelemetrySample::decode_from(payload)?)),
            MSG_TYPE_HEARTBEAT => {
                if payload.len() != 4 {
                    return Err(ProtocolError::MalformedPayload(format!(
                        "heartbeat payload must be 4 bytes, got {}",
                        payload.len()
                    )));
                }
                let uptime_secs =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                Ok(Self::Heartbeat { uptime_secs })
            }
            MSG_TYPE_ACK | MSG_TYPE_NACK => {
                if payload.len() != 5 {
                    return Err(ProtocolError::MalformedPayload(format!(
                        "ack/nack payload must be 5 bytes, got {}",
                        payload.len()
                    )));
                }
                let acked_seq =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let status = AckStatus::try_from(payload[4])?;
                if msg_type == MSG_TYPE_ACK {
                    Ok(Self::Ack { acked_seq, status })
                } else {
                    Ok(Self::Nack { acked_seq, status })
                }
            }
            other => Err(ProtocolError::UnknownMessageType(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub version: u8,
    pub device_uid: u32,
    pub sequence: u32,
    pub timestamp_ms: u64,
    pub flags: u8,
    pub payload: FramePayload,
}

impl Frame {
    #[must_use]
    pub const fn telemetry(
        device_uid: u32,
        sequence: u32,
        timestamp_ms: u64,
        flags: u8,
        sample: TelemetrySample,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence,
            timestamp_ms,
            flags,
            payload: FramePayload::Telemetry(sample),
        }
    }

    #[must_use]
    pub const fn heartbeat(
        device_uid: u32,
        sequence: u32,
        timestamp_ms: u64,
        uptime_secs: u32,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence,
            timestamp_ms,
            flags: 0,
            payload: FramePayload::Heartbeat { uptime_secs },
        }
    }

    #[must_use]
    pub const fn ack(device_uid: u32, acked_seq: u32, status: AckStatus) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence: acked_seq,
            timestamp_ms: 0,
            flags: 0,
            payload: FramePayload::Ack { acked_seq, status },
        }
    }

    #[must_use]
    pub const fn nack(device_uid: u32, acked_seq: u32, status: AckStatus) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence: acked_seq,
            timestamp_ms: 0,
            flags: 0,
            payload: FramePayload::Nack { acked_seq, status },
        }
    }

    /// Serializes the frame into a CRC-protected `TGW1` wire buffer.
    ///
    /// # Errors
    /// Returns [`ProtocolError::UnsupportedVersion`] or [`ProtocolError::PayloadTooLarge`] on invalid frame metadata.
    pub fn encode_to_bytes(&self) -> Result<Bytes, ProtocolError> {
        let mut buf = BytesMut::with_capacity(HEADER_LEN + self.payload.wire_len() + CRC_LEN);
        self.encode_into(&mut buf)?;
        Ok(buf.freeze())
    }

    /// Appends the wire encoding of this frame into `dst`.
    ///
    /// # Errors
    /// Returns [`ProtocolError::UnsupportedVersion`] or [`ProtocolError::PayloadTooLarge`] on invalid frame metadata.
    pub fn encode_into(&self, dst: &mut BytesMut) -> Result<(), ProtocolError> {
        if self.version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.version));
        }
        let payload_len = self.payload.wire_len();
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(ProtocolError::PayloadTooLarge(payload_len));
        }

        let start = dst.len();
        dst.reserve(HEADER_LEN + payload_len + CRC_LEN);
        dst.put_slice(&MAGIC);
        dst.put_u8(self.version);
        dst.put_u8(self.payload.msg_type());
        dst.put_u32(self.device_uid);
        dst.put_u32(self.sequence);
        dst.put_u64(self.timestamp_ms);
        dst.put_u8(self.flags);
        dst.put_u16(
            u16::try_from(payload_len).map_err(|_| ProtocolError::PayloadTooLarge(payload_len))?,
        );
        self.payload.encode_into(dst);

        let crc = crc16_ccitt(&dst[start + 2..]);
        dst.put_u16(crc);
        Ok(())
    }

    /// Decodes a complete `TGW1` frame slice and validates its header and CRC-16 checksum.
    ///
    /// # Errors
    /// Returns [`ProtocolError`] if the slice is incomplete, malformed, has an invalid version/magic, or fails CRC verification.
    pub fn decode_slice(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < HEADER_LEN + CRC_LEN {
            return Err(ProtocolError::IncompleteFrame);
        }
        if bytes[0..2] != MAGIC {
            return Err(ProtocolError::MalformedPayload(
                "missing TG magic header".to_string(),
            ));
        }

        let version = bytes[2];
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }

        let msg_type = bytes[3];
        let device_uid = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let sequence = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let timestamp_ms = u64::from_be_bytes([
            bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18], bytes[19],
        ]);
        let flags = bytes[20];
        let payload_len = usize::from(u16::from_be_bytes([bytes[21], bytes[22]]));

        if payload_len > MAX_PAYLOAD_LEN {
            return Err(ProtocolError::PayloadTooLarge(payload_len));
        }

        let expected_len = HEADER_LEN + payload_len + CRC_LEN;
        if bytes.len() < expected_len {
            return Err(ProtocolError::IncompleteFrame);
        }
        if bytes.len() > expected_len {
            return Err(ProtocolError::MalformedPayload(format!(
                "unexpected trailing bytes: expected {expected_len}, got {}",
                bytes.len()
            )));
        }

        let crc_offset = HEADER_LEN + payload_len;
        let expected_crc = crc16_ccitt(&bytes[2..crc_offset]);
        let actual_crc = u16::from_be_bytes([bytes[crc_offset], bytes[crc_offset + 1]]);
        if expected_crc != actual_crc {
            return Err(ProtocolError::CrcMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }

        let payload = FramePayload::decode_from(msg_type, &bytes[HEADER_LEN..crc_offset])?;
        Ok(Self {
            version,
            device_uid,
            sequence,
            timestamp_ms,
            flags,
            payload,
        })
    }
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("unsupported protocol version: {0:#04x}")]
    UnsupportedVersion(u8),
    #[error("unknown message type: {0:#04x}")]
    UnknownMessageType(u8),
    #[error("payload length {0} exceeds maximum {MAX_PAYLOAD_LEN}")]
    PayloadTooLarge(usize),
    #[error("malformed payload: {0}")]
    MalformedPayload(String),
    #[error("CRC-16 mismatch: expected {expected:#06x}, got {actual:#06x}")]
    CrcMismatch { expected: u16, actual: u16 },
    #[error("incomplete binary frame")]
    IncompleteFrame,
}

#[derive(Debug, Default)]
pub struct FrameCodec;

impl Decoder for FrameCodec {
    type Item = Result<Frame, ProtocolError>;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if src.len() < 2 {
            return Ok(None);
        }

        if let Some(pos) = src.windows(2).position(|w| w == MAGIC) {
            if pos > 0 {
                src.advance(pos);
            }
        } else {
            let keep_last = usize::from(src.last() == Some(&MAGIC[0]));
            let discard = src.len().saturating_sub(keep_last);
            if discard > 0 {
                src.advance(discard);
            }
            return Ok(None);
        }

        if src.len() < HEADER_LEN {
            return Ok(None);
        }

        let version = src[2];
        if version != PROTOCOL_VERSION {
            src.advance(MAGIC.len());
            return Ok(Some(Err(ProtocolError::UnsupportedVersion(version))));
        }

        let payload_len = usize::from(u16::from_be_bytes([src[21], src[22]]));
        if payload_len > MAX_PAYLOAD_LEN {
            src.advance(MAGIC.len());
            return Ok(Some(Err(ProtocolError::PayloadTooLarge(payload_len))));
        }

        let total_len = HEADER_LEN + payload_len + CRC_LEN;
        if src.len() < total_len {
            src.reserve(total_len - src.len());
            return Ok(None);
        }

        let frame_bytes = src.split_to(total_len);
        Ok(Some(Frame::decode_slice(&frame_bytes)))
    }
}

impl Encoder<Frame> for FrameCodec {
    type Error = ProtocolError;

    fn encode(&mut self, item: Frame, dst: &mut BytesMut) -> Result<(), Self::Error> {
        item.encode_into(dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_frame() -> Frame {
        Frame::telemetry(
            0xDEAD_BEEF,
            42,
            1_733_580_000_000,
            FLAG_CALIBRATED | FLAG_LOW_BATTERY,
            TelemetrySample {
                temperature_c: 68.25,
                current_a: 4.5,
                vibration_g: 0.75,
                battery_mv: 3250,
                rssi_dbm: -67,
            },
        )
    }

    #[test]
    fn crc16_matches_standard_vector() {
        assert_eq!(crc16_ccitt(b"123456789"), 0x29B1);
    }

    #[test]
    fn round_trip_all_frame_types() {
        let frames = vec![
            sample_frame(),
            Frame::heartbeat(0x1020_3040, 7, 1_733_580_001_000, 3600),
            Frame::ack(0x1020_3040, 7, AckStatus::Ok),
            Frame::nack(0x1020_3040, 8, AckStatus::BadCrc),
        ];

        for frame in frames {
            let encoded = frame.encode_to_bytes().expect("encode frame");
            let decoded = Frame::decode_slice(&encoded).expect("decode frame");
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn detects_bit_flip_crc_mismatch() {
        let mut encoded = sample_frame().encode_to_bytes().expect("encode").to_vec();
        encoded[25] ^= 0x01;

        let err = Frame::decode_slice(&encoded).expect_err("bit flip must fail CRC");
        assert!(matches!(err, ProtocolError::CrcMismatch { .. }));
    }

    #[test]
    fn resynchronizes_past_leading_noise() {
        let mut codec = FrameCodec;
        let frame = sample_frame();
        let encoded = frame.encode_to_bytes().expect("encode");

        let mut buf = BytesMut::from(&b"\x00\xffT\x12noise"[..]);
        buf.extend_from_slice(&encoded);

        let decoded = codec
            .decode(&mut buf)
            .expect("io ok")
            .expect("frame present")
            .expect("resync decode");
        assert_eq!(decoded, frame);
        assert!(buf.is_empty());
    }

    #[test]
    fn decodes_byte_by_byte_and_coalesced_frames() {
        let mut codec = FrameCodec;
        let f1 = sample_frame();
        let f2 = Frame::heartbeat(0xCAFE_BABE, 99, 1_733_580_005_000, 12_345);

        let b1 = f1.encode_to_bytes().expect("encode f1");
        let b2 = f2.encode_to_bytes().expect("encode f2");

        let mut stream = BytesMut::new();
        let mut decoded = Vec::new();
        for byte in b1.iter().chain(b2.iter()) {
            stream.put_u8(*byte);
            if let Some(frame_res) = codec.decode(&mut stream).expect("io ok") {
                decoded.push(frame_res.expect("incremental decode"));
            }
        }

        assert_eq!(decoded, vec![f1, f2]);
        assert!(stream.is_empty());
    }

    #[test]
    fn rejects_oversized_payload_len() {
        let mut codec = FrameCodec;
        let mut raw = BytesMut::new();
        raw.put_slice(&MAGIC);
        raw.put_u8(PROTOCOL_VERSION);
        raw.put_u8(MSG_TYPE_TELEMETRY);
        raw.put_u32(1);
        raw.put_u32(1);
        raw.put_u64(0);
        raw.put_u8(0);
        raw.put_u16(u16::try_from(MAX_PAYLOAD_LEN + 1).expect("fits u16"));

        let err = codec
            .decode(&mut raw)
            .expect("io ok")
            .expect("packet present")
            .expect_err("oversized payload must be rejected");
        assert!(matches!(err, ProtocolError::PayloadTooLarge(1025)));
    }
}
