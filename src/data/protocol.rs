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
pub const MSG_TYPE_TLV_TELEMETRY: u8 = 0x05;
pub const MSG_TYPE_COMMAND: u8 = 0x06;
pub const MSG_TYPE_OTA_OFFER: u8 = 0x07;
pub const MSG_TYPE_OTA_CHUNK: u8 = 0x08;
pub const MSG_TYPE_OTA_STATUS: u8 = 0x09;

pub const COMMAND_PAYLOAD_LEN: usize = 42;
pub const OTA_OFFER_PAYLOAD_LEN: usize = 112;
pub const OTA_STATUS_PAYLOAD_LEN: usize = 10;
pub const OTA_CHUNK_HEADER_LEN: usize = 8;
pub const MAX_OTA_CHUNK_DATA: usize = 256;
pub const DEFAULT_COMMAND_PSK: &[u8; 32] = b"tgw2-dev-psk-change-in-prod-0001";

pub const CH_TEMPERATURE_C: u8 = 0x01;
pub const CH_CURRENT_A: u8 = 0x02;
pub const CH_VIBRATION_G: u8 = 0x03;
pub const CH_BATTERY_MV: u8 = 0x04;
pub const CH_RSSI_DBM: u8 = 0x05;
pub const CH_RELAY_0: u8 = 0x10;
pub const CH_RELAY_1: u8 = 0x11;
pub const CH_POWER_WATTS: u8 = 0x12;

pub const FLAG_LOW_BATTERY: u8 = 0x01;
pub const FLAG_FAULT: u8 = 0x02;
pub const FLAG_CALIBRATED: u8 = 0x04;

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (idx, slot) in w[..16].iter_mut().enumerate() {
        let base = idx * 4;
        *slot = u32::from_be_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[must_use]
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut offset = 0usize;
    while offset + 64 <= data.len() {
        let mut blk = [0u8; 64];
        blk.copy_from_slice(&data[offset..offset + 64]);
        sha256_compress(&mut state, &blk);
        offset += 64;
    }
    let mut tail = [0u8; 128];
    let rem = data.len() - offset;
    tail[..rem].copy_from_slice(&data[offset..]);
    tail[rem] = 0x80;
    let total_blocks = if rem + 1 + 8 > 64 { 2 } else { 1 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let len_off = total_blocks * 64 - 8;
    tail[len_off..len_off + 8].copy_from_slice(&bit_len.to_be_bytes());
    for b in 0..total_blocks {
        let mut blk = [0u8; 64];
        blk.copy_from_slice(&tail[b * 64..(b + 1) * 64]);
        sha256_compress(&mut state, &blk);
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[must_use]
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        k_pad[..32].copy_from_slice(&sha256_digest(key));
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    for b in k_pad {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = sha256_digest(&inner);

    let mut outer = Vec::with_capacity(96);
    for b in k_pad {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha256_digest(&outer)
}

#[must_use]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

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

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TlvValue {
    Bool(bool),
    I16(i16),
    U16(u16),
    I32(i32),
    F32(f32),
}

impl TlvValue {
    #[must_use]
    pub const fn type_id(&self) -> u8 {
        match self {
            Self::Bool(_) => 0x01,
            Self::I16(_) => 0x02,
            Self::U16(_) => 0x03,
            Self::I32(_) => 0x04,
            Self::F32(_) => 0x05,
        }
    }

    #[must_use]
    pub const fn value_len(&self) -> usize {
        match self {
            Self::Bool(_) => 1,
            Self::I16(_) | Self::U16(_) => 2,
            Self::I32(_) | Self::F32(_) => 4,
        }
    }

    #[must_use]
    pub fn as_f32(&self) -> Option<f32> {
        match *self {
            Self::Bool(b) => Some(if b { 1.0 } else { 0.0 }),
            Self::I16(v) => Some(f32::from(v)),
            Self::U16(v) => Some(f32::from(v)),
            Self::I32(v) => Some(v as f32),
            Self::F32(v) => Some(v),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TlvEntry {
    pub channel_id: u8,
    pub value: TlvValue,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TlvTelemetry {
    pub entries: Vec<TlvEntry>,
}

impl TlvTelemetry {
    #[must_use]
    pub fn wire_len(&self) -> usize {
        1 + self
            .entries
            .iter()
            .map(|e| 2 + e.value.value_len())
            .sum::<usize>()
    }

    pub fn encode_into(&self, dst: &mut BytesMut) {
        dst.put_u8(u8::try_from(self.entries.len()).unwrap_or(u8::MAX));
        for entry in &self.entries {
            dst.put_u8(entry.channel_id);
            dst.put_u8(entry.value.type_id());
            match entry.value {
                TlvValue::Bool(b) => dst.put_u8(u8::from(b)),
                TlvValue::I16(v) => dst.put_i16(v),
                TlvValue::U16(v) => dst.put_u16(v),
                TlvValue::I32(v) => dst.put_i32(v),
                TlvValue::F32(v) => dst.put_f32(v),
            }
        }
    }

    pub fn decode_from(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.is_empty() {
            return Err(ProtocolError::MalformedPayload(
                "empty TLV telemetry payload".to_string(),
            ));
        }
        let count = usize::from(buf[0]);
        if count == 0 || count > 64 {
            return Err(ProtocolError::MalformedPayload(format!(
                "invalid TLV entry count: {count}"
            )));
        }
        let mut entries = Vec::with_capacity(count);
        let mut offset = 1usize;
        for _ in 0..count {
            if offset + 2 > buf.len() {
                return Err(ProtocolError::MalformedPayload(
                    "truncated TLV entry header".to_string(),
                ));
            }
            let channel_id = buf[offset];
            let value_type = buf[offset + 1];
            offset += 2;
            let value = match value_type {
                0x01 => {
                    if offset + 1 > buf.len() {
                        return Err(ProtocolError::MalformedPayload(
                            "truncated TLV bool".to_string(),
                        ));
                    }
                    let b = match buf[offset] {
                        0 => false,
                        1 => true,
                        other => {
                            return Err(ProtocolError::MalformedPayload(format!(
                                "invalid TLV bool byte: {other:#04x}"
                            )))
                        }
                    };
                    offset += 1;
                    TlvValue::Bool(b)
                }
                0x02 => {
                    if offset + 2 > buf.len() {
                        return Err(ProtocolError::MalformedPayload(
                            "truncated TLV i16".to_string(),
                        ));
                    }
                    let v = i16::from_be_bytes([buf[offset], buf[offset + 1]]);
                    offset += 2;
                    TlvValue::I16(v)
                }
                0x03 => {
                    if offset + 2 > buf.len() {
                        return Err(ProtocolError::MalformedPayload(
                            "truncated TLV u16".to_string(),
                        ));
                    }
                    let v = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
                    offset += 2;
                    TlvValue::U16(v)
                }
                0x04 => {
                    if offset + 4 > buf.len() {
                        return Err(ProtocolError::MalformedPayload(
                            "truncated TLV i32".to_string(),
                        ));
                    }
                    let v = i32::from_be_bytes([
                        buf[offset],
                        buf[offset + 1],
                        buf[offset + 2],
                        buf[offset + 3],
                    ]);
                    offset += 4;
                    TlvValue::I32(v)
                }
                0x05 => {
                    if offset + 4 > buf.len() {
                        return Err(ProtocolError::MalformedPayload(
                            "truncated TLV f32".to_string(),
                        ));
                    }
                    let v = f32::from_be_bytes([
                        buf[offset],
                        buf[offset + 1],
                        buf[offset + 2],
                        buf[offset + 3],
                    ]);
                    if !v.is_finite() {
                        return Err(ProtocolError::MalformedPayload(
                            "TLV f32 contains NaN or Inf".to_string(),
                        ));
                    }
                    offset += 4;
                    TlvValue::F32(v)
                }
                other => {
                    return Err(ProtocolError::MalformedPayload(format!(
                        "unknown TLV value type: {other:#04x}"
                    )))
                }
            };
            entries.push(TlvEntry { channel_id, value });
        }
        if offset != buf.len() {
            return Err(ProtocolError::MalformedPayload(format!(
                "unexpected trailing TLV bytes: {} != {}",
                offset,
                buf.len()
            )));
        }
        Ok(Self { entries })
    }

    #[must_use]
    pub fn to_telemetry_sample(&self) -> TelemetrySample {
        let mut out = TelemetrySample {
            temperature_c: 0.0,
            current_a: 0.0,
            vibration_g: 0.0,
            battery_mv: 3700,
            rssi_dbm: -60,
        };
        for entry in &self.entries {
            match (entry.channel_id, entry.value) {
                (CH_TEMPERATURE_C, v) => {
                    if let Some(f) = v.as_f32() {
                        out.temperature_c = f;
                    }
                }
                (CH_CURRENT_A, v) => {
                    if let Some(f) = v.as_f32() {
                        out.current_a = f;
                    }
                }
                (CH_VIBRATION_G, v) => {
                    if let Some(f) = v.as_f32() {
                        out.vibration_g = f;
                    }
                }
                (CH_BATTERY_MV, TlvValue::U16(mv)) => out.battery_mv = mv,
                (CH_RSSI_DBM, TlvValue::I16(dbm)) => out.rssi_dbm = dbm,
                _ => {}
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CommandOpcode {
    SetRelay = 1,
    SetPwm = 2,
    SetSetpoint = 3,
    Reboot = 4,
    ConfirmBoot = 5,
}

impl TryFrom<u8> for CommandOpcode {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::SetRelay),
            2 => Ok(Self::SetPwm),
            3 => Ok(Self::SetSetpoint),
            4 => Ok(Self::Reboot),
            5 => Ok(Self::ConfirmBoot),
            other => Err(ProtocolError::MalformedPayload(format!(
                "unknown command opcode: {other:#04x}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandPayload {
    pub cmd_nonce: u32,
    pub opcode: CommandOpcode,
    pub target: u8,
    pub param_i32: i32,
    pub hmac_tag: [u8; 32],
}

impl CommandPayload {
    #[must_use]
    pub fn signed_bytes(
        device_uid: u32,
        cmd_nonce: u32,
        opcode: CommandOpcode,
        target: u8,
        param_i32: i32,
    ) -> [u8; 14] {
        let mut msg = [0u8; 14];
        msg[0..4].copy_from_slice(&device_uid.to_be_bytes());
        msg[4..8].copy_from_slice(&cmd_nonce.to_be_bytes());
        msg[8] = opcode as u8;
        msg[9] = target;
        msg[10..14].copy_from_slice(&param_i32.to_be_bytes());
        msg
    }

    #[must_use]
    pub fn new_signed(
        device_uid: u32,
        cmd_nonce: u32,
        opcode: CommandOpcode,
        target: u8,
        param_i32: i32,
        psk: &[u8],
    ) -> Self {
        let msg = Self::signed_bytes(device_uid, cmd_nonce, opcode, target, param_i32);
        Self {
            cmd_nonce,
            opcode,
            target,
            param_i32,
            hmac_tag: hmac_sha256(psk, &msg),
        }
    }

    #[must_use]
    pub fn verify_hmac(&self, device_uid: u32, psk: &[u8]) -> bool {
        let msg = Self::signed_bytes(
            device_uid,
            self.cmd_nonce,
            self.opcode,
            self.target,
            self.param_i32,
        );
        ct_eq_32(&hmac_sha256(psk, &msg), &self.hmac_tag)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaOfferPayload {
    pub version_code: u32,
    pub image_size: u32,
    pub chunk_size: u16,
    pub hw_rev: u16,
    pub flags: u32,
    pub sha256: [u8; 32],
    pub ed25519_sig: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtaChunkPayload {
    pub version_code: u32,
    pub offset: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaStatusPayload {
    pub version_code: u32,
    pub state: u8,
    pub error_code: u8,
    pub bytes_received: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FramePayload {
    Telemetry(TelemetrySample),
    Heartbeat { uptime_secs: u32 },
    Ack { acked_seq: u32, status: AckStatus },
    Nack { acked_seq: u32, status: AckStatus },
    TlvTelemetry(TlvTelemetry),
    Command(CommandPayload),
    OtaOffer(OtaOfferPayload),
    OtaChunk(OtaChunkPayload),
    OtaStatus(OtaStatusPayload),
}

impl FramePayload {
    #[must_use]
    pub const fn msg_type(&self) -> u8 {
        match self {
            Self::Telemetry(_) => MSG_TYPE_TELEMETRY,
            Self::Heartbeat { .. } => MSG_TYPE_HEARTBEAT,
            Self::Ack { .. } => MSG_TYPE_ACK,
            Self::Nack { .. } => MSG_TYPE_NACK,
            Self::TlvTelemetry(_) => MSG_TYPE_TLV_TELEMETRY,
            Self::Command(_) => MSG_TYPE_COMMAND,
            Self::OtaOffer(_) => MSG_TYPE_OTA_OFFER,
            Self::OtaChunk(_) => MSG_TYPE_OTA_CHUNK,
            Self::OtaStatus(_) => MSG_TYPE_OTA_STATUS,
        }
    }

    #[must_use]
    pub fn wire_len(&self) -> usize {
        match self {
            Self::Telemetry(_) => TelemetrySample::WIRE_LEN,
            Self::Heartbeat { .. } => 4,
            Self::Ack { .. } | Self::Nack { .. } => 5,
            Self::TlvTelemetry(tlv) => tlv.wire_len(),
            Self::Command(_) => COMMAND_PAYLOAD_LEN,
            Self::OtaOffer(_) => OTA_OFFER_PAYLOAD_LEN,
            Self::OtaChunk(chunk) => OTA_CHUNK_HEADER_LEN + chunk.data.len(),
            Self::OtaStatus(_) => OTA_STATUS_PAYLOAD_LEN,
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
            Self::TlvTelemetry(tlv) => tlv.encode_into(dst),
            Self::Command(cmd) => {
                dst.put_u32(cmd.cmd_nonce);
                dst.put_u8(cmd.opcode as u8);
                dst.put_u8(cmd.target);
                dst.put_i32(cmd.param_i32);
                dst.put_slice(&cmd.hmac_tag);
            }
            Self::OtaOffer(offer) => {
                dst.put_u32(offer.version_code);
                dst.put_u32(offer.image_size);
                dst.put_u16(offer.chunk_size);
                dst.put_u16(offer.hw_rev);
                dst.put_u32(offer.flags);
                dst.put_slice(&offer.sha256);
                dst.put_slice(&offer.ed25519_sig);
            }
            Self::OtaChunk(chunk) => {
                dst.put_u32(chunk.version_code);
                dst.put_u32(chunk.offset);
                dst.put_slice(&chunk.data);
            }
            Self::OtaStatus(status) => {
                dst.put_u32(status.version_code);
                dst.put_u8(status.state);
                dst.put_u8(status.error_code);
                dst.put_u32(status.bytes_received);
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
            MSG_TYPE_TLV_TELEMETRY => Ok(Self::TlvTelemetry(TlvTelemetry::decode_from(payload)?)),
            MSG_TYPE_COMMAND => {
                if payload.len() != COMMAND_PAYLOAD_LEN {
                    return Err(ProtocolError::MalformedPayload(format!(
                        "command payload must be {COMMAND_PAYLOAD_LEN} bytes, got {}",
                        payload.len()
                    )));
                }
                let mut hmac_tag = [0u8; 32];
                hmac_tag.copy_from_slice(&payload[10..42]);
                Ok(Self::Command(CommandPayload {
                    cmd_nonce: u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]),
                    opcode: CommandOpcode::try_from(payload[4])?,
                    target: payload[5],
                    param_i32: i32::from_be_bytes([payload[6], payload[7], payload[8], payload[9]]),
                    hmac_tag,
                }))
            }
            MSG_TYPE_OTA_OFFER => {
                if payload.len() != OTA_OFFER_PAYLOAD_LEN {
                    return Err(ProtocolError::MalformedPayload(format!(
                        "ota offer payload must be {OTA_OFFER_PAYLOAD_LEN} bytes, got {}",
                        payload.len()
                    )));
                }
                let mut sha256 = [0u8; 32];
                sha256.copy_from_slice(&payload[16..48]);
                let mut ed25519_sig = [0u8; 64];
                ed25519_sig.copy_from_slice(&payload[48..112]);
                Ok(Self::OtaOffer(OtaOfferPayload {
                    version_code: u32::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3],
                    ]),
                    image_size: u32::from_be_bytes([
                        payload[4], payload[5], payload[6], payload[7],
                    ]),
                    chunk_size: u16::from_be_bytes([payload[8], payload[9]]),
                    hw_rev: u16::from_be_bytes([payload[10], payload[11]]),
                    flags: u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]),
                    sha256,
                    ed25519_sig,
                }))
            }
            MSG_TYPE_OTA_CHUNK => {
                if payload.len() <= OTA_CHUNK_HEADER_LEN
                    || payload.len() - OTA_CHUNK_HEADER_LEN > MAX_OTA_CHUNK_DATA
                {
                    return Err(ProtocolError::MalformedPayload(format!(
                        "invalid ota chunk payload length: {}",
                        payload.len()
                    )));
                }
                Ok(Self::OtaChunk(OtaChunkPayload {
                    version_code: u32::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3],
                    ]),
                    offset: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
                    data: payload[8..].to_vec(),
                }))
            }
            MSG_TYPE_OTA_STATUS => {
                if payload.len() != OTA_STATUS_PAYLOAD_LEN {
                    return Err(ProtocolError::MalformedPayload(format!(
                        "ota status payload must be {OTA_STATUS_PAYLOAD_LEN} bytes, got {}",
                        payload.len()
                    )));
                }
                Ok(Self::OtaStatus(OtaStatusPayload {
                    version_code: u32::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3],
                    ]),
                    state: payload[4],
                    error_code: payload[5],
                    bytes_received: u32::from_be_bytes([
                        payload[6], payload[7], payload[8], payload[9],
                    ]),
                }))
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

    #[must_use]
    pub const fn tlv_telemetry(
        device_uid: u32,
        sequence: u32,
        timestamp_ms: u64,
        flags: u8,
        tlv: TlvTelemetry,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence,
            timestamp_ms,
            flags,
            payload: FramePayload::TlvTelemetry(tlv),
        }
    }

    #[must_use]
    pub const fn command(
        device_uid: u32,
        sequence: u32,
        timestamp_ms: u64,
        cmd: CommandPayload,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence,
            timestamp_ms,
            flags: 0,
            payload: FramePayload::Command(cmd),
        }
    }

    #[must_use]
    pub const fn ota_offer(
        device_uid: u32,
        sequence: u32,
        timestamp_ms: u64,
        offer: OtaOfferPayload,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence,
            timestamp_ms,
            flags: 0,
            payload: FramePayload::OtaOffer(offer),
        }
    }

    #[must_use]
    pub const fn ota_chunk(
        device_uid: u32,
        sequence: u32,
        timestamp_ms: u64,
        chunk: OtaChunkPayload,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence,
            timestamp_ms,
            flags: 0,
            payload: FramePayload::OtaChunk(chunk),
        }
    }

    #[must_use]
    pub const fn ota_status(
        device_uid: u32,
        sequence: u32,
        timestamp_ms: u64,
        status: OtaStatusPayload,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            device_uid,
            sequence,
            timestamp_ms,
            flags: 0,
            payload: FramePayload::OtaStatus(status),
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

    #[test]
    fn hmac_sha256_matches_rfc4231() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let expected: [u8; 32] = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        assert_eq!(mac, expected);
    }

    #[test]
    fn round_trips_v2_tlv_command_and_ota_frames() {
        let cmd = CommandPayload::new_signed(
            0x3200_0001,
            1,
            CommandOpcode::SetRelay,
            0,
            1,
            DEFAULT_COMMAND_PSK,
        );
        assert!(cmd.verify_hmac(0x3200_0001, DEFAULT_COMMAND_PSK));

        let frames = vec![
            Frame::tlv_telemetry(
                0x3200_0001,
                10,
                1_733_590_000_000,
                FLAG_CALIBRATED,
                TlvTelemetry {
                    entries: vec![
                        TlvEntry {
                            channel_id: CH_TEMPERATURE_C,
                            value: TlvValue::F32(28.5),
                        },
                        TlvEntry {
                            channel_id: CH_RELAY_0,
                            value: TlvValue::Bool(true),
                        },
                        TlvEntry {
                            channel_id: CH_POWER_WATTS,
                            value: TlvValue::U16(420),
                        },
                    ],
                },
            ),
            Frame::command(0x3200_0001, 11, 1_733_590_001_000, cmd),
            Frame::ota_offer(
                0x3200_0001,
                12,
                1_733_590_002_000,
                OtaOfferPayload {
                    version_code: 200,
                    image_size: 1024,
                    chunk_size: 256,
                    hw_rev: 1,
                    flags: 1,
                    sha256: [0xAB; 32],
                    ed25519_sig: [0xCD; 64],
                },
            ),
            Frame::ota_chunk(
                0x3200_0001,
                13,
                1_733_590_003_000,
                OtaChunkPayload {
                    version_code: 200,
                    offset: 0,
                    data: b"firmware-chunk".to_vec(),
                },
            ),
            Frame::ota_status(
                0x3200_0001,
                14,
                1_733_590_004_000,
                OtaStatusPayload {
                    version_code: 200,
                    state: 4,
                    error_code: 0,
                    bytes_received: 1024,
                },
            ),
        ];

        for frame in frames {
            let encoded = frame.encode_to_bytes().expect("encode v2 frame");
            let decoded = Frame::decode_slice(&encoded).expect("decode v2 frame");
            assert_eq!(decoded, frame);
        }
    }
}
