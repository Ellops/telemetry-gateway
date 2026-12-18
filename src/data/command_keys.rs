//! Per-device command keys: the HMAC-SHA256 keys that sign downlink commands.
//!
//! Each node gets its own random 32-byte key when it is provisioned (the firmware reads it from
//! its `tgwcfg` record), and the gateway signs that node's commands with the same key. A leaked
//! key then exposes one device, not the fleet.
//!
//! A device without a key of its own falls back to the published development key only while
//! the gateway runs in dev mode. Otherwise its commands are refused.

use std::fmt;

use crate::data::protocol::DEFAULT_COMMAND_PSK;

/// Length of a command key in bytes.
pub const COMMAND_KEY_LEN: usize = 32;

/// A 32-byte command key that is safe to store. Its `Debug` output never shows the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandKey([u8; COMMAND_KEY_LEN]);

/// Why a key was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("command key must be 64 hex digits, got {0} characters")]
    Length(usize),
    #[error("command key must be hex digits only")]
    NotHex,
    #[error("command key is all zeros, all 0xFF or the published development key")]
    Weak,
}

impl CommandKey {
    /// Parses 64 hex digits (either case) and refuses weak keys.
    ///
    /// # Errors
    /// Returns a [`KeyError`] for the wrong length, a non-hex digit or a weak key.
    pub fn from_hex(text: &str) -> Result<Self, KeyError> {
        const fn nibble(c: u8) -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                _ => c - b'A' + 10,
            }
        }
        let text = text.trim();
        let chars = text.chars().count();
        if chars != COMMAND_KEY_LEN * 2 {
            return Err(KeyError::Length(chars));
        }
        // Checked up front: `u8::from_str_radix` would accept a leading `+`.
        if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(KeyError::NotHex);
        }
        let mut key = [0u8; COMMAND_KEY_LEN];
        for (byte, pair) in key.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            *byte = (nibble(pair[0]) << 4) | nibble(pair[1]);
        }
        Self::from_bytes(key)
    }

    /// Wraps raw bytes, refusing weak keys.
    ///
    /// # Errors
    /// Returns [`KeyError::Weak`] for all zeros, all `0xFF` or the development key.
    pub fn from_bytes(key: [u8; COMMAND_KEY_LEN]) -> Result<Self, KeyError> {
        if key == [0; COMMAND_KEY_LEN]
            || key == [0xFF; COMMAND_KEY_LEN]
            || key == *DEFAULT_COMMAND_PSK
        {
            return Err(KeyError::Weak);
        }
        Ok(Self(key))
    }

    /// Lowercase hex, the form kept in the database.
    #[must_use]
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The raw key, for signing.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; COMMAND_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for CommandKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CommandKey(<redacted>)")
    }
}

/// The key that signs a command, and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningKey {
    /// The device's own key.
    Device(CommandKey),
    /// The shared development key, allowed only in dev mode.
    Development,
}

impl SigningKey {
    /// The bytes to key HMAC-SHA256 with.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Device(key) => key.as_bytes(),
            Self::Development => DEFAULT_COMMAND_PSK,
        }
    }
}

/// A device has no key of its own and the gateway is not in dev mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("device has no command key: provision it and set its key, or run the gateway in dev mode")]
pub struct NoCommandKey;

/// Picks the key that signs a device's commands.
///
/// # Errors
/// Returns [`NoCommandKey`] when the device has no key and `dev_mode` is off.
pub fn signing_key(
    device_key: Option<CommandKey>,
    dev_mode: bool,
) -> Result<SigningKey, NoCommandKey> {
    match (device_key, dev_mode) {
        (Some(key), _) => Ok(SigningKey::Device(key)),
        (None, true) => Ok(SigningKey::Development),
        (None, false) => Err(NoCommandKey),
    }
}

/// `format` tag of a key file.
pub const KEY_FILE_FORMAT: &str = "tgw-command-keys";
/// Key file version this gateway reads.
pub const KEY_FILE_VERSION: u32 = 1;

/// Why a key file was refused. Nothing from a refused file is imported.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyFileError {
    #[error("key file is not valid JSON: {0}")]
    Json(String),
    #[error("key file format is {0:?}, expected \"{KEY_FILE_FORMAT}\"")]
    Format(String),
    #[error("key file version {0} is not supported (expected {KEY_FILE_VERSION})")]
    Version(u32),
    #[error("key file lists no keys")]
    Empty,
    #[error("entry {index}: device_uid {value:?} is not a 32-bit number")]
    DeviceUid { index: usize, value: String },
    #[error("entry {index} (device 0x{device_uid:08x}): {error}")]
    Key {
        index: usize,
        device_uid: u32,
        error: KeyError,
    },
    #[error("device 0x{0:08x} appears more than once")]
    Duplicate(u32),
}

#[derive(serde::Deserialize)]
struct KeyFileJson {
    format: String,
    version: u32,
    keys: Vec<KeyEntryJson>,
}

#[derive(serde::Deserialize)]
struct KeyEntryJson {
    device_uid: serde_json::Value,
    command_key: String,
}

/// Parses a device UID written as a JSON number, a decimal string or a `0x` hex string.
fn parse_device_uid(value: &serde_json::Value) -> Option<u32> {
    match value {
        serde_json::Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
        serde_json::Value::String(s) => {
            let s = s.trim();
            match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                Some(hex) => u32::from_str_radix(&hex.replace('_', ""), 16).ok(),
                None => s.parse().ok(),
            }
        }
        _ => None,
    }
}

/// Reads a key file exported by the provisioning tool:
///
/// ```json
/// {"format": "tgw-command-keys", "version": 1,
///  "keys": [{"device_uid": "0x32000001", "command_key": "<64 hex digits>"}]}
/// ```
///
/// Every entry is checked before anything is returned, so a bad file imports nothing.
///
/// # Errors
/// Returns the first [`KeyFileError`] found.
pub fn parse_key_file(json: &str) -> Result<Vec<(u32, CommandKey)>, KeyFileError> {
    let file: KeyFileJson =
        serde_json::from_str(json).map_err(|e| KeyFileError::Json(e.to_string()))?;
    if file.format != KEY_FILE_FORMAT {
        return Err(KeyFileError::Format(file.format));
    }
    if file.version != KEY_FILE_VERSION {
        return Err(KeyFileError::Version(file.version));
    }
    if file.keys.is_empty() {
        return Err(KeyFileError::Empty);
    }
    let mut out: Vec<(u32, CommandKey)> = Vec::with_capacity(file.keys.len());
    for (index, entry) in file.keys.iter().enumerate() {
        let device_uid =
            parse_device_uid(&entry.device_uid).ok_or_else(|| KeyFileError::DeviceUid {
                index,
                value: entry.device_uid.to_string(),
            })?;
        let key = CommandKey::from_hex(&entry.command_key).map_err(|error| KeyFileError::Key {
            index,
            device_uid,
            error,
        })?;
        if out.iter().any(|(uid, _)| *uid == device_uid) {
            return Err(KeyFileError::Duplicate(device_uid));
        }
        out.push((device_uid, key));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    #[test]
    fn parses_and_prints_hex() {
        let key = CommandKey::from_hex(KEY_HEX).unwrap();
        assert_eq!(key.as_bytes()[31], 0x1f);
        assert_eq!(key.to_hex(), KEY_HEX);
        let upper = CommandKey::from_hex(&KEY_HEX.to_ascii_uppercase()).unwrap();
        assert_eq!(upper, key);
        assert_eq!(CommandKey::from_hex(&format!(" {KEY_HEX}\n")).unwrap(), key);
    }

    #[test]
    fn refuses_bad_text() {
        assert_eq!(CommandKey::from_hex(""), Err(KeyError::Length(0)));
        assert_eq!(
            CommandKey::from_hex(&KEY_HEX[..62]),
            Err(KeyError::Length(62))
        );
        assert_eq!(
            CommandKey::from_hex(&format!("{}zz", &KEY_HEX[..62])),
            Err(KeyError::NotHex)
        );
        assert_eq!(
            CommandKey::from_hex(&format!("{}+1", &KEY_HEX[..62])),
            Err(KeyError::NotHex)
        );
        // 64 bytes but 63 characters: a multi-byte character must not split a hex pair.
        assert_eq!(
            CommandKey::from_hex(&format!("{}é", &KEY_HEX[..62])),
            Err(KeyError::Length(63))
        );
    }

    #[test]
    fn refuses_weak_keys() {
        assert_eq!(CommandKey::from_hex(&"0".repeat(64)), Err(KeyError::Weak));
        assert_eq!(CommandKey::from_hex(&"ff".repeat(32)), Err(KeyError::Weak));
        let dev_hex: String = DEFAULT_COMMAND_PSK
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(CommandKey::from_hex(&dev_hex), Err(KeyError::Weak));
    }

    #[test]
    fn debug_output_hides_the_key() {
        let key = CommandKey::from_hex(KEY_HEX).unwrap();
        let text = format!("{key:?} {:?}", SigningKey::Device(key.clone()));
        assert!(!text.contains("0102"), "{text}");
        assert!(text.contains("<redacted>"), "{text}");
    }

    #[test]
    fn falls_back_to_the_development_key_only_in_dev_mode() {
        let key = CommandKey::from_hex(KEY_HEX).unwrap();
        assert_eq!(
            signing_key(Some(key.clone()), false),
            Ok(SigningKey::Device(key.clone()))
        );
        assert_eq!(
            signing_key(Some(key.clone()), true),
            Ok(SigningKey::Device(key))
        );
        assert_eq!(signing_key(None, true), Ok(SigningKey::Development));
        assert_eq!(
            signing_key(None, true).unwrap().as_bytes(),
            DEFAULT_COMMAND_PSK
        );
        assert_eq!(signing_key(None, false), Err(NoCommandKey));
    }

    fn key_file(entries: &str) -> String {
        format!(r#"{{"format":"tgw-command-keys","version":1,"keys":[{entries}]}}"#)
    }

    #[test]
    fn reads_a_key_file_with_hex_decimal_and_number_uids() {
        let other = "ff".repeat(31) + "fe";
        let json = key_file(&format!(
            r#"{{"device_uid":"0x32000001","command_key":"{KEY_HEX}"}},
               {{"device_uid":"838860802","command_key":"{other}"}},
               {{"device_uid":838860803,"command_key":"{other}"}}"#
        ));
        let keys = parse_key_file(&json).unwrap();
        let uids: Vec<u32> = keys.iter().map(|(uid, _)| *uid).collect();
        assert_eq!(uids, [0x3200_0001, 0x3200_0002, 0x3200_0003]);
        assert_eq!(keys[0].1.to_hex(), KEY_HEX);
    }

    #[test]
    fn refuses_a_bad_key_file_as_a_whole() {
        assert!(matches!(parse_key_file("{"), Err(KeyFileError::Json(_))));
        assert_eq!(
            parse_key_file(r#"{"format":"other","version":1,"keys":[]}"#),
            Err(KeyFileError::Format("other".into()))
        );
        assert_eq!(
            parse_key_file(r#"{"format":"tgw-command-keys","version":2,"keys":[]}"#),
            Err(KeyFileError::Version(2))
        );
        assert_eq!(parse_key_file(&key_file("")), Err(KeyFileError::Empty));
        assert_eq!(
            parse_key_file(&key_file(&format!(
                r#"{{"device_uid":"0x1_0000_0000","command_key":"{KEY_HEX}"}}"#
            ))),
            Err(KeyFileError::DeviceUid {
                index: 0,
                value: r#""0x1_0000_0000""#.into()
            })
        );
        let weak = "0".repeat(64);
        assert_eq!(
            parse_key_file(&key_file(&format!(
                r#"{{"device_uid":"0x32000001","command_key":"{KEY_HEX}"}},
                   {{"device_uid":"0x32000002","command_key":"{weak}"}}"#
            ))),
            Err(KeyFileError::Key {
                index: 1,
                device_uid: 0x3200_0002,
                error: KeyError::Weak
            })
        );
        assert_eq!(
            parse_key_file(&key_file(&format!(
                r#"{{"device_uid":"0x32000001","command_key":"{KEY_HEX}"}},
                   {{"device_uid":838860801,"command_key":"{KEY_HEX}"}}"#
            ))),
            Err(KeyFileError::Duplicate(0x3200_0001))
        );
    }

    #[test]
    fn key_file_errors_never_echo_a_key() {
        let almost = format!("{}0g", &KEY_HEX[..62]);
        let err = parse_key_file(&key_file(&format!(
            r#"{{"device_uid":"0x32000001","command_key":"{almost}"}}"#
        )))
        .unwrap_err()
        .to_string();
        assert!(!err.contains(&KEY_HEX[..16]), "{err}");
    }
}
