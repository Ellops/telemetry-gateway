# Telemetry Gateway — IoT Binary Ingest & Fleet Platform (`Loco.rs` + `Tokio`)

A high-integrity **IoT binary telemetry gateway and device fleet backend** built in **Rust** with **Loco.rs 1.4** (`Axum 0.8`, `SeaORM 2.0`, `SQLite`), **Tokio** async TCP framing (`tokio_util::codec::Framed`), and a custom **`TGW1` CRC-16/CCITT-FALSE** binary wire protocol.

Designed to ingest raw binary frames directly from microcontrollers (**ESP32**, **RP2040**, **STM32**) over TCP or HTTP, persist time-series sensor samples, evaluate per-device safety thresholds in background workers, and expose a JWT-authenticated REST API for fleet management and alert acknowledgement.

---

## Architecture

```mermaid
flowchart LR
    MCU["Embedded Nodes<br/>(ESP32 / RP2040 / STM32)"] -->|"TCP :9000 (TGW1 Binary + CRC-16)"| CODEC["FrameCodec<br/>(tokio_util::codec::Framed)"]
    MCU -->|"HTTP POST /api/ingest/frame"| HTTP["Axum REST API (:5150)"]
    CODEC -->|"Decode & Resync"| INGEST["handle_binary_frame()"]
    HTTP -->|"Decode Slice"| INGEST
    INGEST -->|"Binary ACK / NACK"| MCU
    INGEST -->|"Persist Reading & Contact"| DB[("SQLite / SeaORM 2.0")]
    INGEST -->|"AlertEvaluator::perform_later"| WORKER["AlertEvaluator Worker"]
    WORKER -->|"Evaluate Thresholds & Fault Flags"| DB
    CLIENT["Operator / Dashboard"] -->|"JWT Bearer Auth"| HTTP
    HTTP -->|"Devices, Stats, Alerts"| DB
```

---

## `TGW1` Binary Wire Protocol

All multi-byte fields are **big-endian (network byte order)**. `FrameCodec` automatically scans and resynchronizes past leading line noise onto the `0x54 0x47` (`"TG"`) magic header and handles fragmented TCP reads.

| Byte Offset | Size | Field | Type / Encoding | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0..2` | 2 | `magic` | `[u8; 2]` (`"TG"`) | Frame synchronization preamble (`0x54, 0x47`) |
| `2` | 1 | `version` | `u8` (`0x01`) | Protocol version (`PROTOCOL_VERSION = 1`) |
| `3` | 1 | `msg_type` | `u8` | `0x01` Telemetry, `0x02` Heartbeat, `0x03` ACK, `0x04` NACK, `0x05` TLV Telemetry, `0x06` Command, `0x07` OTA Offer, `0x08` OTA Chunk, `0x09` OTA Status |
| `4..8` | 4 | `device_uid` | `u32` | Unique 32-bit hardware identifier |
| `8..12` | 4 | `sequence` | `u32` | Increasing frame sequence number; repeated or older values are ACKed but not stored, and `1` on a new connection marks a device restart |
| `12..20` | 8 | `timestamp_ms` | `u64` | Device timestamp in milliseconds |
| `20` | 1 | `flags` | `u8` bitmask | `0x01` Low Battery, `0x02` Hardware Fault, `0x04` Calibrated |
| `21..23` | 2 | `payload_len` | `u16` | Payload byte length (`<= 1024`) |
| `23..23+N` | `N` | `payload` | bytes | Message payload (see below) |
| `23+N..25+N` | 2 | `crc16` | `u16` | **CRC-16/CCITT-FALSE** (`poly=0x1021`, `init=0xFFFF`) over bytes `2..23+N` |

### Payload Formats
- **Telemetry (`0x01`, 16 bytes):** `temperature_c` (`f32`), `current_a` (`f32`), `vibration_g` (`f32`), `battery_mv` (`u16`), `rssi_dbm` (`i16`)
- **Heartbeat (`0x02`, 4 bytes):** `uptime_secs` (`u32`)
- **ACK (`0x03`) / NACK (`0x04`, 5 bytes):** `acked_seq` (`u32`), `status` (`u8`: `0=Ok`, `1=BadCrc`, `2=UnknownDevice`, `3=Malformed`)

---

## REST API Endpoints

### Public & Binary Ingest
- `GET /api/ingest/protocol` — Returns the `TGW1` wire specification and a valid sample hex frame
- `POST /api/ingest/frame` — Accepts a raw binary `TGW1` frame (`application/octet-stream`), validates CRC-16, persists telemetry, triggers alert evaluation, and returns `202 Accepted` with the hex-encoded binary `ACK`

### Authentication (`Loco` JWT)
- `POST /api/auth/register` / `POST /api/auth/login` / `GET /api/auth/current`

### Fleet Management & Alerts (Requires `Authorization: Bearer <token>`)
- `GET /api/devices` — Paginated device list (`?page=1&page_size=20`)
- `POST /api/devices` — Register a device (`hardware_uid`, `name`, `firmware_version`, optional thresholds)
- `GET /api/devices/{pid}` — Device details, open alert count, and latest telemetry sample
- `PATCH /api/devices/{pid}/thresholds` — Update device name, firmware version, or alert thresholds
- `GET /api/devices/{pid}/telemetry` — Paginated reading history for a device
- `GET /api/devices/{pid}/stats` — Aggregated temperature, current, vibration, battery, and RSSI statistics
- `DELETE /api/devices/{pid}` — Cascade delete device, readings, alerts, and command key
- `POST /api/devices/{pid}/commands` — Send an HMAC-SHA256-signed command (`set_relay`, `set_pwm`, `set_setpoint`, `reboot`, `confirm_boot`) to the connected device, signed with that device's own key (see [Downlink Command Keys](#downlink-command-keys)); `409` if the device has no key or is offline
- `PUT /api/devices/{pid}/command-key` — Set or rotate the device's command key (`{"command_key": "<64 hex digits>"}`); `204`. Write-only: no endpoint returns a key, and the device detail shows only `command_key_set`
- `DELETE /api/devices/{pid}/command-key` — Revoke the device's command key; `204`
- `POST /api/devices/{pid}/ota` — Relay a signed OTA package (`tgw-ota-cli sign --out`, raw body, up to 4 MiB) to the connected device; `202` when the transfer starts, `409` if the device is offline
- `GET /api/devices/{pid}/ota` — The device's latest reported OTA status (version, state, error code, bytes received)
- `GET /api/alerts` — Paginated alert feed (`?open=true` for unacknowledged alerts)
- `POST /api/alerts/{id}/ack` — Acknowledge an alert

---

## Downlink Command Keys

Every node signs and checks commands with its **own random 32-byte key**, so a key read out of one board exposes that board, not the fleet. The provisioning tool generates the key, writes it to the node's `tgwcfg` flash record ([`telemetry-node-esp32`](https://github.com/Ellops/telemetry-node-esp32)), and gives the gateway the same key: one device at a time with `PUT /api/devices/{pid}/command-key`, or many at once with a key file:

```bash
cargo loco task keys:import file:keys.json
```
```json
{"format": "tgw-command-keys", "version": 1,
 "keys": [{"device_uid": "0x32000001", "command_key": "<64 hex digits>"}]}
```
The whole file is checked before anything is written. A malformed or weak key (all zeros, all `FF`, or the published development key), a duplicate, or a UID that isn't registered imports nothing. Delete the file once it's imported.

**Dev mode.** A device with no key of its own gets commands signed with the published development key only when `settings.dev_mode` is `true` (as in `config/development.yaml`, for Wokwi and bench boards). In `production.yaml` it is `false`, and commands to such a device are refused with `409`. The dispatch response says which key signed (`"signed_with": "device"` or `"development"`).

Keys are kept in their own `device_command_keys` table, apart from device rows, and never leave the gateway through the API or the logs. The gateway needs the key itself to sign, so it stores keys as plain hex. Treat the database file as a secret.

---

## Quickstart

### Run Tests & Checks
```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

### Start the Gateway (HTTP `:5150` + TCP Binary Listener `:9000`)
```bash
cargo loco start
```

### Run the Built-In Fleet Simulator Task
Registers 3 sample embedded nodes (`ESP32-Motor-01`, `RP2040-Oven-02`, `STM32-Pump-03`), encodes binary `TGW1` frames (including an over-temperature anomaly), feeds them through the ingest pipeline, and prints a telemetry + alert summary:
```bash
cargo loco task fleet:simulate
```

### Example `curl` Workflow
```bash
# 1. Inspect binary wire protocol specification & sample hex frame
curl -s http://localhost:5150/api/ingest/protocol

# 2. Register & log in to obtain a JWT
curl -s -X POST http://localhost:5150/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"name":"Ewerton","email":"ewerton@example.com","password":"strong-password"}'

TOKEN=$(curl -s -X POST http://localhost:5150/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"ewerton@example.com","password":"strong-password"}' | jq -r '.token')

# 3. Register an embedded node (hardware_uid = 0x32000001 = 838860801)
curl -s -X POST http://localhost:5150/api/devices \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"hardware_uid":838860801,"name":"ESP32-Motor-01","firmware_version":"1.2.0","max_temp_c":75.0}'

# 4. List devices & open alerts
curl -s http://localhost:5150/api/devices -H "Authorization: Bearer $TOKEN"
curl -s "http://localhost:5150/api/alerts?open=true" -H "Authorization: Bearer $TOKEN"
```

---

## License

Released under the [MIT License](LICENSE).
