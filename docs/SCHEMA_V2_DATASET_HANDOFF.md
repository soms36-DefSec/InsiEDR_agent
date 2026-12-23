# InsiEDR Windows Agent — Schema v2 (`RECORD_SCHEMA_VERSION = 2`) Dataset Hand-off Specification

**Agent Crate**: `insiedr-agent` (`Cargo.toml`: `version = "2.1.0"`, sourced dynamically via `env!("CARGO_PKG_VERSION")` / `insiedr-service.exe --version`)  
**Record Schema Version**: `RECORD_SCHEMA_VERSION = 2` (`src/protocol/payload.rs:11`)  
**Wire Protocol / Batch Envelope**: `PROTOCOL_VERSION = "2.0"`, `TELEMETRY_SCHEMA = "insiedr.agent.telemetry.v1"`, `TelemetryBatch.schema_version = 1`  
**Target Audience**: Dataset Engineering, ML Pipeline Maintainers, Detection Researchers  
**Companion Server Documentation**: `InsiEDR_Server/docs/DATASET_HANDOFF_V2.md` and `InsiEDR_Server/docs/FEATURE_DICTIONARY.md` (v2.0)

> **Non-Negotiable Append-Only Telemetry Invariant**: Payload field names in `RECORD_SCHEMA_VERSION = 2` are **append-only**. Existing fields are never renamed, removed, or reordered without bumping `RECORD_SCHEMA_VERSION`. Version strings in scripts and tests must never be hard-coded; always inspect `env!("CARGO_PKG_VERSION")` or `insiedr-service.exe --version`.

---

## 1. Scope & Version Split (`schema_version = 1` vs `record_schema_version = 2`)

Downstream dataset parsers frequently encounter two distinct version numbers in decrypted InsiEDR records. They describe **different layers** and must not be confused:

| Layer | Constant / Field | Value | Source | Meaning |
|---|---|---|---|---|
| Agent Binary | `agent_version` (`CARGO_PKG_VERSION`) | `"2.1.0"` | `Cargo.toml:9`, `src/protocol/payload.rs:94` | Compiled agent release version stamped dynamically via `env!("CARGO_PKG_VERSION")` (non-hardcoded invariant). |
| Transport Protocol | `PROTOCOL_VERSION` / `WireEnvelope.protocol_version` | `"2.0"` | `src/protocol/mod.rs:6`, `src/protocol/envelope.rs:8` | Outer encrypted transport wrapper (`aes-256-gcm` or `hpke`, `zstd` compression, `protobuf` or `json` inner format). |
| Internal Payload Schema | `TELEMETRY_SCHEMA` | `"insiedr.agent.telemetry.v1"` | `src/protocol/payload.rs:5` | Legacy payload envelope identifier (`TelemetryPayload`) and server internal batch projection identifier. |
| Wire Batch / Header | `TelemetryBatch.schema_version` / `EventHeader.schema_version` | `1` | `src/protocol/payload.rs:444`, `src/protocol/proto.rs:811,895` | **Wire envelope structure version** for `TelemetryBatch` and `TelemetryEventProto.header`. Remains `1` in v2.1.0. |
| **Per-Record Payload Schema** | **`RECORD_SCHEMA_VERSION` (`record_schema_version`)** | **`2`** | `src/protocol/payload.rs:11,95` | **Schema v2 data contract** stamped inside every `CollectorResult.metrics` (`payload`) JSON object. |

### 1.1 Outer Envelopes Summary
- **`WireEnvelope` / `WireEnvelopeProto`** (`src/protocol/envelope.rs:12-25`, `shared/proto/telemetry.proto:204-215`): `protocol_version` (`"2.0"`), `scheme` (`"aes-256-gcm"` | `"hpke"`), `key_id`, `payload_id` (UUID v4 `batch_id`), `created_at` (RFC 3339 millis UTC), `nonce`, `ciphertext` (AAD: `b"insiedr.agent.telemetry.v2"`), optional `encapped_key`, `compression` (`"zstd"` level 3), and `content_format` (`"protobuf"` default, or `"json"`).
- **`TelemetryBatch`** (`src/protocol/payload.rs:369-388`): `schema_version` (`1`), `batch_id`, `endpoint_id`, `agent_epoch` (UUID v4 persisted in SQLite `agent_meta`), optional `hostname`, optional `username`, `sequence_start`, `sequence_end`, `event_count`, `priority` (`"critical"` | `"normal"` | `"background"`), `events: Vec<TelemetryEvent>`, optional `heartbeat: PiggybackedHeartbeat`, optional `task_results: Vec<TaskResultPayload>`, and Protobuf-only `created_at_ns`.
- **`TelemetryEvent`** (`src/protocol/payload.rs:346-367`): `event_id` (UUID v4), `sequence` (`u64`), `event_time` (RFC 3339 millis UTC), `event_type` (canonical `CollectorId::as_str()`), `event_action` (`"unsupported"` | `"collected"` | `"failed"`), `priority`, `status` (`"success"` | `"unsupported"` | `"failed"` | `"critical"`), `user_name`, `process_name`, `quality` (`{ "exact": bool, "partial": bool, "elevated": bool, "heuristic": bool }`), `feature_quality` (`BTreeMap<String, String>`), `error` (`{ "type": String, "message": String }`), and `payload` (`serde_json::Value` containing the collector JSON metrics + stamped `record_*` fields).
- **`CollectorResult`** (`src/protocol/payload.rs:38-57`): Internal struct serialized as `collector` (`name`), `collected_at`, `hostname`, `status`, `success` (`true` for `"success"`/`"critical"`, `false` for `"unsupported"`/`"failed"`), `error`, `payload` (`metrics`), `quality`, `feature_quality`.

---

## 2. Record Context & Sequence Stamping (`stamp_record_context` & `stamp_record_sequence`)

Every Schema v2 payload object receives six provenance fields in two stages before wire transmission:

### 2.1 `CollectorResult::stamp_record_context(&mut self, username: &str, session_id: Option<u32>)`
Source: `src/protocol/payload.rs:87-97`
- **Callsites**:
  - `freeze_event_batches()` (`src/transport/sender.rs:490,498`) for immediate/event batches (`session_id` via `crate::core::session::get_active_interactive_session().map(|(id, _)| id)`; `username` via `get_active_console_username().unwrap_or(config.username)` in `insiedr-service.rs:556-557`).
  - `pack_sealed_windows_with_control()` (`src/transport/sender.rs:584,602`) for every sealed 180s `window-summary` `CollectorResult`.
- **`or_insert` Semantics**: Uses `fields.entry(key).or_insert(value)` when `self.metrics` is `Value::Object`. **Keys already populated by a collector are preserved and never overwritten.**
- **Stamped Fields**:
  - `` `record_username` `` (`String`): Active interactive username at batch freeze time (or `config.username` fallback).
  - `` `record_session_id` `` (`Option<u32>`): Active WTS interactive session ID (`u32`), or JSON `null` if no interactive session is active.
  - `` `agent_version` `` (`String`): Dynamic `env!("CARGO_PKG_VERSION")` (`"2.1.0"`).
  - `` `record_schema_version` `` (`u32`): `RECORD_SCHEMA_VERSION` (`2`).

### 2.2 `CollectorResult::stamp_record_sequence(metrics: &mut Value, seq: u64, agent_epoch: &str)`
Source: `src/protocol/payload.rs:101-106`
- **Callsites**:
  - `TelemetryBatch::from_collectors()` (`src/protocol/payload.rs:437`) for every event in every batch.
  - `build_legacy_wire()` (`src/transport/sender.rs:458`) when `use_batch_ingest == false` and JSON mode.
- **Unconditional `insert` Semantics**: Uses `fields.insert(...)`, unconditionally writing/overwriting the durable sequence markers when `metrics` is `Value::Object`.
- **Stamped Fields**:
  - `` `record_seq` `` (`u64`): Per-record durable monotonic sequence number within `record_agent_epoch`.
  - `` `record_agent_epoch` `` (`String`): UUID v4 persisted in SQLite `agent_meta` (`sqlite_spool.rs:424-437`); rotates if the spool DB is recreated or reset.

### 2.3 Strict-Mode Control-Only `sensor-health` Fallback Exception
Source: `src/transport/sender.rs:1198-1225`
- In `egress_profile = "strict"`, when no pending telemetry batch or sealed window exists but `pending_task_results` must be delivered alongside a heartbeat, the sender synthesizes a minimal control-exchange `sensor-health` `CollectorResult` containing only `` `spool_queue_depth` ``, `` `memory_status` ``, and `` `cpu_status` ``.
- **Critical Exception**: This synthetic control-exchange record **does NOT call `stamp_record_context()`**, so it **omits** `` `record_username` ``, `` `record_session_id` ``, `` `agent_version` ``, and `` `record_schema_version` ``. It **only** receives `` `record_seq` `` and `` `record_agent_epoch` `` inside `TelemetryBatch::from_collectors()`. Dataset consumers must treat `sensor-health` records carrying only those 5 keys as control-exchange heartbeats, not full collector health snapshots.

---

## 3. Critical Wire, Serialization, Normalization & Privacy Behaviors

### 3.1 `prune_null_fields()` Is Uncalled (Explicit JSON `null`s Transmitted)
- `CollectorResult::prune_null_fields(&mut self)` is defined at `src/protocol/payload.rs:70-82`, but **is never called anywhere in `src/` or `tests/`**.
- Consequently, unavailable or uninitialized fields (e.g., `` `record_session_id`: null ``, `` `logon_count`: null ``, `` `rx_bytes_delta`: null ``, `` `file_delete_count`: null ``, `` `session_duration_avg`: null ``, `` `etw_dns_events_seen_window`: null `` on first sample) are transmitted as **explicit JSON `null` values** on the wire (except where Protobuf scalar backfilling intervenes — see §3.4).

### 3.2 `event_view.rs` Chunking, Top-Level Stripping, and 180s `window-summary` Aggregation
Source: `src/bin/insiedr-service.rs:496-506`, `src/collectors/event_view.rs:14-227`
1. **Always Folded into `window-summary`**: Every collected `CollectorResult` is folded into `WindowReducerState::ingest_collector_result()` (`src/core/window.rs:412-1095`), producing one sealed `` `window-summary` `` record every `180` seconds (`WINDOW_DURATION_SECS = 180`).
2. **Individual Event Extraction (`event_view::event_results`)**:
   - Returns `[]` (emits no individual event rows) if `result.status == "unsupported"` **or** if `raw_events(id, &result.metrics)` is empty.
   - **Non-event collectors** (`` `usn-monitor` ``, `` `activity-monitor` ``, `` `clipboard-monitor` ``, `` `short-Term_EDR_Feature` ``, `` `sensor-health` ``, plus `` `email-monitor` `` without `mail_audit.jsonl`, `` `print-monitor` `` without `PrintService/Operational`, and quiet ticks of polling collectors) emit **0 individual event batches** and reach the server exclusively inside `` `window-summary` ``.
   - `` `keystroke-biometrics` `` is sent whole whenever keys were typed (`total_keys_sampled > 0`). `` `window-summary` `` keeps only its averages, so the timing pairs are in no other record.
   - **Chunking (`<= 200` events)**: Splits extracted `events` into chunks of `MAX_EVENTS_PER_RESULT = 200` (`event_view.rs:14,210`).
   - **Chunk `0` vs Chunk `> 0`**: On `index == 0` ONLY, top-level scalar/summary fields are preserved while stripping `BULK_KEYS` (`["events", "recent_events", "flow_events", "connections_sample", "recent_queries", "extension_events", "visit_events", "printer_inventory", "changes", "persistence_entries", "integrity_events", "alerts", "sample_threats", "processes", "lifecycle_details", "named_pipes_sample", "drivers_sample", "present_devices"]`) and top-level `"event_id"` (`event_view.rs:17-36,218`). On `index > 0`, top-level `metrics` contains **only** `"events"` (plus stamped `record_*` fields) so scalar counters are never double-counted.
   - **Per-Event Normalization** (`event_view.rs:166-198`): Every element inside `events[]` is normalized with `event_time` (RFC 3339 millis UTC from `["event_time", "timestamp", "first_seen_at", "observed_at"]`, else `collected_at`), `collected_at`, `event_id` (valid UUID `event_id`, else `alert_id`, else new UUID v4), and `event_action` (lowercased from `["action", "op", "outcome", "trigger_reason"]` if not already set).

### 3.3 `egress_profile = "strict"` vs `"default"`
Source: `deploy/InsiEDR-Package/agent_config.json:9-13`, `src/bin/insiedr-service.rs:499-506`, `src/core/config.rs`
- **`egress_profile = "strict"`**:
  - Default timers: `collection_interval_secs = 60`, `snapshot_interval_secs = 300`, `window_interval_secs = 180`, `heartbeat_interval_secs = 180`.
  - Non-critical individual `event_results` are suppressed (`insiedr-service.rs:500`). The agent sends **180-second `window-summary` batches** (carrying piggybacked heartbeat + all collector counters, deltas, latched peaks/flags, ending gauges, `source_health`, USB summary, and `evidence_refs`) plus **immediate `"critical"` events** (`ioa-alerts`, triggered `decoy-monitor`, `memory-scanner` threats, suspicious `lsass-monitor`/`wmi-activity`).
- **`egress_profile = "default"` (Package Default)**:
  - Transmits both the 180-second `window-summary` batches **and** per-poll `event_view::event_results` chunks for all collectors that have non-empty normalized `events`. Required during dataset campaigns if granular per-event streams (`processes`, `flow_events`, `recent_queries`, `visit_events`, `integrity_events`, `events[]`) are needed alongside `window-summary`.

### 3.4 `src/protocol/proto.rs` Protobuf Round-Trip Caveats
`SerializationFormat::Protobuf` is the default (`src/core/config.rs:476`). `json_to_event_payload()` (`proto.rs:202-545`) maps `event_type` to one of 8 `oneof payload` variants, and `event_payload_to_json()` (`proto.rs:547-800`) reconstructs JSON:

| `event_type` | Protobuf Variant | Critical Round-Trip Caveat |
|---|---|---|
| `"process-watcher"` \| `"process"` | `ProcessEvent` | When `"processes"` exists, `consumed = ["process_count"]`; `"processes"`, `"events"`, and `record_*` ride in `extra_json`. **Caveat:** If `process_count` is `0` or `null`, `event_payload_to_json` **omits** `process_count` (`proto.rs:595`). |
| `"network"` \| `"network-monitor"` | `NetworkEvent` | `connections_opened`, `connections_closed`, `rx_bytes_delta`, `tx_bytes_delta`, `ending_active_connections`, `listening_sockets_count` are typed `uint64`/`uint32`. **Null rule:** a counter that is `null` or missing (chunks after the first carry only `events`) also travels as `null` in `extra_json`, so it decodes as `null`. Records of older agents show `0` there. |
| `"dns-monitor"` \| `"dns"` | `DnsEvent` | `tunneling_detected` (`bool`) and `total_queries_captured` (`uint64`) are typed. Same null rule as `network`. |
| `"file-integrity-monitor"` \| `"file"` \| `"usn-monitor"` \| `"data-movement"` | `FileEvent` | When `"integrity_events"` or `"events"` exists, `consumed = &[]`; all keys ride in `extra_json` and promoted scalars are not re-emitted (`proto.rs:677`). |
| `"persistence-monitor"` \| `"registry"` | `RegistryEvent` | `entries_added`, `entries_removed`, `entries_modified`, `modifications_detected` are typed, with the same null rule as `network`; residual keys (`changes`, `events`, `record_*`) ride in `extra_json`. |
| `"keystroke-biometrics"` \| `"keystroke-collector"` \| `"keystroke"` | `KeystrokeDynamics` | Typed stats + `timings` (`repeated KeystrokePair`); residual keys (`sessions`, `active_user`, `dwell_sample_count`, `flight_sample_count`, `record_*`) ride in `extra_json`. Note: server `codec.py:216-224` backfills `0.0`/`[]` when policy-disabled omits them. |
| `"ioa-alerts"` \| `"alert"` | `AlertPayload` | Entire `payload` JSON travels verbatim in `context_json`; lossless JSON round-trip (`proto.rs:770-774`). |
| All other 16 `CollectorId`s (`logon`, `devices`, `http`, `activity-monitor`, `clipboard-monitor`, `named-pipe-monitor`, `driver-monitor`, `decoy-monitor`, `short-Term_EDR_Feature`, `email-monitor`, `lsass-monitor`, `wmi-activity`, `memory-scanner`, `sensor-health`, `window-summary`, `print-monitor`) | `GenericCollectorPayload` | `json_bytes: bytes` = exact `serde_json::to_vec(payload)`. **100% lossless JSON round-trip** (`proto.rs:542-544,797-799`), preserving `null`s and types verbatim. |

### 3.5 `WTSINFOW_LOGON_TIME_OFFSET = 200` (`src/core/session.rs` -> `src/collectors/logon.rs`)
- In `src/core/session.rs:94-128`, `query_session_logon_unix(session_id)` calls `WTSQuerySessionInformationW(0, session_id, 24 /* WTSSessionInfo -> WTSINFOW */, ...)`, checks `bytes_returned >= 208`, reads the little-endian `LARGE_INTEGER` (`FILETIME`, 100ns ticks since 1601-01-01) at **`WTSINFOW_LOGON_TIME_OFFSET = 200`**, and converts values `> UNIX_EPOCH_FILETIME` (`116_444_736_000_000_000`) to Unix seconds.
- `LogonCollector::collect_with_spool` (`src/collectors/logon.rs:412-448,523-531,593-594,813-814`) feeds `query_session_logon_unix(s.session_id)` into `SessionDurationTracker::update()`, keyed by `(session_id, username.to_ascii_lowercase())`:
  - `` `interactive_duration_seconds` `` (`i64`): Sum of `(now - start).max(0)` across all currently active interactive WTS sessions. Falls back to first-observed time `now` if Windows omits `LogonTime`. Emitted even when Security EventLog is unavailable.
  - `` `session_duration_avg` `` (`Option<f64>`): Mean `(now - start).max(0)` across sessions that **ended since the previous poll**; `null` when no session ended in the poll.

### 3.6 Privacy, Redaction & Secret-Hygiene Rules
- **Command-Line Redaction** (`redact_command_line`, `src/collectors/process_watcher.rs:342-434`): Enabled by default (`AgentConfig.redact_command_lines = true`, `config.rs:441`). Replaces URL `user:pass@`, `Bearer`/`Basic` tokens, secret flags (`--password`, `-password`, `--passwd`, `-passwd`, `-p`, `--token`, `-token`, `--secret`, `-secret`, `--api-key`, `--apikey`, `-apikey`, `--access-key`, `--connection-string`, `--auth`, `--bearer`), and `key=value` secret assignments (`password=`, `passwd=`, `pwd=`, `token=`, `access_token=`, `api_key=`, `apikey=`, `secret=`, `client_secret=`, `connectionstring=`) with `[REDACTED]`. Applied in `ProcessWatcherCollector` (`606,734,853`) and `AutonomousEngine::evaluate_process_start` (`evaluator.rs:93`).
- **URL Path Stripping** (`src/collectors/browser_history.rs:489-495`): `visit_events` emits only `destination_domain` (host), stripping URL paths and query strings.
- **Clipboard No-Content Policy** (`src/collectors/clipboard.rs`, `mod.rs:272`): Collects only sequence delta counts and `foreground_app`; clipboard contents are never read.
- **Config Secret Sealing** (`src/core/config.rs:159-176,594-625`): `aes_key_base64`, `agent_token`, and `enrollment_token` are DPAPI-sealed on disk (`dpapi:*`) and never emitted in telemetry.

---

## 4. Exhaustive Field Tables for All 25 `CollectorId` Variants

All 25 `CollectorId` variants from `src/collectors/mod.rs:104-160` are documented below using their **exact `CollectorId::as_str()` identifier**. Unless noted as the Strict-mode control-only `sensor-health` fallback (§2.3), every emitted record also carries the 6 stamped provenance keys: `` `record_username` `` (`String`), `` `record_session_id` `` (`Option<u32>`), `` `agent_version` `` (`String`), `` `record_schema_version` `` (`u32`), `` `record_seq` `` (`u64`), and `` `record_agent_epoch` `` (`String`).

---

### 4.1 `"logon"` (`CollectorId::Logon`)
- **Source**: `src/collectors/logon.rs:566-822` | **Tier / Mode**: `Routine` / `Replay` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: Extracts `` `recent_events` `` into `events`; strips `` `recent_events` `` from chunk 0. Returns `[]` if Security log is unavailable or no new events occurred (summary metrics still fold into `window-summary`).

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `logon_count` `` | `Option<f64>` | count | Successful EID `4624` count (`as f64`). `null` when `security_log_status == "unavailable"`. |
| `` `logoff_count` `` | `Option<f64>` | count | EID `4634 + 4647` count (`as f64`). `null` when unavailable. |
| `` `successful_logons` `` | `Option<u32>` | count | EID `4624` count. `null` when unavailable. |
| `` `failed_logons` `` | `Option<u32>` | count | EID `4625` count. `null` when unavailable. |
| `` `logon_by_type` `` | `BTreeMap<String, u32>` | count map | Keys: `interactive` (2), `network` (3), `batch` (4), `service` (5), `unlock` (7), `network_cleartext` (8), `new_credentials` (9), `rdp_remote_interactive` (10), `cached_interactive` (11), `other`, plus `failed_<label>`. **Omitted** when unavailable. |
| `` `unique_pc_count` `` | `f64` or `usize` | count | Distinct workstation/source IPs in `4624` (`f64`) when available; falls back to `active_wts.len()` (`usize`) when unavailable. |
| `` `daily_unique_pc_count` `` | `f64` | count | Same as `unique_pc_count`. **Omitted** when unavailable. |
| `` `after_hours_logon` `` | `Option<f64>` | count | EID `4624` outside `[07:00, 19:00)` local time. `null` when unavailable. |
| `` `daily_after_hours_logon_ratio` `` | `f64` | ratio `[0,1]` | `after_hours_logon / successful_logons` (3 decimals). **Omitted** when unavailable. |
| `` `after_hours_logon_ratio` `` | `f64` | ratio `[0,1]` | Alias of `daily_after_hours_logon_ratio`. **Omitted** when unavailable. |
| `` `first_logon_time` `` | `Option<u32>` | hour `0..23` | Minimum local hour of `4624` in batch; `null` if none; **omitted** when unavailable. |
| `` `last_logoff_time` `` | `Option<u32>` | hour `0..23` | Maximum local hour of `4634`/`4647` in batch; `null` if none; **omitted** when unavailable. |
| `` `weekend_logon` `` | `Option<f64>` | count | `4624` events on Sat/Sun local time. `null` when unavailable. |
| `` `weekend_activity` `` | `f64` | count | Alias of `weekend_logon`. **Omitted** when unavailable. |
| `` `daily_pc_access_entropy` `` | `f64` | bits | `log2(unique_pc_count)` if `> 1`, else `0.0` (3 decimals). **Omitted** when unavailable. |
| `` `pc_access_entropy` `` | `f64` | bits | Alias of `daily_pc_access_entropy`. **Omitted** when unavailable. |
| `` `logon_entropy` `` | `f64` | bits | Alias of `daily_pc_access_entropy`. **Omitted** when unavailable. |
| `` `rdp_reconnects` `` | `u32` | count | EID `4778` count. **Omitted** when unavailable. |
| `` `rdp_disconnects` `` | `u32` | count | EID `4779` count. **Omitted** when unavailable. |
| `` `concurrent_sessions` `` | `usize` | count | Active non-Session-0 WTS sessions (`active_wts.len()`). Always present. |
| `` `session_starts` `` | `u64` | count | `wts_starts + rdp_reconnects` (`0` on first WTS baseline poll + `rdp_reconnects`). Always present. |
| `` `session_ends` `` | `u64` | count | `wts_ends + rdp_disconnects`. Always present. |
| `` `active_sessions` `` | `Vec<Object>` | list | `{ "session_id": u32, "username": String, "session_type": "console"\|"rdp"\|"service"\|"unknown" }`. Always present. |
| `` `security_log_status` `` | `String` | enum | `"available"` or `"unavailable"`. |
| `` `security_log_error` `` | `Option<String>` | text | Present only on `"unavailable"` path. |
| `` `sessions_status` `` | `String` | enum | Always `"available"`. |
| `` `security_log_gap_detected` `` | `bool` | flag | True if Security EventLog was cleared/reset/wrapped. **Omitted** when unavailable. |
| `` `security_log_gap_reason` `` | `Option<String>` | text | Gap reason string or `null`. **Omitted** when unavailable. |
| `` `security_log_cursor` `` | `Option<u32>` | record # | Latest Security EventLog `RecordNumber` or `null`. **Omitted** when unavailable. |
| `` `recent_events` `` | `Vec<Object>` | events | Stripped by `event_view` into `events`. Fields: `event_id`, `event_time`, `action` (`logon_success`, `logon_failure`, `logoff`, `rdp_reconnect`, `credential_validation_failure`, `account_lockout`, `system_startup`, `system_shutdown`, `event_log_service_shutdown`, `audit_log_cleared`, `rdp_disconnect`), `win_event_id`, `record_number`, plus optional `logon_type`, `user_name`, `workstation`, `source_ip`, `src_ip`, `failure_status`. Windows records no address or workstation for a logoff (`4634`, `4647`), no logon type for `4647`, and no user for `4608` and `1100`. |
| `` `failed_credential_validations` `` | `Option<u32>` | count | EID `4776` with non-zero status. `null` when unavailable. |
| `` `account_lockouts` `` | `Option<u32>` | count | EID `4740` count. `null` when unavailable. |
| `` `failed_logon_unique_users` `` | `Option<usize>` | count | Distinct lowercased usernames in `4625` & failed `4776`. `null` when unavailable. |
| `` `failed_auth_total` `` | `Option<u32>` | count | `failed_logons + failed_credential_validations`. `null` when unavailable. |
| `` `event_count` `` | `Option<usize>` | count | `sec.events.len()`. `null` when unavailable. |
| `` `etw_lifecycle_events_started_count` `` | `Option<u32>` | count | EID `4608` (system startup) count. `null` when unavailable. |
| `` `etw_lifecycle_events_stopped_count` `` | `Option<u32>` | count | EID `4609 + 1100 + 1102` count. `null` when unavailable. |
| `` `interactive_duration_seconds` `` | `i64` | seconds | Summed elapsed duration of active interactive WTS sessions (`WTSINFOW_LOGON_TIME_OFFSET = 200`). Always present. |
| `` `session_duration_avg` `` | `Option<f64>` | seconds | Mean duration of sessions that ended since previous poll; `null` if none ended. Always present. |

---

### 4.2 `"network"` (`CollectorId::Network`)
- **Source**: `src/collectors/network.rs:88-328` | **Tier / Mode**: `Routine` / `Poll` | **Proto**: `NetworkEvent`
- **`event_view` behavior**: Extracts `` `flow_events` ``, filters out loopback `remote_addr`, adds `local_ip`, `remote_ip`, `dest_port` (`u16`), strips `` `flow_events` `` and `` `connections_sample` ``.
- **Errors**: When `GetIfTable2` fails, all byte fields are `null`. When `GetExtendedTcpTable` fails, the record holds only the byte fields and `tcp_available: false`. When both fail, `status = "failed"`, `metrics` holds only `etw_network_events_count`, `feature_quality = {"sampled_ipv4_tcp_count": "unavailable", "interface_bytes": "unavailable"}`.

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `active_connections_count` `` | `usize` | count | Total sampled TCP rows (incl. LISTEN). |
| `` `ending_active_connections` `` | `usize` | count | Non-LISTEN TCP flows at poll end, without the closed ones that Windows still lists under PID 0 (`TIME_WAIT`). |
| `` `listening_sockets_count` `` | `usize` | count | TCP rows with `state == 2` (`MIB_TCP_STATE_LISTEN`). |
| `` `connections_opened` `` | `u64` | count | New flows since previous poll (`0` on first baseline poll). With `flow_lifecycle_covered = "etw_plus_poll_reconciled"` it includes every connection the kernel reported, also those too short for a poll, so it is higher than in `"poll_diff"` records. |
| `` `connections_closed` `` | `u64` | count | Closed flows since previous poll (`0` on first baseline poll). |
| `` `external_connection_count` `` | `usize` | count | Rows with non-loopback/non-private/non-link-local/non-multicast/non-unspecified remote IP. |
| `` `unique_remote_ip_count` `` | `usize` | count | Distinct non-unspecified remote IPs. |
| `` `sampled_ipv4_tcp_count` `` | `usize` | count | IPv4 rows captured (capped at `2000`). |
| `` `sampled_ipv6_tcp_count` `` | `usize` | count | IPv6 rows captured (capped at `2000`). |
| `` `total_table_rows` `` | `usize` | count | Total IPv4 + IPv6 TCP rows before cap. |
| `` `rx_bytes_delta` `` | `Option<u64>` | bytes | Physical non-loopback RX delta (`0` on baseline/adapter reset; `null` if `GetIfTable2` fails). |
| `` `tx_bytes_delta` `` | `Option<u64>` | bytes | Physical non-loopback TX delta (`0` on baseline/reset; `null` if `GetIfTable2` fails). |
| `` `bytes_received` `` | `Option<u64>` | bytes | Duplicate of `rx_bytes_delta` (stays `null` in `extra_json` on failure). |
| `` `bytes_sent` `` | `Option<u64>` | bytes | Duplicate of `tx_bytes_delta` (stays `null` in `extra_json` on failure). |
| `` `bytes_delta_total` `` | `Option<u64>` | bytes | `rx_bytes_delta + tx_bytes_delta` (`null` if `GetIfTable2` fails). |
| `` `truncated` `` | `bool` | flag | True if IPv4 or IPv6 table exceeded `2000` rows. |
| `` `measurement_scope` `` | `String` | constant | `"sampled_ipv4_ipv6_flow_diff_and_if_deltas"`. |
| `` `ipv6_covered` `` | `bool` | flag | `true` if the IPv6 table could be read. |
| `` `beaconing_indicator` `` | `bool` | flag | One process opened at least 4 connections to the same external address and port at even intervals (variation below 0.2), none more than 15 minutes apart. A connection that only stays open does not count. |
| `` `flow_lifecycle_covered` `` | `String` | label | `"etw_plus_poll_reconciled"` while the kernel reports connections (`Microsoft-Windows-Kernel-Network`), otherwise `"poll_diff"`. |
| `` `interface_bytes_covered` `` | `bool` | flag | `true` if `GetIfTable2` succeeded, else `false`. |
| `` `flow_events` `` | `Vec<Object>` | events | Up to 10,000 per poll; stripped by `event_view`. Fields: `event_id`, `event_time` (exact, only for connections the kernel reported), `action` (`"connection_opened"`\|`"connection_closed"`), `family` (`"ipv4"`\|`"ipv6"`), `local_addr`, `remote_addr`, `pid`, `process_name`, `process_guid`, `user_name`, `session_id`, `observed_at` (plus `local_ip`, `remote_ip`, `dest_port` after `event_view`). `pid` and the process fields are `null` for a connection that only a poll saw after it had closed, because Windows no longer names its process then. |
| `` `connections_sample` `` | `Vec<Object>` | inventory | Up to 2000 rows; stripped by `event_view`. Fields: `family`, `local_addr`, `remote_addr`, `pid`, `process_name`, `state` (`u32`). |

---

### 4.3 `"devices"` (`CollectorId::Devices`)
- **Source**: `src/collectors/usb_devices.rs:161-220,1351-1420` | **Tier / Mode**: `Inventory` / `Subscription` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: Extracts `` `events` ``; strips `` `events` `` and `` `present_devices` ``.

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `usb_devices_count` `` | `usize` | count | Currently connected physical USB storage devices (`present.len()`). |
| `` `distinct_usb_devices` `` | `usize` | count | Same as `present.len()`. |
| `` `usb_connect_count` `` | `f64` | count | `Arrival` count in `events` (excludes `StartupPresent` and `VolumeMount`). |
| `` `usb_disconnect_count` `` | `f64` | count | `Removal` count in `events`. |
| `` `ending_connected` `` | `Option<usize>` | count | `present.len()` if `healthy == true`; `null` when PnP/IOCTL failed (`healthy == false`). |
| `` `ending_state_known` `` | `bool` | flag | `healthy` (`true` unless source marked unavailable). |
| `` `after_hours_usb_usage` `` | `f64` | count | `Arrival`/`VolumeMount` events outside `[07:00, 19:00)` local time. |
| `` `daily_device_connect_count` `` | `f64` | count | `arrivals as f64`. |
| `` `daily_device_usage_flag` `` | `f64` | `0.0`\|`1.0` | `1.0` if `!present.is_empty() \|\| arrivals > 0`, else `0.0`. |
| `` `first_usb_usage_time` `` | `Option<u32>` | hour `0..23` | Earliest local hour of `Arrival`/`VolumeMount` in batch; `null` if none. |
| `` `usb_device_names` `` | `Vec<String>` | IDs | List of `physical_device_id` strings (`USB:VID_...&PID_...:SERIAL`) for currently connected devices. |
| `` `present_devices` `` | `Vec<PhysicalUsbDevice>` | inventory | Stripped by `event_view`. Fields: `physical_device_id`, `device_number`, `vid`, `pid`, `serial_number`, `vendor`, `product`, `pnp_instance_id`, `volumes` (`Vec<VolumeBinding>`), `trust` (`"approved"`\|`"unapproved"`\|`"unknown"`), `approved`, `present`, `mount_generation`, `correlation_id`, `first_seen_at`, `last_seen_at`. |
| `` `events` `` | `Vec<UsbPnpEvent>` | events | Stripped by `event_view`. Fields: `event_id`, `event_time`, `action` (`"startup_present"`\|`"arrival"`\|`"volume_mount"`\|`"removal"`\|`"source_unavailable"`), `physical_device_id`, `vid`, `pid`, `serial_number`, `vendor`, `product`, `volumes`, `filesystems`, `mount_generation`, `approved`, `trust_state`, `correlation_id`, `reason`. |
| `` `transitions_count` `` | `usize` | count | `arrivals + removals`. |
| `` `unauthorized_usb_detected` `` | `bool` | flag | True if any present device or non-unavailable event has `!approved`. |
| `` `usbstor_registry_count` `` | `Option<usize>` | count | Count of `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` subkeys when `inventory == true`; `null` on event-only ticks. |
| `` `coverage_error` `` | `Option<String>` | text | Last PnP/IOCTL error message, or `null`. |

---

### 4.4 `"http"` (`CollectorId::Http`)
- **Source**: `src/collectors/browser_history.rs:15-28,191-221,489-603` | **Tier / Mode**: `Inventory` / `Poll` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: Extracts `` `extension_events` `` + `` `visit_events` `` into `events`; strips both from top-level.

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `http_count` `` | `f64` | count | Newly visited URLs across scanned Chromium/Firefox DBs since cursor. |
| `` `daily_http_request_count` `` | `f64` | count | Alias of `http_count`. |
| `` `http_request_count` `` | `f64` | count | Alias of `http_count`. |
| `` `unique_url_count` `` | `f64` | count | Distinct URLs in batch. |
| `` `suspicious_url_count` `` | `f64` | count | Domains ending in `.ru`, `.cn`, `.tk`, `.xyz`, `.top`, `.pw`. |
| `` `file_sharing_site_visits` `` | `f64` | count | Domains containing `drive.google`, `onedrive`, `dropbox`, `mega.nz`, `wetransfer`, `box.com`. |
| `` `file_sharing_visit_count` `` | `f64` | count | Alias of `file_sharing_site_visits`. |
| `` `job_search_site_visits` `` | `f64` | count | Domains containing `linkedin`, `indeed`, `glassdoor`, `monster`, `naukri`, `jobsite`. |
| `` `corporate_domain_visits` `` | `f64` | count | Visits classified `"corporate"` via `config.corporate_domains`. |
| `` `http_after_hours` `` | `Option<f64>` | count | Visits outside `[07:00, 19:00)` local time if `profiles_scanned > 0`, else `null`. |
| `` `daily_unique_domain_count` `` | `f64` | count | Distinct domains in batch. |
| `` `unique_domain_count` `` | `f64` | count | Alias of `daily_unique_domain_count`. |
| `` `daily_new_domain_count` `` | `Option<f64>` | count | Domains not previously seen since agent start (`null` if `profiles_scanned == 0`). |
| `` `new_domain_count` `` | `Option<f64>` | count | Alias of `daily_new_domain_count`. |
| `` `daily_domain_access_entropy` `` | `f64` | bits | Shannon entropy of domain frequencies (3 decimals). |
| `` `domain_access_entropy` `` | `f64` | bits | Alias of `daily_domain_access_entropy`. |
| `` `daily_external_domain_ratio` `` | `f64` | ratio `[0,1]` | Non-local (`127.`, `192.168.`, `10.`, `localhost`) fraction (3 decimals). |
| `` `external_domain_ratio` `` | `f64` | ratio `[0,1]` | Alias of `daily_external_domain_ratio`. |
| `` `url_access_count` `` | `usize` | count | `all_urls.len()`. |
| `` `profiles_scanned` `` | `usize` | count | Browser SQLite DBs successfully opened/queried. |
| `` `domain_entropy` `` | `f64` | bits | Alias of `daily_domain_access_entropy`. |
| `` `watchlisted_domain_hits` `` | `usize` | count | Same as `suspicious_url_count` (`usize`). |
| `` `external_url_ratio` `` | `f64` | ratio `[0,1]` | Alias of `daily_external_domain_ratio`. |
| `` `browser_db_found` `` | `bool` | flag | `profiles_scanned > 0`. |
| `` `visit_events` `` | `Vec<Object>` | events | Up to 500 `file_sharing` / `suspicious_domain` visits; stripped by `event_view`. Fields: `event_id`, `event_time`, `action` (`"web_visit"`), `destination_domain` (**host only, URL path/query stripped**), `category`, `browser` (`"chromium"`\|`"firefox"`), `user_name`. |
| `` `browser_extension_status` `` | `String` | enum | `"available"` (extension seen within 300s or pending) or `"unavailable"`. |
| `` `browser_upload_attempts` `` | `Option<usize>` | count | Extension `upload_attempt` events (`null` if extension unavailable). |
| `` `cloud_storage_uploads` `` | `Option<usize>` | count | Extension `confirmed_upload` events (`null` if extension unavailable). |
| `` `browser_paste_events` `` | `Option<usize>` | count | Extension `paste` events (`null` if extension unavailable). |
| `` `extension_events` `` | `Vec<BrowserExtensionEvent>` | events | Stripped by `event_view`. Fields: `event_id`, `timestamp`, `session_id`, `user_name`, `browser`, `action` (`"upload_attempt"`\|`"confirmed_upload"`\|`"paste"`), `destination_domain`, `account_tenant`, `tenant_class` (`"corporate"`\|`"personal"`\|`"unknown"`), `file_name`, `size_bytes`, `outcome`. |

---

### 4.5 `"keystroke-biometrics"` (`CollectorId::KeystrokeCollector`, named `"keystroke-collector"` before 19 December 2026)
- **Source**: `src/collectors/keystroke_biometrics.rs:305-432` | **Tier / Mode**: `Routine` / `Subscription` | **Proto**: `KeystrokeDynamics`
- **`event_view` behavior**: Sent whole, without an `"events"` array, when `total_keys_sampled > 0`; its averages also fold into `window-summary`. Emits `[]` when nobody typed and when `keystroke_biometrics_enabled == false` (`status == "unsupported"`; the default is `true`).
- **Policy-disabled payload (`status = "unsupported"`, `feature_quality = {"keystroke_timings": "policy_disabled"}`)**: `` `coverage_status` `` (`"policy_disabled"`), `` `policy_enabled` `` (`false`), `` `reason` `` (`String`). *(Note: server Protobuf decoder backfills scalar `0.0` / `0` / `[]` for `KeystrokeDynamics` fields if transmitted via Protobuf.)*

| JSON Key (enabled path) | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `session_id` `` | `u32` | WTS ID | Present when `>= 1` session partition had data; **omitted** in empty fallback. |
| `` `active_user` `` | `String` | username | Console/primary partition user, or `get_active_console_username()` (`"SYSTEM"` fallback). |
| `` `keystroke_timings` `` | `Vec<[f64; 2]>` | `[dwell_ms, flight_ms]` | Up to 2000 pairs rounded to 0.01 ms (`1..=500` ms dwell, `0..=2000` ms flight); `[]` if idle. |
| `` `mean_dwell_time_ms` `` | `Option<f64>` | ms | Mean dwell time (`null` without samples, 2 decimals). |
| `` `std_dwell_time_ms` `` | `Option<f64>` | ms | Population std dev of dwell (`null` if `< 2` samples). |
| `` `mean_flight_time_ms` `` | `Option<f64>` | ms | Mean flight time (`null` without samples). |
| `` `std_flight_time_ms` `` | `Option<f64>` | ms | Population std dev of flight (`null` if `< 2` samples). |
| `` `typing_speed_cpm` `` | `Option<f64>` | chars/min | `60_000.0 / (mean_dwell_time_ms + mean_flight_time_ms)` (`null` without samples, 1 decimal). |
| `` `backspace_ratio` `` | `Option<f64>` | ratio `[0,1]` | `backspace_count / total_keys_sampled` (`null` if `0` keys, 3 decimals). |
| `` `backspace_count` `` | `u32` | count | `VK_BACK` count in interval. |
| `` `total_keys_sampled` `` | `u32` | count | Total keydowns sampled in interval. |
| `` `dwell_sample_count` `` | `usize` | count | `completed_pairs.len()`. |
| `` `flight_sample_count` `` | `usize` | count | `completed_pairs.len()`. |
| `` `sessions` `` | `Vec<Object>` | per-session | Array of objects with the 13 fields above per `(session_id, active_user)` partition. |

---

### 4.6 `"activity-monitor"` (`CollectorId::ActivityMonitor`)
- **Source**: `src/collectors/activity.rs:35-141` | **Tier / Mode**: `Routine` / `Subscription` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: No `"events"` array; returns `[]` (folds into `window-summary`).
- **3 Runtime Branches**:
  1. **Session 0 without active broker**: `status = "unsupported"`, `feature_quality = {"is_user_active": "unavailable", "user_idle_seconds": "unavailable"}`. Keys: `` `coverage_status` `` (`"unavailable"`), `` `session_context` `` (`"session_0_no_active_broker"`), `` `reason` `` (`String`).
  2. **Session 0 with active broker(s)** (`insiedr-broker.exe`):
     - `` `user_idle_seconds` `` (`f64`, min idle across active broker sessions), `` `is_user_active` `` (`bool`), `` `active_seconds_delta` `` (`f64`), `` `idle_seconds_delta` `` (`f64`), `` `active_broker_sessions` `` (`usize`), `` `sessions` `` (`Vec<Object>`: `session_id`, `username`, `session_type`, `is_user_active`, `user_idle_seconds`, `active_seconds_delta`, `idle_seconds_delta`), `` `activity_intervals` `` (`Vec<{start_ms: i64, end_ms: i64, active: bool}>`), `` `session_context` `` (`"multi_session_broker"`).
  3. **Interactive session**:
     - Success: `` `user_idle_seconds` `` (`f64`, 2 decimals), `` `is_user_active` `` (`bool`, **`idle_seconds < 300.0`**), `` `last_input_tick` `` (`u32`), `` `session_context` `` (`"interactive"`).
     - `GetLastInputInfo` failure: `status = "failed"`, `error.type = "Win32Error"`, `metrics = {}`.

---

### 4.7 `"clipboard-monitor"` (`CollectorId::ClipboardMonitor`)
- **Source**: `src/collectors/clipboard.rs:49-139` | **Tier / Mode**: `Routine` / `Subscription` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: No `"events"` array; returns `[]` (folds into `window-summary`). No clipboard text/content is ever read.
- **3 Runtime Branches**:
  1. **Session 0 without active broker**: `status = "unsupported"`, `feature_quality = {"clipboard_changes": "unavailable"}`. Keys: `` `coverage_status` `` (`"unavailable"`), `` `session_context` `` (`"session_0_no_active_broker"`), `` `reason` `` (`String`).
  2. **Session 0 with active broker(s)** (`feature_quality = {"clipboard_changes": "observed_broker_sequence_delta"}`): `` `clipboard_changes` `` (`u64`), `` `includes_clear_events` `` (`true`), `` `session_context` `` (`"multi_session_broker"`), `` `active_broker_sessions` `` (`usize`), `` `sessions` `` (`Vec<{session_id, username, session_type, clipboard_changes, foreground_app: Option<String>}>`), `` `monitor_active` `` (`true`).
  3. **Interactive session** (`feature_quality = {"clipboard_changes": "observed_sequence_delta"}`): `` `clipboard_sequence` `` (`u32`), `` `clipboard_changes` `` (`u32`, `0` on first sample), `` `includes_clear_events` `` (`true`), `` `session_context` `` (`"interactive"`), `` `monitor_active` `` (`true`).

---

### 4.8 `"named-pipe-monitor"` (`CollectorId::NamedPipeMonitor`)
- **Source**: `src/collectors/named_pipe.rs:80-167` | **Tier / Mode**: `Routine` / `Poll` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: Extracts `` `events` `` filtered to `suspicious == true`; strips `` `events` `` and `` `named_pipes_sample` ``.
- **Error path** (`Win32NamedPipeEnumError`): `status = "failed"`, `feature_quality = {"named_pipes": "unavailable"}`, `` `availability_status` ``: `"unavailable"`, `` `coverage_status` ``: `"unavailable"`, `` `pipe_count` ``: `null`, `` `pipes_opened` ``: `null`, `` `pipes_closed` ``: `null`, `` `events` ``: `[]`.

| JSON Key (success path) | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `availability_status` `` | `String` | enum | `"available"`. |
| `` `pipe_count` `` | `usize` | count | Active named pipes (`pipes.len()`). |
| `` `pipes_opened` `` | `usize` | count | Pipes opened since previous poll (`0` on first baseline poll). |
| `` `pipes_closed` `` | `usize` | count | Pipes closed since previous poll (`0` on first baseline poll). |
| `` `suspicious_pipes_count` `` | `usize` | count | Pipes matching `msagent_*`, `postex_*`, `status_*`, `*cobalt*`, `*meterpreter*`. |
| `` `events` `` | `Vec<Object>` | events | Up to 100 open/close events; `event_view` keeps only `suspicious == true`. Fields: `event_id`, `action` (`"pipe_opened"`\|`"pipe_closed"`), `pipe_name`, `suspicious` (`bool`, omitted on `pipe_closed`), `observed_at`. |
| `` `named_pipes_sample` `` | `Vec<String>` | names | First 50 pipe names; stripped by `event_view`. |

---

### 4.9 `"driver-monitor"` (`CollectorId::DriverMonitor`)
- **Source**: `src/collectors/driver_monitor.rs:65-125` | **Tier / Mode**: `Routine` / `Poll` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: Extracts `` `events` ``; strips `` `events` `` and `` `drivers_sample` ``.
- **Error path**: When `drivers.is_empty()`, returns `status = "failed"`, `error.type = "DriverEnumerationFailed"`, `metrics = {}`.

| JSON Key (success path) | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `driver_count` `` | `usize` | count | Loaded kernel driver count (up to 1024). |
| `` `running_drivers` `` | `usize` | count | Alias of `driver_count`. |
| `` `drivers_loaded` `` | `usize` | count | Newly loaded drivers since previous poll (`0` on first poll). |
| `` `drivers_unloaded` `` | `usize` | count | Unloaded drivers since previous poll (`0` on first poll). |
| `` `events` `` | `Vec<Object>` | events | Up to 100 load/unload events; stripped by `event_view`. Fields: `event_id`, `action` (`"driver_loaded"`\|`"driver_unloaded"`), `driver_name`, `observed_at`. |
| `` `drivers_sample` `` | `Vec<String>` | names | First 50 driver base names; stripped by `event_view`. |

---

### 4.10 `"persistence-monitor"` (`CollectorId::PersistenceMonitor`)
- **Source**: `src/collectors/persistence.rs:231-420` | **Tier / Mode**: `Inventory` / `Poll` | **Proto**: `RegistryEvent`
- **`event_view` behavior**: Extracts `` `changes` `` into `events`; strips `` `changes` `` and `` `persistence_entries` ``.

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `total_monitored_keys` `` | `usize` | count | Monitored HKLM/HKU Run/RunOnce/Winlogon + auto-start Services + Scheduled Tasks (excl. `hive:` markers). |
| `` `entry_count` `` | `usize` | count | Alias of `total_monitored_keys`. |
| `` `entries_count` `` | `usize` | count | Alias of `total_monitored_keys`. |
| `` `entries_added` `` | `usize` | count | New entries since previous scan (`0` on first scan, `null` if a scan was incomplete: see `scan_errors`, `scan_truncated`). |
| `` `entries_removed` `` | `usize` | count | Removed entries since previous scan (`0` on first scan, `null` if incomplete). |
| `` `entries_modified` `` | `usize` | count | Modified entries since previous scan (`0` on first scan, `null` if incomplete). |
| `` `modifications_detected` `` | `bool` | flag | `(added + removed + modified) > 0`, `null` if incomplete. |
| `` `changes` `` | `Vec<Object>` | events | Up to 100 items; stripped by `event_view` into `events`. Fields: `event_id`, `action` (`"added"`\|`"modified"`\|`"removed"`), `target`, `value` (omitted on `removed`), `old_value` (only on `modified`), `event_time`, `observed_at`. |
| `` `persistence_entries` `` | `Vec<Object>` | inventory | Capped at 400; stripped by `event_view`. Fields: `kind` (`"registry"`\|`"service"`), `path`, `name`, `command`. |

---

### 4.11 `"decoy-monitor"` (`CollectorId::DecoyMonitor`)
- **Source**: `src/collectors/decoy.rs:67-202` | **Tier / Mode**: `Routine` / `Poll` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: Emits the `metrics` object as a single event ONLY if `threat_triggered == true` AND `occurrence_count <= 1`. Status is `"critical"` when `threat_triggered == true`, else `"success"`.

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `event_id` `` | `Option<String>` | UUID | New UUID v4 when `threat_triggered == true`, else `null`. |
| `` `event_time` `` | `Option<String>` | RFC3339 millis | Decoy file mtime (or `now`) when triggered, else `null`. |
| `` `monitored_decoys` `` | `Vec<String>` | paths | Planted decoy file paths (default `["C:\\Users\\Public\\Admin_Passwords.xlsx"]`). |
| `` `threat_triggered` `` | `bool` | flag | True on post-baseline delete, oversize (`> 64 KiB`), content mismatch, lock, metadata error, or creation failure. |
| `` `decoy_access_count` `` | `u8` | count | `1` if `threat_triggered`, else `0`. |
| `` `trigger_reason` `` | `String` | enum | `"intact"`, `"deleted_tamper"`, `"oversized_tamper"`, `"content_modified"`, `"exclusive_lock_tamper"`, `"metadata_inaccessible"`, `"creation_blocked_or_missing"`. |
| `` `events_recorded` `` | `u8` | count | `1` if `threat_triggered`, else `0`. |
| `` `occurrence_count` `` | `u64` | count | Consecutive polls active incident stayed open (`0` when `"none"`). |
| `` `first_seen_at` `` | `Option<String>` | RFC3339 millis | First trigger timestamp (`null` when `"none"`). |
| `` `last_seen_at` `` | `Option<String>` | RFC3339 millis | Latest trigger timestamp (`null` when `"none"`). |
| `` `incident_id` `` | `Option<String>` | ID | `"decoy-<uuid>"` while `"open"` or on `"resolved"` transition; `null` when `"none"`. |
| `` `incident_state` `` | `String` | enum | `"open"`, `"resolved"`, `"none"`, or `"unknown"`. |
| `` `severity` `` | `u8` | score `0..100` | `90` if `threat_triggered`, else `0`. |
| `` `affected_object` `` | `String` | path | Decoy file path. |
| `` `current_size` `` | `u64` | bytes | Decoy file size in bytes (`0` if missing/inaccessible). |

---

### 4.12 `"usn-monitor"` (`CollectorId::UsnMonitor`)
- **Source**: `src/collectors/usn.rs:426-620` | **Tier / Mode**: `Routine` / `Replay` | **Proto**: `FileEvent`
- **`event_view` behavior**: No `"events"` array; returns `[]`. Folds into `window-summary` (`counters`, `latched_peaks`, `latched_flags`, `gap_reasons`).

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `usn_records_captured` `` | `u64` | count | Total USN v2/v3 records parsed across readable fixed NTFS volumes. |
| `` `daily_file_deletes_utc` `` | `BTreeMap<String, u64>` | count by `YYYY-MM-DD` | File delete counts (`USN_REASON_FILE_DELETE`) on gap-free volumes, binned by record UTC date. |
| `` `file_delete_count` `` | `Option<u64>` | count | Sum of `daily_file_deletes_utc`; **`null` ONLY when `volumes_read == 0`** (`usn.rs:590-594`), `0`+ otherwise. |
| `` `volumes` `` | `BTreeMap<String, Object>` | map by drive (`"C:"`) | Per-volume object: `volume`, `journal_id` (`u64`), `next_usn` (`i64`), `records_captured` (`u64`), `daily_file_deletes_utc` (`BTreeMap`), `recent_file_events_count` (`usize`), `journal_gap_detected` (`bool`), `gap_interval` (`Option<{started_at, ended_at, reason}>`). |
| `` `journal_gap_detected` `` | `bool` | flag | True if any volume had a cursor/journal reset, missing baseline, or read/SQLite error. |
| `` `partial_interval_file_deletes` `` | `u64` | count | File deletes from volumes where `volume_gap == true` (kept separate from `file_delete_count`). |
| `` `volumes_read` `` | `usize` | count | Count of fixed NTFS volumes read in this tick. |
| `` `volumes_without_journal` `` | `Vec<String>` | drive roots | Fixed NTFS volumes returning Win32 `ERROR_JOURNAL_NOT_ACTIVE` (1179). |
| `` `backlog_pending_volumes` `` | `Vec<String>` | drive roots | Volumes where `cursor < end` after 256×64 KiB reads (`QualityFlags.partial = true`). |
| `` `loss_intervals` `` | `Vec<Object>` | list | `{ "volume": String, "started_at": Option<String>, "ended_at": String, "reason": String }`. |
| `` `errors` `` | `Vec<String>` | text list | Volume open/query/read/cursor-commit error strings. |

---

### 4.13 `"process-watcher"` (`CollectorId::ProcessWatcher`)
- **Source**: `src/collectors/process_watcher.rs:550-887`, `src/etw/types.rs:5-19` | **Tier / Mode**: `Routine` / `Subscription` | **Proto**: `ProcessEvent`
- **`event_view` behavior**: Filters `` `processes` `` to `source == "etw-kernel-realtime"` (dropping snapshot rows), appends `lifecycle_details.stops` (with `"action": "process_stop"`), renames `name` -> `process_name` (basename), copies `image_path` -> `file_path`, and strips `` `processes` `` and `` `lifecycle_details` ``.
- **Proto caveat**: `ProcessEvent` omits `` `process_count` `` if `0` or `null` (`proto.rs:595`).

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `daily_unique_process_count` `` | `usize` | count | `processes.len()` (ETW starts drained, or ToolHelp snapshot if no starts / ETW inactive). |
| `` `executables_from_temp_folder` `` | `usize` | count | Processes with `\temp\` or `\tmp\` in image path. |
| `` `admin_process_count` `` | `usize` | count | Processes with `S-1-5-18` (SYSTEM) or `S-1-5-32-544` (Administrators) SID. |
| `` `tunneling_process_count` `` | `usize` | count | Matches `ngrok`, `ssh`, `plink`, `localtunnel`, `chisel`, `frpc` in image/cmd. |
| `` `unsigned_process_count` `` | `usize` | count | Processes where Authenticode/catalog check returned `"unsigned_or_invalid"`. |
| `` `cmd_redaction_enabled` `` | `bool` | flag | Effective `redact_command_lines` setting. |
| `` `process_count` `` | `Option<usize>` | count | Live ToolHelp running process count (`Option<usize>` when ETW active — `null` if snapshot failed; `usize` in fallback; omitted in Protobuf if `0`/`null`). |
| `` `etw_realtime_active` `` | `bool` | flag | `hub.is_kernel_process_active()`. |
| `` `processes` `` | `Vec<Object>` | list | Stripped by `event_view`. **ETW start fields**: `event_id`, `event_time`, `action` (`"process_start"`), `pid`, `ppid`, `process_guid`, `name`, `image_path`, `cmd` (redacted if enabled; for a process that ended before it could be asked, it comes from the kernel's own process record; empty only if the second trace session `InsiEDR-Process-Trace` could not start), `cmd_redacted` (`bool`), `user_sid`, `user_name`, `attribution_confidence` (`"token_exact"`\|`"kernel_event"` when the user comes from the kernel's own process record\|`"wts_session"`\|`"etw_sid"`\|`"parent_process"` when the process had already exited and its user is taken from its parent\|`"unknown"`), `session_id`, `session_type`, `signature_status` (`"signed_valid"`\|`"unsigned_or_invalid"`\|`"unknown"`), `source` (`"etw-kernel-realtime"`). **Snapshot fields**: same minus `event_id`/`event_time`/`action`/`cmd_redacted`/`user_sid`, uses `command_line` instead of `cmd`, `source` = `"snapshot-baseline"`\|`"snapshot-fallback"`. |
| `` `etw_lifecycle_events` `` | `Object` | counts | **Present only when `etw_realtime_active == true`**: `{ "started_count": usize, "stopped_count": usize, "image_loads_count": usize }`. |
| `` `lifecycle_details` `` | `Object` | lists | **Present only when `etw_realtime_active == true`**; stripped by `event_view`: `{ "starts": Vec<EtwProcessStart>, "stops": Vec<Object> }` (`EtwProcessStart`: `pid`, `parent_pid`, `image_name`, `command_line`, `user_sid`, `session_id`, `timestamp`; each stop: `pid`, `exit_code`, `timestamp`, and from the start of the same process `process_guid`, `name`, `image_path`, `user_name`, `session_id`). |

---

### 4.14 `"file-integrity-monitor"` (`CollectorId::FileIntegrityMonitor`)
- **Source**: `src/collectors/file_integrity.rs:72-253` | **Tier / Mode**: `Routine` / `Poll` | **Proto**: `FileEvent`
- **`event_view` behavior**: Extracts `` `integrity_events` `` (`CREATED`/`MODIFIED`/`DELETED`); strips `` `integrity_events` ``.
- **Coverage**: the hosts file and every file below the `Documents` folder of every user profile, subfolders included, up to 20,000 files. Links are not followed, and files that exist only in the cloud are not read.

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `file_access_count` `` | `f64` | count | Size of a fixed sample: hosts + the first 20 entries of up to 4 Documents folders. It does not grow with the coverage above, because the server's model knows it this way. |
| `` `files_watched` `` | `usize` | count | Files compared in this scan. |
| `` `watch_complete` `` | `bool` | flag | `false` if there were more than 20,000 files; then the upper folder levels are covered. |
| `` `daily_unique_filename_count` `` | `f64` | count | Alias of `file_access_count`. |
| `` `daily_new_filename_count` `` | `f64` | count | `files_added as f64` (`0.0` on first baseline poll). |
| `` `daily_file_access_entropy` `` | `Option<f64>` | bits | Shannon entropy of file extensions (3 decimals); `null` if `audited_count == 0`. |
| `` `files_modified` `` | `usize` | count | Files whose size or content changed since the previous scan (`0` on first scan). Saving without a change does not count. |
| `` `files_added` `` | `usize` | count | Files created in or moved into a watched folder since the previous scan (`0` on first scan). |
| `` `files_deleted` `` | `usize` | count | Previously tracked files missing (`0` on first scan). |
| `` `integrity_events` `` | `Vec<Object>` | events | Stripped by `event_view`. Fields: `event_id`, `path`, `op` (`"CREATED"`\|`"MODIFIED"`\|`"DELETED"`), `sha256` and `size` (omitted on `DELETED`; `sha256` is `null` for a file that is locked or exists only in the cloud), `old_sha256` (only `MODIFIED`), `event_time` (`CREATED`/`MODIFIED`), `observed_at` (`CREATED`/`MODIFIED`/`DELETED`). |
| `` `event_count` `` | `usize` | count | `audited_count`. |
| `` `hash_scope` `` | `String` | constant | `"first_1_mib"`. |
| `` `monitor_active` `` | `bool` | flag | Always `true`. |

---

### 4.15 `"short-Term_EDR_Feature"` (`CollectorId::ShortTermEdrFeature`)
- **Source**: `src/collectors/short_term_edr.rs:50-190`, `src/collectors/mod.rs:148` | **Tier / Mode**: `Routine` / `Replay` | **Proto**: `GenericCollectorPayload`
- **Exact Name Casing**: **`"short-Term_EDR_Feature"`** (mixed case `T` and `EDR_Feature`).
- **`event_view` behavior**: No `"events"` array; returns `[]`. Folds into `window-summary` (skipped cleanly when `security_log_status == "unavailable"`).

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `edr_auth_event_count_window` `` | `Option<u32>` | count | Successful EID `4624` events in last 300s (`null` when Security log unavailable). |
| `` `edr_failed_auth_ratio_window` `` | `Option<f64>` | ratio `[0,1]` | `fail_300 / (auth_300 + fail_300)` (3 decimals; `null` when unavailable). |
| `` `edr_auth_events_per_minute_window` `` | `Option<f64>` | events/min | `auth_300 / 5.0` (3 decimals; `null` when unavailable). |
| `` `edr_failed_auth_events_per_minute_window` `` | `Option<f64>` | events/min | `fail_300 / 5.0` (3 decimals; `null` when unavailable). |
| `` `edr_unique_logon_type_count_window` `` | `Option<usize>` | count | Distinct logon types in 300s (`null` when unavailable). |
| `` `auth_rate_300s` `` | `Option<f64>` | events/min | `auth_300 / 5.0` (4 decimals; `null` when unavailable). |
| `` `auth_fail_rate_300s` `` | `Option<f64>` | ratio `[0,1]` | `fail_ratio_300` (4 decimals; `null` when unavailable). |
| `` `auth_rate_3600s` `` | `Option<f64>` | events/min | `auth_3600 / 60.0` (4 decimals; `null` when unavailable). |
| `` `fail_count_3600s` `` | `u32` | count | EID `4625` count in 3600s. **Omitted** when Security log unavailable. |
| `` `unique_workstations_300s` `` | `Option<u32>` | count | Distinct workstations in 300s `4624` (`null` when unavailable). |
| `` `off_hours_auth_count` `` | `Option<u32>` | count | `4624` outside `[07:00, 19:00)` in 3600s ring (`null` when unavailable). |
| `` `logon_velocity_zscore` `` | `Option<f64>` | z-score | `(auth_per_min_300 - 0.05) / 0.10` (2 decimals; `null` when unavailable). |
| `` `security_log_status` `` | `String` | enum | `"available"` or `"unavailable"`. |
| `` `security_log_error` `` | `Option<String>` | text | Present only when unavailable. |
| `` `security_log_gap_detected` `` | `bool` | flag | Present only when available. |
| `` `security_log_gap_reason` `` | `Option<String>` | text | Present only when available. |

---

### 4.16 `"email-monitor"` (`CollectorId::EmailMonitor`)
- **Source**: `src/collectors/email.rs:85-345` | **Tier / Mode**: `Routine` / `Poll` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: Extracts `` `events` `` when `C:\ProgramData\InsiEDR\mail_audit.jsonl` connector log is readable; otherwise returns `[]` and folds into `window-summary`.

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `email_clients_installed` `` | `Vec<String>` | names | Sorted detected clients (`"Outlook"`, `"New Outlook"`, `"Thunderbird"`, `"eM Client"`). |
| `` `coverage_status` `` | `String` | enum | `"available"` (connector readable) or `"partial"` (no connector). |
| `` `outbound_monitoring_status` `` | `String` | enum | `"available"` or `"unavailable"`. |
| `` `confirmed_sends` `` | `u64` | count | **Present only when `outbound_monitoring_status == "available"`** (omitted otherwise). |
| `` `outbound_attachment_count` `` | `u64` | count | **Present only when `"available"`** (`feature_quality` marks `"unavailable"` otherwise). |
| `` `events` `` | `Vec<Object>` | events | **Present only when `"available"`** (up to 200 entries from `mail_audit.jsonl` enriched with `tenant_class`). |
| `` `reason` `` | `String` | text | **Present only when `"unavailable"`**. |
| `` `mail_network` `` | `Object` | nested object | Always present: `{ "mail_client_connections": u64, "mail_client_external_connections": u64, "smtp_connections": u64, "smtp_external_connections": u64, "smtp_processes": Vec<String>, "network_observation_status": "observed"\|"unavailable" }`. |
| *(feature_quality only)* `` `external_recipient_ratio` `` | — | — | Recorded in `feature_quality` as `"unavailable"` when no connector; no JSON payload key emitted. |

---

### 4.17 `"dns-monitor"` (`CollectorId::DnsMonitor`)
- **Source**: `src/collectors/dns.rs:27-135`, `src/collectors/mod.rs:503-512` | **Tier / Mode**: `Routine` / `Subscription` | **Proto**: `DnsEvent`
- **`event_view` behavior**: Extracts `` `recent_queries` `` into `events`, renames `name` -> `query_name`, `type` -> `query_type`, `results` -> `query_results`, sets `event_action = "dns_query"`, strips `` `recent_queries` ``.
- **Proto / First-Sample Caveats**: When ETW is inactive, `` `total_queries_captured` `` and `` `tunneling_detected` `` are `null`. Also, `` `etw_dns_events_seen_window` `` and `` `etw_dns_events_unparsed_window` `` are **`null` on the first sample after agent start** (`interval_delta` semantics).

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `total_queries_captured` `` | `Option<usize>` | count | Drained ETW DNS queries; `null` when `etw_realtime_active == false`. |
| `` `dns_failures_count` `` | `Option<u64>` | count | Queries with `status != 0`; `null` when ETW inactive. |
| `` `suspicious_queries_count` `` | `Option<u64>` | count | Matches `.tk`, `.xyz`, `.top`, `.buzz`, `.onion`, `ngrok.io`, `localtunnel.me`, `duckdns.org`, `tunnel.me`, `chisel`; `null` when ETW inactive. |
| `` `channel` `` | `String` | text | `"Microsoft-Windows-DNS-Client (Real-Time ETW)"` or `"Microsoft-Windows-DNS-Client (Unavailable - ETW Inactive)"`. |
| `` `availability_status` `` | `String` | enum | `"available"` or `"unavailable"`. |
| `` `tunneling_detected` `` | `Option<bool>` | flag | `suspicious_queries_count > 0`; `null` when ETW inactive. |
| `` `etw_realtime_active` `` | `bool` | flag | `hub.is_dns_client_active()`. |
| `` `etw_dns_events_seen_total` `` | `u64` | cumulative | **Omitted** when ETW inactive. |
| `` `etw_dns_events_unparsed_total` `` | `u64` | cumulative | **Omitted** when ETW inactive. |
| `` `unique_domains_count` `` | `usize` | count | **Omitted** when ETW inactive. |
| `` `recent_queries` `` | `Vec<Object>` | events | Up to 20,000 items (`[]` when inactive); stripped by `event_view`. Fields: `event_id`, `timestamp`, `name` (`query_name` after `event_view`), `type` (`query_type`), `results` (`query_results`, empty for a failed query), `status` (`u32`), `failed` (`bool`), `pid` (`u32`), `process_name`, `process_guid`, `user_name`, `session_id`, `suspicious`, `upload_established` (`false`). |
| `` `etw_dns_events_seen_window` `` | `Option<u64>` | delta | `interval_delta("dns.etw_events_seen", ...)`: **`null` on first sample**, `u64` thereafter; **omitted** when ETW inactive. |
| `` `etw_dns_events_unparsed_window` `` | `Option<u64>` | delta | `interval_delta("dns.etw_events_unparsed", ...)`: **`null` on first sample**, `u64` thereafter; **omitted** when ETW inactive. |

---

### 4.18 `"lsass-monitor"` (`CollectorId::LsassMonitor`)
- **Source**: `src/collectors/lsass.rs:12-206` | **Tier / Mode**: `Routine` / `Replay` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: Returns `[]` when `status == "unsupported"`. Otherwise extracts `` `events` ``, renames `source_process` -> `process_name`, `actor_user` -> `user_name`, sets `event_action = "lsass_access"`.
- **Unavailable path** (`!sec.available || (findings.is_empty() && !INSIEDR_LSASS_SACL_AUDITING_ENABLED)`): `status = "unsupported"`, `feature_quality = {"event_count": "unavailable", "credential_dumping_suspected": "unavailable"}`, metrics: `` `target_process` `` (`"lsass.exe"`), `` `coverage_status` `` (`"unavailable"`), `` `reason` `` (`String`).

| JSON Key (available path) | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `target_process` `` | `String` | constant | `"lsass.exe"`. |
| `` `coverage_status` `` | `String` | enum | `"available"`. |
| `` `event_count` `` | `usize` | count | `findings.len()`. |
| `` `credential_dumping_suspected` `` | `bool` | flag | True if suspicious handle access mask observed (`status = "critical"` when true). |
| `` `severity` `` | `u8` | score | `95` if suspected, `20` otherwise. |
| `` `events` `` | `Vec<LsassAccessFinding>` | events | Stripped by `event_view`. Fields: `event_id`, `event_time`, `incident_id`, `record_number`, `win_event_id`, `actor_user` (`user_name` in `event_view`), `source_process` (`process_name` in `event_view`), `target_object`, `access_mask`, `suspicious`. |
| `` `security_log_gap_detected` `` | `bool` | flag | True if Security EventLog gap detected. |

---

### 4.19 `"wmi-activity"` (`CollectorId::WmiActivity`)
- **Source**: `src/collectors/wmi_activity.rs:105-523` | **Tier / Mode**: `Routine` / `Replay` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: Returns `[]` when `status == "unsupported"`, else extracts `` `events` ``.
- **Unavailable path**: `status = "unsupported"`, `feature_quality = {"total_queries_captured": "unavailable", "lateral_movement_suspected": "unavailable"}`, metrics: `` `channel` `` (`"Microsoft-Windows-WMI-Activity/Operational"`), `` `coverage_status` `` (`"unavailable"`), `` `reason` `` (`String`).

| JSON Key (available path) | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `channel` `` | `String` | constant | `"Microsoft-Windows-WMI-Activity/Operational"`. |
| `` `coverage_status` `` | `String` | enum | `"available"`. |
| `` `total_queries_captured` `` | `usize` | count | Captured WMI operational events. |
| `` `lateral_movement_suspected` `` | `bool` | flag | True on lateral/remote process creation (`status = "critical"` when true). |
| `` `severity` `` | `u8` | score | `85` if lateral, `0` otherwise. |
| `` `gap_detected` `` | `bool` | flag | True if WMI Operational log had a gap/reset. |
| `` `gap_reason` `` | `Option<String>` | text | Gap reason or `null`. |
| `` `events` `` | `Vec<WmiActivityEvent>` | events | Stripped by `event_view`. Fields: `event_id`, `incident_id: Option<String>`, `record_id`, `win_event_id`, `event_time`, `user_name`, `namespace`, `operation`, `consumer`, `client_machine`, `suspicious_lateral`. Windows fills these per event type: `5857` only `operation` (the provider that started); `5858` no `namespace` (it is part of `operation`); `5859` no `client_machine`; `5861` only `namespace` and `consumer`. `consumer` exists only for `5861`, `incident_id` only when `suspicious_lateral` is true. |

---

### 4.20 `"memory-scanner"` (`CollectorId::MemoryScanner`)
- **Source**: `src/collectors/memory_scanner.rs:223-380` | **Tier / Mode**: `Memory` / `Poll` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: Extracts `` `sample_threats` `` filtered to `occurrence_count <= 1`; strips `` `sample_threats` ``. Status is `"critical"` when `threats_detected == true`, else `"success"`.

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `target_processes_scanned` `` | `usize` | count | High-risk candidate processes scanned (capped at `25`, `2000` regions each). |
| `` `skipped_inaccessible_processes` `` | `usize` | count | Candidate processes where `OpenProcess` failed (e.g., PPL). |
| `` `scan_capped` `` | `bool` | flag | True if `candidates.len() > 25`. |
| `` `threats_detected` `` | `bool` | flag | `!all_threats.is_empty()`. |
| `` `unbacked_executable_regions` `` | `usize` | count | Private executable regions without disk backing or MZ/RWX classification. |
| `` `reflective_pe_injections` `` | `usize` | count | Private executable regions containing `"MZ"` header. |
| `` `phantom_hollowed_mappings` `` | `usize` | count | `MEM_IMAGE` executable sections with `GetMappedFileNameW == 0`. |
| `` `open_incident_ids` `` | `Vec<String>` | IDs | Active `"mem-<uuid>"` incident IDs. |
| `` `sample_threats` `` | `Vec<Object>` | events | Up to 200 items; stripped by `event_view` (only `occurrence_count <= 1` emitted). Fields: `event_id`, `incident_id`, `first_seen_at`, `last_seen_at`, `occurrence_count` (`u64`), `pid` (`u32`), `process_guid`, `process_name`, `user_name`, `session_id`, `base_address` (`"0x..."`), `region_size` (`usize` bytes), `threat_type`, `details`. |

---

### 4.21 `"ioa-alerts"` (`CollectorId::IoaAlerts`)
- **Source**: `src/bin/insiedr-service.rs:525-548`, `src/engine/evaluator.rs:38-50` | **Tier / Mode**: `Routine` / `Subscription` | **Proto**: `AlertPayload`
- **`event_view` behavior**: Extracts `` `alerts` `` into `events`, renames `offending_pid` -> `pid`, sets `event_action = "ioa_alert"`, strips `` `alerts` ``. Always `status = "critical"`, `quality = { exact: true, partial: false, elevated: true, heuristic: false }`.

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `alert_count` `` | `usize` | count | `alerts.len()` drained from `AutonomousEngine`. |
| `` `threats_detected` `` | `usize` | count | `alerts.len()`. |
| `` `alerts` `` | `Vec<SecurityAlert>` | events | Stripped by `event_view`. Fields: `alert_id` (UUID), `timestamp` (RFC3339), `rule_id`, `rule_name`, `mitre_technique`, `severity` (`"Info"`\|`"Low"`\|`"Medium"`\|`"High"`\|`"Critical"`), `offending_pid` (`u32`, renamed to `pid` in `event_view`), `process_name`, `evidence` (command line redacted), `action_taken`, `containment_success` (`bool`). |

---

### 4.22 `"sensor-health"` (`CollectorId::SensorHealth`)
- **Source**: `src/collectors/sensor_health.rs:25-73` (+ minimal Strict control fallback at `src/transport/sender.rs:1200-1209`) | **Tier / Mode**: `Routine` / `Poll` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: Explicitly returns `[]`; folds into `window-summary`. *(Exception: Strict-mode task-result control fallback emits `{ "spool_queue_depth": usize, "memory_status": String, "cpu_status": String }` without `stamp_record_context`.)*

| JSON Key (collector path) | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `etw_active` `` | `bool` | flag | Overall ETW session active flag. |
| `` `kernel_process_etw_active` `` | `bool` | flag | Kernel-Process ETW provider active. |
| `` `dns_client_etw_active` `` | `bool` | flag | DNS-Client ETW provider active. |
| `` `kernel_file_etw_active` `` | `bool` | flag | Kernel-File ETW provider active. |
| `` `hub_lagged_events` `` | `u64` | count | Events missed due to hub broadcast lag, or discarded by Windows because a trace session was read too slowly (`last_gap_reason` names the session). |
| `` `ioa_lagged_events` `` | `u64` | count | Events missed due to IOA loop lag. |
| `` `dropped_process_starts` `` | `u64` | count | Dropped due to 20,000-entry hub cap. |
| `` `dropped_process_stops` `` | `u64` | count | Dropped due to 20,000-entry hub cap. |
| `` `dropped_image_loads` `` | `u64` | count | Dropped due to 20,000-entry hub cap. |
| `` `dropped_dns_queries` `` | `u64` | count | Dropped due to 20,000-entry hub cap. |
| `` `dropped_file_ios` `` | `u64` | count | Dropped due to 20,000-entry hub cap. |
| `` `total_dropped_events` `` | `u64` | count | Sum of dropped ETW events. |
| `` `last_etw_event_at` `` | `Option<String>` | RFC3339 | Last ETW event timestamp, or `null`. |
| `` `coverage_gap` `` | `bool` | flag | True if ETW gap/lag/drop occurred (`QualityFlags.partial = coverage_gap`). |
| `` `last_gap_reason` `` | `Option<String>` | text | Most recent ETW gap reason, or `null`. |
| `` `collector_capabilities` `` | `Vec<Object>` | manifest | Per-collector entries (excl. `ioa-alerts`, `sensor-health`, `window-summary`): `{ "collector", "capability", "cadence_secs", "input_mode" }`. |

---

### 4.23 `"window-summary"` (`CollectorId::WindowSummary`)
- **Source**: `src/core/window.rs:236-340,1195-1285`, `src/transport/sender.rs:589-617` | **Tier / Mode**: `Routine` / `Poll` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: Explicitly returns `[]`; packed directly every 180s by `pack_sealed_windows_with_control` (`BatchPriority::Normal`).
- **Recursive `latched_metrics` folding**: Numeric collector metrics (excluding IDs/PIDs/ports/cursors) fold into `latched_peaks["<collector>.<path>"]`; booleans fold into `latched_flags["<collector>.<path>"]`; categorical status/action strings fold into `latched_flags["<collector>.<path>=<val>"] = true`; `null` values, `filesystems`, and `collector_capabilities` are skipped.

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `window_id` `` | `String` | UUID v4 | Unique 180s half-open window ID `[window_start_utc, window_end_utc)`. |
| `` `window_start_utc` `` | `String` | RFC3339 millis | Window start timestamp. |
| `` `window_end_utc` `` | `String` | RFC3339 millis | Window end timestamp. |
| `` `boot_generation` `` | `u64` | counter | Boot generation from SQLite `agent_meta`. |
| `` `config_version` `` | `String` | version | `"v1.0"` (`insiedr-service.rs:314`). |
| `` `covered_duration_secs` `` | `f64` | seconds | `covered_ms / 1000.0` (up to `180.0`). |
| `` `partial` `` | `bool` | flag | True if any gap reason was recorded (`QualityFlags.partial = partial`). |
| `` `gap_reasons` `` | `Vec<String>` | reasons | E.g. `missed_window_boundary_or_sleep`, `incomplete_window_coverage`, `usn_journal_gap`, `security_eventlog_gap`, `<col>_source_unavailable`, `<col>_collector_timeout`. |
| `` `usb` `` | `Object` | summary | `{ "insertions": u64, "removals": u64, "distinct_devices": usize, "peak_connected": u64, "ending_connected": Option<usize> (null if !ending_state_known), "ending_state_known": bool, "present_devices": Vec<PresentDeviceGauge> }`. |
| `` `means` `` | `Object` | means | `{ "mean_process_count": Option<f64>, "mean_tcp_connections_sample": Option<f64>, "active_fraction": Option<f64> }` (`null` if 0 samples). |
| `` `ending_gauges` `` | `BTreeMap<String, Value>` | gauges | `ending_process_count`, `ending_active_connections`, `ending_tcp_connections_sample`, `ending_concurrent_sessions`, `ending_email_clients_installed`, `ending_user_active`, `ending_persistence_entries`, `ending_loaded_drivers`, `ending_named_pipes`, `ending_printers_installed`, `print_jobs_coverage`. |
| `` `source_health` `` | `BTreeMap<String, String>` | enum map | Per-source `"healthy"` \| `"partial"` \| `"unavailable"` (plus `logon-security-log`, `http-browser-extension`, `email-outbound`). |
| `` `open_incident_ids` `` | `Vec<String>` | IDs | Carried/opened incident IDs. |
| `` `collectors_observed` `` | `Vec<String>` | names | `CollectorId` strings ingested in this window. |
| `` `counters` `` | `BTreeMap<String, u64>` | counts | Accumulated window counts (`process_starts`, `process_stops`, `image_loads`, `connections_opened`, `connections_closed`, `dns_queries`, `dns_failures`, `session_starts`, `session_ends`, `logoffs_observed`, `rdp_reconnects`, `rdp_disconnects`, `logon_failures_observed`, `logon_successes_observed`, `logon_type_*`, `browser_*`, `email_*`, `activity_*`, `clipboard_changes`, `keystroke_*`, `persistence_*`, `drivers_*`, `pipes_*`, `fim_*`, `usn_*`, `file_creates/renames/deletes`, `*_transfers`, `print_*`, `usb_insertions/removals`, `ioa_alerts`, `decoy_events`, `lsass_access_events`, `wmi_activity_events`, `etw_*`, etc.). |
| `` `deltas` `` | `BTreeMap<String, f64>` | sums | `process_count_sum`, `tcp_connections_sum`, `network_rx_bytes_delta`, `network_tx_bytes_delta`, `network_bytes_delta`, `observed_bytes`. |
| `` `latched_peaks` `` | `BTreeMap<String, f64>` | max values | Explicit peaks (`peak_*`, `usb_peak_connected`, `max_security_severity`) + recursive `latch_metrics` leaves (`<collector>.<path>`). |
| `` `latched_flags` `` | `BTreeMap<String, bool>` | bool flags | Explicit flags (`*.critical`, `usb_active`, `unauthorized_usb_detected`, `dns_tunneling_detected`, `after_hours_logon`, `weekend_logon`, etc.) + recursive `latch_metrics` leaves. |
| `` `last_valid_observations` `` | `BTreeMap<String, LastObservation>` | state | `{ "source_id", "observed_at", "value", "valid": bool }`. |
| `` `evidence_refs` `` | `BTreeSet<String>` | UUIDs | Up to `500` event/alert UUIDs referenced in window. |

---

### 4.24 `"data-movement"` (`CollectorId::DataMovement`)
- **Source**: `src/collectors/data_movement.rs:113-147,921-970,1883-1918` | **Tier / Mode**: `Routine` / `Subscription` | **Proto**: `FileEvent`
- **`event_view` behavior**: Extracts `` `events` ``; strips `` `events` `` from top-level.
- **End of a passive transfer**: Windows' close events do not name the file, so a transfer ends once its file has been quiet for 180 s.

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `files_created` `` | `u64` | count | File creates on watched/destination channels in interval. |
| `` `files_renamed` `` | `u64` | count | Local + destination file renames in interval. |
| `` `files_deleted` `` | `u64` | count | Destination deletes in interval. |
| `` `attempted_transfers` `` | `u64` | count | Transfers initiated in interval. |
| `` `completed_transfers` `` | `u64` | count | Explicit `CopyFileEx` transfers completed. |
| `` `canceled_transfers` `` | `u64` | count | Explicit `CopyFileEx` transfers canceled. |
| `` `failed_transfers` `` | `u64` | count | Explicit `CopyFileEx` / policy-blocked transfers failed. |
| `` `unknown_transfers` `` | `u64` | count | Passive `DestinationClose`/`DestinationDelete` where completion cannot be proven. |
| `` `observed_bytes` `` | `u64` | bytes | Sum of `bytes_delta` across destination writes/copies in interval. |
| `` `smb_transfers` `` | `u64` | count | Terminal/closed events on `smb_share` channel. |
| `` `cloud_sync_staged` `` | `u64` | count | Terminal/closed events with `staged_for_sync == true` (OneDrive, Dropbox, Google Drive, Box, iCloudDrive). |
| `` `archive_staged` `` | `u64` | count | Terminal/closed events writing `.zip`/`.7z`/`.rar`/`.tar`/`.tgz`/`.tar.gz`/`.gz`. |
| `` `rdp_channel_transfers` `` | `u64` | count | Terminal/closed events on `rdp_drive` (`\\tsclient\`). |
| `` `bluetooth_transfers` `` | `u64` | count | Terminal/closed events on `bluetooth_obex` (`fsquirt.exe`). |
| `` `active_transfers_in_flight` `` | `usize` | count | Currently open transfers in engine state. |
| `` `directory_watchers_active` `` | `usize` | count | Active `ReadDirectoryChangesW` threads (USB + cloud sync roots). |
| `` `events_count` `` | `usize` | count | `events.len()`. |
| `` `events` `` | `Vec<DataMovementEvent>` | events | Stripped by `event_view`. Fields: `event_id`, `transfer_id`, `event_time`, `event_action` (`transfer_attempted`, `transfer_completed`, `transfer_canceled`, `transfer_failed`, `staged_for_sync`, `destination_write`, `destination_deleted`, `destination_closed`), `user_name`, `actor_sid`, `session_id`, `session_type`, `attribution_confidence`, `process_guid`, `process_name`, `process_id`, `source_path`, `source_sha256`, `candidate_sources`, `sensitivity_provenance` (`labeled_*`\|`unclassified`), `destination_path`, `destination_volume`, `device_id`, `mount_generation`, `destination_trust`, `destination_channel` (`usb`\|`smb_share`\|`rdp_drive`\|`bluetooth_obex`\|`cloud_sync_staging`\|`archive_staging`\|`explicit_local`), `staged_for_sync`, `archive_staged`, `observed_bytes`, `bytes_delta_window`, `operation_outcome`, `relationship_basis` (`observed`\|`correlated`\|`ambiguous`\|`unknown`), `correlation_id`, `window_id`. |
| `` `coverage_gaps` `` | `Vec<String>` | reasons | E.g. `ReadDirectoryChangesW` open errors (`QualityFlags.partial = !gaps.is_empty()`). |

---

### 4.25 `"print-monitor"` (`CollectorId::PrintMonitor`)
- **Source**: `src/collectors/printer.rs:162-185,621-694` | **Tier / Mode**: `Routine` / `Replay` | **Proto**: `GenericCollectorPayload`
- **`event_view` behavior**: Extracts `` `events` ``; strips `` `events` `` and `` `printer_inventory` ``. When `print_jobs_status == "unavailable"`, `events` is `[]`, so `event_results` emits `[]` (inventory counts still fold into `window-summary`).

| JSON Key | Type | Units | Nullability / Availability / Semantics |
|---|---|---|---|
| `` `printers_installed` `` | `usize` | count | `EnumPrintersW` count (`0` if enumeration failed). |
| `` `physical_printers_count` `` | `usize` | count | Printers classified `"physical"`. |
| `` `virtual_printers_count` `` | `usize` | count | PDF/XPS/OneNote/Fax/portprompt/nul printers (`"virtual_pdf_xps"`). |
| `` `network_printers_count` `` | `usize` | count | Network-shared printers (`"network_shared"`). |
| `` `rdp_redirected_printers_count` `` | `usize` | count | `(redirected` / `TS*` port printers (`"rdp_redirected"`). |
| `` `printer_inventory` `` | `Vec<PrinterInventoryEntry>` | inventory | Stripped by `event_view`. Fields: `name`, `port_name`, `driver_name`, `kind`, `attributes` (`u32`), `queued_jobs` (`u32`). |
| `` `print_operational_log_enabled` `` | `bool` | flag | `true` if `Microsoft-Windows-PrintService/Operational` readable, else `false`. |
| `` `print_jobs_status` `` | `String` | enum | `"available"` or `"unavailable"`. |
| `` `print_jobs_submitted` `` | `Option<u64>` | count | EID `800` count; **`null` when `print_jobs_status == "unavailable"`**. |
| `` `print_jobs_completed` `` | `Option<u64>` | count | EID `307` count; **`null` when unavailable**. |
| `` `print_jobs_canceled` `` | `Option<u64>` | count | EID `310` count; **`null` when unavailable**. |
| `` `print_pages_total` `` | `u64` | pages | Sum of `pages` across parsed events. **Omitted** when `print_jobs_status == "unavailable"`. |
| `` `print_log_gap_detected` `` | `bool` | flag | True if PrintService log was cleared/reset. **Omitted** when unavailable. |
| `` `print_log_gap_reason` `` | `Option<String>` | text | Gap reason or `null`. **Omitted** when unavailable. |
| `` `availability_reason` `` | `String` | text | **Present only when `print_jobs_status == "unavailable"`**. |
| `` `events` `` | `Vec<PrintJobEvent>` | events | `[]` when unavailable; stripped by `event_view`. Fields: `event_id`, `record_id` (`u64`), `win_event_id` (`u32`: 307/800/310), `event_time`, `outcome` (`"completed"`\|`"submitted"`\|`"canceled"`), `document_name`, `user_name`, `printer_name`, `printer_kind`, `port_name`, `pages` (`Option<u64>`), `size_bytes` (`Option<u64>`). |

---

## 5. Step 3 Real-PC Readiness Gating Criteria (Required Before Red-Team & Heavy-Benign Collection)

Because CI Windows runners lack physical USB hotplug, real interactive WTS user sessions, fixed NTFS USN activity, live browser extensions, and mail clients, **all 5 pass/fail gates below MUST pass on a real Windows lab PC + staging server** before launching red-team or heavy-benign dataset collection:

| Gate | Name | Pass / Fail Verification Criteria |
|---|---|---|
| **Gate 1** | **CI, Signing, App Control & Secret Hygiene** | 1. Agent CI `windows` and `secrets` jobs pass (`clippy --locked`, unit tests, `live_collectors` incl. deterministic process-stop, `service_lifecycle.ps1`, `.gitleaks.toml`).<br>2. Authenticode signatures valid + WDAC/AppLocker allowlisted for all 4 binaries (`insiedr-service.exe`, `insiedr-broker.exe`, `insiedr-updater.exe`, `insiedr_amsi.dll`) with zero Windows Defender quarantine.<br>3. Rotated `INSIEDR_AES_KEY` (`site.key`), DB/ClickHouse/Redis passwords, and strong operator API key deployed over HTTPS (`--tls-ca`); `INSIEDR_STORE_PLAINTEXT_PAYLOADS=false` active in production server env. |
| **Gate 2** | **Real-PC Install, Service & Broker Identity** | 1. `install.bat --agent-token "<AGENT_TOKEN>"` + `site.key` succeeds; `detect.ps1` and `status.bat` report healthy running `InsiEDR` service.<br>2. `insiedr-service.exe --version` outputs `2.1.0` and server `/api/v1/agents` reports `agent_version == "2.1.0"`.<br>3. `C:\ProgramData\InsiEDR\agent_config.json` stores `dpapi:*` sealed tokens/keys with Administrators-only ACLs.<br>4. `InsiEDR-Broker` scheduled task runs inside the active Console/RDP user session (`S-1-5-32-545`) and exchanges IPC with the service. |
| **Gate 3** | **`>= 1 Hour` Real-PC Soak & Reboot Stability** | 1. Continuous `>= 1 hour` run produces `>= 20` sealed 180s `window-summary` batches (`WINDOW_DURATION_SECS = 180`).<br>2. Service remains within Job Object CPU cap (<3% capped / <5% avg) and <300 MB working set.<br>3. OS reboot test confirms `InsiEDR` auto-starts, increments `record_agent_epoch`, and drains SQLite spool without loss.<br>4. `sensor-health` reports `etw_active = true`, `coverage_gap = false`, and zero unexplained `dropped_*` or `hub_lagged_events`. |
| **Gate 4** | **Real-PC Per-Sensor Schema v2 Verification** | 1. **Provenance**: All records carry `record_schema_version = 2`, `agent_version = "2.1.0"`, non-empty `record_username`, non-null `record_session_id` (while interactive), `record_seq`, `record_agent_epoch`.<br>2. **`devices`**: Pre-attached USB yields `usb_connect_count = 0`; live plug/unplug triggers `usb_connect_count`/`usb_disconnect_count`, `ending_connected`, `present_devices[]`, `unauthorized_usb_detected`.<br>3. **`logon`**: Real `4624`/`4625`/`4634`/`4647` + WTS session produces `interactive_duration_seconds > 0` (proving `WTSINFOW_LOGON_TIME_OFFSET = 200` on live `wtsapi32.dll`), `logon_by_type`, and non-null `session_duration_avg` after logoff.<br>4. **`usn-monitor`**: Fixed NTFS `C:` yields `volumes_read >= 1`, `journal_gap_detected = false` post-baseline, and real delete increments `daily_file_deletes_utc` & non-null `file_delete_count`.<br>5. **`dns-monitor`**: `availability_status = "available"`, `etw_realtime_active = true`, `etw_dns_events_seen_total > 0`, `etw_dns_events_seen_window` non-null from sample >= 2.<br>6. **`email-monitor`**: `email_clients_installed` & `mail_network` populate; `outbound_monitoring_status` explicitly reflects connector presence.<br>7. **`network`**: `interface_bytes_covered = true`, `rx_bytes_delta`/`tx_bytes_delta` non-null, `connections_opened`/`closed` track real IPv4/IPv6 flows.<br>8. **`activity-monitor` & `clipboard-monitor`**: Broker IPC emits live interactive metrics (`is_user_active`, `clipboard_changes`) rather than Session 0 `unsupported`.<br>9. **`process-watcher`**: `etw_lifecycle_events.{started_count, stopped_count} > 0` with `process_guid`, `user_name`, `session_id`, `signature_status`, and `cmd_redacted` verified. |
| **Gate 5** | **Server Ingestion, Decryption & Export Round-Trip** | 1. `POST /api/v1/ingest/batch` returns HTTP `202` (`rejected_events == 0`), zero `503 UndecryptableBatchError` or `CLOCK_AHEAD`, `clickhouse_outbox` drains cleanly.<br>2. Authenticated `exports:read` request to `/api/v1/export/training-dataset.json` and `.csv` yields decrypted `raw_logs` (not ciphertext fallback) with `record_schema_version = 2` and `agent_version = "2.1.0"`.<br>3. `/api/v1/export/logs.json?include_payload=true` returns decrypted `payload_json`.<br>4. Campaign configuration (`egress_profile = "strict"` vs `"default"`) explicitly chosen and documented before starting data collection. |

---

## 6. Cross-References
- **Server & Dataset Consumer Hand-off**: `InsiEDR_Server/docs/DATASET_HANDOFF_V2.md` (covers server decryption, protobuf `codec.py` backfills, `INSIEDR_STORE_PLAINTEXT_PAYLOADS=false`, export endpoint behaviors, `Tabular_Feature_Matrix` caveats, and Daily40 gating).
- **Updated Feature Dictionary**: `InsiEDR_Server/docs/FEATURE_DICTIONARY.md` (Document Version 2.0, aligning all 25 feeds with Schema v2).
