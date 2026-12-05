# InsiEDR Native Agent Architecture & Blueprint for Building a Zeek-Style Sensor

> **Audience**: Engineers studying the internal architecture of `insiedr-agent` (`v2.0.0`, Rust) and reusing its design patterns to build another high-throughput, tamper-resistant telemetry/detection agent (for example, a **Zeek-style network protocol analyzer & IDS sensor** or another domain-specific agent).

---

## 1. Architectural Philosophy & Design Principles

`insiedr-agent` is built as a **plane-separated, offline-first, resource-bounded native Rust agent**. Rather than running one monolithic polling script that blocks on network I/O or drops data when disconnected, it decouples **data capture**, **windowed aggregation**, **real-time alerting**, **encrypted SQLite spooling**, **egress scheduling**, and **privilege-isolated desktop/OS helpers** across dedicated threads and processes.

Core invariants enforced across the codebase:

1. **Strict Resource Governance**: Self-throttles CPU via OS hard limits (`src/core/governor.rs`: Windows Job Object cap at `300` basis points = **3.00% CPU**) and bounds all in-memory buffers (`MAX_ETW_BUFFER_LEN = 20_000`, per-process memory scan caps, FIFO caches).
2. **Crash-Safe, Zero-Loss Spooling (`SqliteSpooler`)**: Every collected observation, window state checkpoint, source bookmark cursor, and sealed outbound batch is encrypted at rest (`DPAPI`-protected local key) in an embedded SQLite WAL database (`PRAGMA journal_mode = WAL; synchronous = FULL`) protected by an exclusive OS file lock (`.lock`).
3. **Dual-Lane Egress (Fast Alerting + Windowed Rollups)**:
   - **Critical Lane (`BatchPriority::Critical`, priority `2`)**: Real-time rule matches (`IOA-001`..`IOA-006`, AMSI blocks, decoy tampering, watchdog tamper) bypass the 180-second window cadence via `SenderCommand::WakeCritical`.
   - **Routine & Summary Lane (`BatchPriority::Normal`, priority `1`)**: State-cached deltas (`TelemetryStateCache`) and immutable 180-second half-open window rollups (`WindowReducerState`, `[start_unix_ms, end_unix_ms)`).
4. **Honest Degraded Telemetry**: Every collector explicitly declares its `CollectionTier`, `InputMode`, `CapabilityState` (`supported`, `partial`, `unavailable`), and `QualityFlags` (`exact`, `partial`, `elevated`, `heuristic`). Missing privileges never fabricate zeroes; null fields are pruned cleanly without erasing valid `0` or `false` values (`CollectorResult::prune_null_fields`).
5. **Cryptographic Defense in Depth**:
   - **Payload Security**: `Protobuf` (or JSON fallback) -> `Zstd` compression -> `AES-256-GCM` or `X25519 + HKDF-SHA256 HPKE` inside `WireEnvelopeProto`.
   - **Transport Security**: `rustls` strictly pinned to **TLS 1.3** and `TLS_AES_256_GCM_SHA384` / `TLS_CHACHA20_POLY1305_SHA256` (`build_tls13_client_config`).
   - **Control Plane Security**: Every server command (`RemoteTask`) requires canonical **HMAC-SHA256** verification (`"{task_id}:{command}:{params}"`) plus durable replay protection (`task_ledger`), and signed binary/policy updates use **Ed25519**.
   - **IPC & Service Hardening**: Privilege separation across Session 0 service vs interactive session broker verified by kernel PID/SID lookup (`GetNamedPipeClientProcessId` + `ProcessIdToSessionId`), service DACL hardening (`harden_service_dacl`), and an external supervisor (`insiedr-watchdog`).

---

## 2. Multi-Binary Deployment Topology

The workspace (`Cargo.toml`) compiles **4 executables**, **1 shared Rust library crate** (`insiedr_core`), and **1 COM DLL crate** (`crates/insiedr-amsi`):

| Binary / Artifact | Entrypoint | Session / Context | Primary Responsibility |
| :--- | :--- | :--- | :--- |
| **`insiedr-service.exe`** | `src/bin/insiedr-service.rs` | Windows Service (Session 0) or `--console` / `--once` / `--self-check` | Main orchestrator: privilege setup, CPU governor, ETW session, IPC pipe server, 23 collectors, 180s windowing, SQLite WAL spooler, `AutonomousEngine`, control executor, unified HTTPS/WS sender. |
| **`insiedr-broker.exe`** | `src/bin/insiedr-broker.rs` | Interactive User Desktop Session (Session >= 1) | Runs under logged-in user session where Session 0 cannot see desktop UI; collects `GetLastInputInfo` active/idle intervals, `GetClipboardSequenceNumber` + foreground process name (never clipboard contents), and policy-gated keystroke dwell/flight timings; relays JSON over `\\.\pipe\InsiEDR-Telemetry-IPC`. |
| **`insiedr-watchdog.exe`** | `src/bin/insiedr-watchdog.rs` | External Supervisor / SCM Monitor | Monitors `insiedr-service.exe` (`OpenProcess` + `WaitForSingleObject`), detects unexpected termination (`exit_code != 0`), writes tamper audit JSONL + Windows Event Log (`1001`), sends signed/encrypted `"tamper"` critical batch directly to server, and respawns the service. |
| **`insiedr-updater.exe`** | `src/bin/insiedr-updater.rs` | CLI / Orchestrated Maintenance Tool | Verifies Ed25519 manifests (`--verify-only`), stops SCM service, atomically swaps artifacts with Last-Known-Good (LKG) backup + rollback (`--rollback`), health-checks `--check-service`, and exports redacted diagnostics (`--export-diagnostics`). |
| **`insiedr_amsi.dll`** | `crates/insiedr-amsi/src/lib.rs` | In-Process COM Provider inside PowerShell / Script Hosts | Implements Windows `IAntimalwareProvider` COM interface (`CLSID_INSIEDR_AMSI`), scans UTF-16 script buffers in memory (`Scan`), returns `AMSI_RESULT_DETECTED` (`32768`) on match, and pushes `"insiedr-amsi-provider"` JSON alerts to the service pipe. |

---

## 3. End-to-End Architecture Diagram

```mermaid
flowchart TD
    subgraph OS["Endpoint Host & Multi-Session Inputs"]
        ETW["ETW Session (Kernel-Process, DNS-Client, Kernel-File)"]
        POLL["Win32 Poll & EventLog Replay Collectors (23 Implementations)"]
        BRK["insiedr-broker.exe (Session >= 1: Activity, Clipboard, Keystrokes)"]
        AMSI["insiedr_amsi.dll (In-Process COM Script Scan)"]
        PIPE["NamedPipeServer (\\.\pipe\InsiEDR-Telemetry-IPC + PID/SID Anti-Spoof)"]
        BRK --> PIPE
        AMSI --> PIPE
    end

    subgraph CORE["insiedr-service.exe Runtime (CPU Capped at 3.00%)"]
        HUB["EtwCollectorHub & ProcessRegistry / BrokerSessionStore"]
        EVAL["AutonomousEngine (IOA-001..IOA-006 + Containment Actions)"]
        POOL["4-Worker Scoped Collector Pool (Tiered: Routine / Inventory / Memory)"]
        WIN["ServiceWindow (180s Half-Open WindowReducerState + Peak Latching)"]
        CACHE["TelemetryStateCache (ACK-Committed Delta Suppression)"]
        CTRL["Control Dispatcher (HMAC-SHA256 + Durable task_ledger)"]

        ETW --> HUB
        ETW --> EVAL
        PIPE --> EVAL
        PIPE --> HUB
        HUB --> POOL
        POOL --> WIN
        EVAL -->|crit_alert_rx| WIN
        POOL --> CACHE
    end

    subgraph SPOOL["SqliteSpooler (WAL + sync=FULL + DPAPI Local Key)"]
        QCRIT["telemetry_spool (priority=2 Critical)"]
        QNORM["telemetry_spool (priority=1 Normal / Recovery Windows)"]
        META["agent_meta, source_cursors, window_state, ack_receipts, task_ledger"]
    end

    subgraph EGRESS["Crypto, Wire & Sender Loop"]
        WIRE["Protobuf / JSON -> Zstd -> AES-256-GCM / HPKE -> WireEnvelopeProto"]
        SEND["run_unified_sender_loop (Default vs Strict 1-Req/Slot Profile)"]
        TLS["InsiTransportClient (TLS 1.3 Pinned HTTPS / WebSocket)"]
        SRV["Central Server (/api/v1/ingest/batch, /api/agent/heartbeat, /task-ack, /task_result)"]

        EVAL -->|WakeCritical| QCRIT
        CACHE -->|WakeRoutine| QNORM
        WIN -->|seal_window_atomic| QNORM
        QCRIT --> WIRE
        QNORM --> WIRE
        WIRE --> SEND
        SEND --> TLS
        TLS <-->|Telemetry + Control Directives| SRV
        SEND --> CTRL
    end

    WD["insiedr-watchdog.exe"] -.->|Monitors PID & Ships Tamper Batch| TLS
    UPD["insiedr-updater.exe"] -.->|Ed25519 Atomic Upgrade & LKG Rollback| CORE
```

---

## 4. Source Code Layout (`src/`)

| Module | Files | Responsibility |
| :--- | :--- | :--- |
| **`core/`** | `config.rs`, `governor.rs`, `privileges.rs`, `defense.rs`, `ipc.rs`, `session.rs`, `window.rs`, `state_cache.rs`, `diagnostics.rs`, `updater.rs` | Config resolution & atomic disk rotation (`AgentConfig`), Job Object CPU cap, Windows privileges & SCM DACL hardening, Named Pipe server/client, `ProcessRegistry` & `BrokerSessionStore`, 180s window reducer, ACK-coupled state deduplication, redacted diagnostics, signed updater state machine. |
| **`collectors/`** | `mod.rs`, `semantics.rs`, `logon.rs`, `network.rs`, `usb_devices.rs`, `browser_history.rs`, `keystroke_biometrics.rs`, `activity.rs`, `clipboard.rs`, `named_pipe.rs`, `driver_monitor.rs`, `persistence.rs`, `decoy.rs`, `usn.rs`, `process_watcher.rs`, `file_integrity.rs`, `short_term_edr.rs`, `email.rs`, `dns.rs`, `lsass.rs`, `wmi_activity.rs`, `memory_scanner.rs`, `data_movement.rs`, `printer.rs`, `sensor_health.rs` | Unified `Collector` trait, 25 `CollectorId` declarations across 3 `CollectionTier`s, 23 `Collector` implementations, `semantics.rs` suppression rules, cross-window USB/file transfer engine. |
| **`etw/`** | `session.rs`, `parser.rs`, `hub.rs`, `types.rs` | Real-time `StartTraceW`/`EnableTraceEx2`/`OpenTraceW`/`ProcessTrace` pump, TDH property parser, broadcast hub with lag/drop counters. |
| **`engine/`** | `rules.rs`, `evaluator.rs`, `policy_matrix.rs` | Real-time IOA matching (`IOA-001`..`IOA-006`), audit vs active containment execution (`AtomicBool` runtime toggle), pre-action DLP/transfer `PolicyMatrix`. |
| **`control/`** | `mod.rs`, `isolate.rs`, `terminate.rs`, `lock.rs`, `rollback.rs` | Verified remote task execution (`isolate_host`, `unisolate_host`, `lock_workstation`, `kill_process`, `create_shadow`, `rollback_directory`, `export_diagnostics`, `apply_signed_policy`, `retrieve_case_evidence`, `update_runtime_config`). |
| **`crypto/`** | `mod.rs`, `aesgcm.rs`, `hpke.rs`, `dpapi.rs` | `SecretBuffer` (`Zeroize` on drop), 32-byte AES-256-GCM AEAD, X25519+HKDF-SHA256 HPKE, Windows DPAPI local key wrapping. |
| **`protocol/`** | `mod.rs`, `payload.rs`, `envelope.rs`, `heartbeat.rs`, `proto.rs` | `CollectorResult`, `TelemetryBatch`, `WireEnvelope`, `HeartbeatRequest`/`Response`, `BatchControlDirective`, `prost`-generated Protobuf encoders/decoders from `shared/proto/`. |
| **`spool/`** | `sqlite_spool.rs` | Encrypted local WAL queue, sequence allocation, cursor store, encrypted observations, window checkpoints, ACK receipts, coverage gaps, backpressure watermarks (`SpoolPressure`). |
| **`transport/`** | `client.rs`, `sender.rs` | TLS 1.3 `reqwest` HTTPS + `tokio-tungstenite` pooled WebSocket client, token enrollment/rotation, `Default` vs `Strict` egress scheduler, multi-window recovery packer. |

---

## 5. Runtime Execution & Concurrency Model

Inside `insiedr-service.rs`, execution supports 4 CLI modes:
- `--self-check`: validates config, opens SQLite spool & reads `epoch`/`boot_generation`, exits `0`.
- `--once`: runs one complete collection cycle, seals/flushes via `execute_scheduled_slot`, exits `0`.
- `--console`: runs full runtime in foreground terminal.
- *(No flag / SCM)*: registers `StartServiceCtrlDispatcherW` for service `"InsiEDR"` with stop/shutdown control handlers.

### Active Concurrency Topology (`run_sensor_runtime`)
1. **ETW Pump Thread (`insiedr-etw-pump`) + Hub Consumer (`insiedr-etw-hub`)**: Blocking `ProcessTrace` feeds a `tokio::sync::broadcast` channel (`capacity = 4096`). The Hub populates `ProcessRegistry` and bounded capture buffers (`MAX_ETW_BUFFER_LEN = 20_000`). If all OS providers fail (`WIN32_ERROR(5)` without privileges), collectors automatically fall back cleanly (e.g., `ProcessWatcher` uses Toolhelp32 + `NtQueryInformationProcess(ProcessCommandLineInformation)`).
2. **Real-Time IOA Consumer (`tokio::spawn` `run_ioa_etw_loop_with_notifier`)**: Evaluates `EtwEvent::ProcessStart` sub-millisecond. Survives `RecvError::Lagged` by recording lag metrics on `EtwCollectorHub` instead of exiting. Sends matched alerts immediately over `crit_alert_tx` -> `SenderCommand::WakeCritical`.
3. **Critical Alert Fast-Path Task (`tokio::spawn`)**: Receives alerts from ETW IOA loop and IPC AMSI messages (`crit_alert_rx`), coalesces up to 32 simultaneous alerts, ingests them into `ServiceWindow`, freezes a `BatchPriority::Critical` (`priority = 2`) spool row (under `Default` profile), and wakes the sender immediately (`WakeCritical`). Also triggers `request_midwindow_scans()` so `MemoryScanner` and `PersistenceMonitor` re-scan out-of-band (protected by `MIDWINDOW_SCAN_COOLDOWN_MS = 15_000`).
4. **Session-0 Named Pipe Accept Loop (`insiedr-ipc-accept` OS Thread)**: Creates `\\.\pipe\InsiEDR-Telemetry-IPC` with SDDL `D:(A;;GRGW;;;AU)(A;;GA;;;BA)(A;;GA;;;SY)` bounded to 16 instances and `MAX_IPC_MESSAGE_SIZE = 10 MiB`. Spawns a reader per client that authenticates `insiedr-broker` messages (`insiedr-broker-clipboard`, `insiedr-broker-activity`, `insiedr-broker-keystrokes`, `insiedr-browser-extension`) against `GetNamedPipeClientProcessId` -> `ProcessIdToSessionId` -> WTS username, rejecting Session-0 or spoofed packets. Also handles `insiedr-amsi-provider` and `insiedr-status-query`.
5. **Collection Scheduler (`JoinSet` blocking pool + 4 Scoped Threads)**:
   - Fires every `collection_interval_secs` (aligned dynamically to 180s window bounds).
   - Evaluates due collectors by `CollectionTier` and `SpoolPressure`:
     - `Routine`: runs every fast tick (unless `SpoolPressure::Critical` pauses non-security collectors).
     - `Inventory` (`Devices`, `Http`, `PersistenceMonitor`): once per 180s window unless event-triggered (`UsbDeviceMonitor` PnP transitions, browser extension queue, or `MIDWINDOW_PERSISTENCE_SCAN`).
     - `Memory` (`MemoryScanner`): once per 180s window unless `MIDWINDOW_MEMORY_SCAN` is armed by high-risk process/IOA events.
   - `collect_cycle` executes due collectors in parallel across up to **4 scoped worker threads**, then runs `SensorHealthCollector` last so cycle drop/lag counters are exact.
6. **Conditional Checkpointing (`checkpoint_interval_secs`, default `5s`)**: Only calls `spooler.save_open_window_checkpoint` when `dirty_seq != last_checkpoint_seq`, eliminating idle disk WAL churn.
7. **Single Outbound Sender (`run_unified_sender_loop`)**: Owns all network I/O (`WakeCritical`, `WakeRoutine`, `FlushOnce`, periodic `heartbeat_interval_secs`, and phase-aligned `180s` slot timer).

---

## 6. Wire Protocol, Compression, Crypto & Egress Profiles

### Serialization Pipeline (`shared/proto/*.proto` -> `src/transport/sender.rs`)
1. `CollectorResult` events (up to `1..=1000` per batch) are packaged into `TelemetryBatch` / `TelemetryBatchProto` with:
   - `agent_epoch` (UUID generated once per DB initialization) + strictly monotonic `(sequence_start, sequence_end)`
   - Optional `PiggybackedHeartbeatProto` (`cpu_percent`, `memory_mb`, `spool_queue_depth`, `config_version`)
   - Pending `TaskResultProto` results from recently executed control commands
2. Typed collectors map to dedicated Protobuf messages (`ProcessEvent`, `NetworkEvent`, `DnsEvent`, `FileEvent`, `RegistryEvent`, `KeystrokeDynamics`, `AlertPayload`), while remaining collectors use `GenericCollectorPayload { json_bytes }` (`TelemetryEventProto.oneof payload`).
3. Serialized batch bytes are compressed with **Zstd**, encrypted with either:
   - **`aes-256-gcm`**: 12-byte CSPRNG nonce + 32-byte shared/rotated key.
   - **`hpke`**: Ephemeral `x25519-dalek` ECDH against `hpke_server_pub_bytes` + `HKDF-SHA256` (`HPKE_KDF_SALT`, `HPKE_KDF_INFO_PREFIX`) -> `AES-256-GCM` with `HPKE_AAD`.
4. Wrapped into `WireEnvelopeProto` (or `WireEnvelope` JSON) enforcing `MAX_WIRE_BATCH_BYTES = 1_900_000` (under 2 MiB server limit) and `MAX_DECODED_BATCH_BYTES = 7_500_000`.

### Egress Profiles (`EgressProfile` in `src/core/config.rs` & `src/transport/sender.rs`)
- **`Default` Profile**: Low-latency enterprise mode. Dispatches `WakeCritical` batches immediately (rate-limited by `critical_lane_min_interval_ms`), drains state-cached routine batches via `WakeRoutine`, sends standalone heartbeats on `heartbeat_interval_secs`, flushes task results immediately, and drains backlog recovery windows on the 180s slot.
- **`Strict` Profile**: Bandwidth/firewall-constrained mode enforcing **at most 1 HTTP request per 180-second phase-offset slot (`enrollment_phase_offset_secs(endpoint_id)` in `[0, 179]`s)**. Piggybacks heartbeat + pending task results + sealed/recovery window batch into a single `WireEnvelopeProto` exchange (`POST /api/v1/ingest/batch`), which returns `BatchAck { control: BatchControlDirective { pending_tasks, policy_matrix, signature_hmac, config_update, throttle_hint } }`.

---

## 7. Control Plane & Self-Protection Architecture

### Server Endpoints Used (`src/transport/client.rs`)
- **First-Boot Enrollment**: `POST /api/v1/agents/register` (with `X-Enrollment-Token`, returns per-agent bearer credential persisted via `AgentConfig::rotate_credentials_on_disk`).
- **Telemetry Ingestion**: `POST /api/v1/ingest/batch` (or pooled WSS `/api/v1/ws/ingest` when `use_websocket_transport = true`).
- **Heartbeat & Control Polling**: `POST /api/agent/heartbeat` -> returns `pending_tasks` + `config_update` (`aes_key_base64`, `key_id`, `config_version`, `agent_token` rotated live in `SenderRuntimeState` and saved atomically to disk).
- **Task Lifecycle**: `POST /api/v1/agent/task-ack` (immediate receipt) -> HMAC verify + `task_ledger` dedup -> execute -> `POST /api/agent/task_result` (and piggybacked retry if offline).

### Implemented Control Commands (`src/control/mod.rs`)
1. `isolate_host` / `unisolate_host`: Windows Firewall containment (`netsh advfirewall`) keeping server IP whitelisted.
2. `lock_workstation`: Interactive WTS desktop lock.
3. `kill_process`: Terminates offending PID (`TerminateProcess`).
4. `create_shadow` / `rollback_directory`: Volume snapshot / directory backup restore.
5. `export_diagnostics`: Redacted config summary (`aes_key`, tokens replaced with booleans) + `EtwHealthSnapshot` + `SpoolHealthMetrics` + full `SourceDeclaration` manifest.
6. `apply_signed_policy`: Verifies and atomically persists `PolicyMatrix` (`policy_version`, `audit_only_mode`, channel DLP rules) and activates it live via `set_active_policy_matrix`.
7. `retrieve_case_evidence`: Time-bounded (`expires_at` RFC3339 check, mandatory `case_id` + `operator_id`) non-draining evidence pull (`diagnostics`, `file_metadata_hash`, `process_tree`).
8. `update_runtime_config`: Live updates `autonomous_containment_enabled`, `approved_usb_ids`, `keystroke_biometrics_enabled`, and `redact_command_lines` atomically in memory + persists cleanly to `agent_config.json`.

---

## 8. Blueprint: Adapting This Architecture to Build a Zeek-Style (or Other Domain) Agent

Because **~70% of `insiedr-agent` is domain-agnostic infrastructure** (`core/config`, `core/window`, `core/state_cache`, `core/governor`, `core/diagnostics`, `core/updater`, `crypto/*`, `protocol/envelope`, `spool/sqlite_spool`, `transport/*`, `control/*` HMAC ledger), building a **Zeek-style passive network traffic & protocol analyzer agent** (or cloud/IoT/OT telemetry agent) means **keeping the runtime spine untouched and swapping the acquisition/parser/response modules**.

### Side-by-Side Mapping: InsiEDR Agent -> Zeek-Style Network Sensor Agent

| Architectural Layer | `InsiEDR-agent` (Endpoint EDR) | Equivalent in a **Zeek-Style Network Sensor Agent** | Reuse Strategy |
| :--- | :--- | :--- | :--- |
| **Raw Acquisition Plane** | `src/etw/session.rs` (`ProcessTrace` pump -> `broadcast::Sender<EtwEvent>`) | `src/capture/session.rs`: Raw NIC capture pump (`AF_PACKET` TPACKETv3 / Npcap / `eBPF` ringbuf / DPDK / NetFlow listener) emitting `PacketSlice` or parsed L3/L4 frames onto a bounded `tokio::sync::broadcast` or `crossbeam` ring channel. | **Swap module** (keep exact Hub pattern + drop/lag counters!). |
| **Entity State Table** | `src/core/session.rs` (`ProcessRegistry`: maps PID + start time -> `ProcessInstance` GUID & user context) | `src/capture/conn_table.rs` (`FlowRegistry`: 5-tuple `(src_ip, dst_ip, src_port, dst_port, proto)` -> Zeek-style immutable `uid` string e.g. `C...`, timing, originator/responder byte counters, application protocol guess, TCP state machine, idle eviction timer). | **Swap struct** (keep TTL pruning + timestamp resolution pattern). |
| **Event & Feature Streams (`Collector`)** | 23 `Collector` impls (`logon`, `network`, `dns`, `process_watcher`, ...) emitting `CollectorResult` | **Zeek-style stream analyzers implementing the exact same `Collector` trait**: `conn` (`ConnLogCollector`), `dns` (`DnsAnalyzer`), `http` (`HttpAnalyzer`), `ssl`/`tls` (`TlsJa4Analyzer`), `smb`/`dce_rpc`, `ssh`, `smtp`, `files` (extracted file SHA-256 carver), `weird` (protocol anomalies), `capture_loss` (packet drop telemetry -> maps directly to `SensorHealth`!). | **Swap implementations; keep `Collector` trait & `CollectorId`**. |
| **Wire Schema (`shared/proto/`)** | `telemetry.proto` (`ProcessEvent`, `NetworkEvent`, `DnsEvent`, `FileEvent`, `GenericCollectorPayload`) | Keep `WireEnvelopeProto`, `TelemetryBatchProto`, `EventHeader`, `AlertPayload`, `NetworkEvent`, `DnsEvent`, `FileEvent`. Add Zeek-specific `oneof` payloads if desired (`TlsJa4Event`, `HttpTransactionEvent`, `SmbTreeEvent`) or send protocol arrays in `GenericCollectorPayload` initially for zero-friction iteration. | **95% Reuse** (extend `.proto` only where hot-path schema compression matters). |
| **Stateful Scripting / Notice Engine** | `src/engine/rules.rs` + `evaluator.rs` (`AutonomousEngine`: `IOA-001`..`IOA-006`) | `src/engine/notices.rs`: Zeek-style stateful detectors (C2 periodic beaconing detector, DGA / high-entropy DNS tunneling, self-signed/expired TLS JA4 anomaly, SMB lateral movement fan-out, SYN port-scan threshold, weird packet spikes) emitting `SecurityAlert` (`AlertPayload`) -> `crit_alert_tx` -> `WakeCritical`! | **Keep `AutonomousEngine` pipeline & critical lane; replace rule evaluators**. |
| **180s Windowing & Peak Retention** | `src/core/window.rs` (`WindowReducerState`: latches peaks per 180s `[start, end)` window) | Same `WindowReducerState` aggregating peak active flows, peak Mbps/pps, peak NXDOMAIN bursts, unique external ASNs/IPs, TLS JA4 cardinality, total TX/RX counters, and packet capture loss flags (`capture_loss_pct` mapped to `partial = true` + `gap_reasons`). | **90% Reuse** (update metric names inside `latch_metrics`). |
| **Privilege Separation (Broker vs Service)** | `insiedr-service.exe` (Session 0) + `insiedr-broker.exe` (Session >= 1 Desktop) over Named Pipe | **Untrusted Parser Sandbox + Privileged Capture/Control Parent**: Run raw socket/PCAP ring reader + OS firewall/NFQUEUE actions in a minimal privileged parent, and isolate untrusted L7 protocol dissectors (ASN.1/TLS/SMB/HTTP parsers) inside a locked-down unprivileged worker (`seccomp` / AppContainer) communicating over Unix domain socket or Named Pipe (`src/core/ipc.rs`). | **Reuse IPC security pattern** (inverted for parser sandboxing!). |
| **Control Plane (`src/control/`)** | `isolate_host`, `kill_process`, `retrieve_case_evidence`, `apply_signed_policy`, `update_runtime_config` | `apply_bpf_filter`, `update_watchlists` (malicious IPs/JA4/SNI/domains pushed live), `dump_pcap_ring` (time-bounded `retrieve_case_evidence` pulling recent ring-buffer PCAP slice), `block_flow_or_peer` (NFTables/eBPF XDP drop or firewall rule), `export_diagnostics`, `update_runtime_config`. | **Reuse HMAC verification + `task_ledger` + REST endpoints; swap OS action handlers**. |
| **Supervisor, Updates & Cross-Platform** | `insiedr-watchdog.exe` + `insiedr-updater.exe` + Windows Job Object + `DPAPI` | On Windows: keep both binaries verbatim. On Linux/BSD appliances: swap Job Object for `systemd` `CPUQuota=` / cgroups v2, swap DPAPI local spool key sealing (`src/crypto/dpapi.rs`) for TPM2 sealed key / root-only `0600` keyfile, and swap SCM checks in `updater` for `systemctl`. | **Reuse architecture; swap OS wrappers behind `#[cfg]`**. |

---

## 9. Step-by-Step Guide to Building a New Zeek-Style Agent From This Codebase

Follow this clean build sequence so the transport, durability, encryption, and control plane work on Day 1 while you iterate only on domain analyzers:

1. **Fork & Trim the Domain Layer**:
   - Keep `src/crypto/`, `src/protocol/`, `src/spool/`, `src/transport/`, `src/core/{config,state_cache,governor,diagnostics,updater}.rs`, and `src/control/mod.rs` (`sign_task` / `verify_task_signature` / `task_ledger`).
   - Empty `src/collectors/*` down to just `mod.rs`, `semantics.rs`, and `sensor_health.rs`.
2. **Define Your `CollectorId` Enum (`src/collectors/mod.rs`)**:
   - Replace endpoint IDs with domain streams (e.g., `Conn`, `Dns`, `Http`, `Ssl`, `Files`, `Notice`, `Weird`, `CaptureLoss`, `SensorHealth`, `WindowSummary`), preserving `CollectionTier` (`Routine` for streaming logs, `Inventory` for interface/BPF inventory), `InputMode`, `CapabilityState`, and `SourceDeclaration`.
3. **Implement the Streaming Capture Hub (Replacing `src/etw/`)**:
   - Spawn a dedicated OS capture thread (like `EtwSession::start()`) reading packets or socket/broker feeds into a bounded channel (`EtwCollectorHub`-style struct).
   - Track **`dropped_packets`**, **`ring_lagged`**, and **`last_packet_at`** atomically and feed them into `SensorHealthCollector` so silent blind spots are impossible.
   - Maintain a bounded `FlowTable` (like `ProcessRegistry`) keyed by normalized 5-tuple + flow start epoch, assigning stable unique flow IDs (`C...` Zeek UIDs) and evicting stale closed flows on every sender/checkpoint tick.
4. **Implement Protocol Parsers Under `Collector` + `Semantics`**:
   - Drain closed or interval-sampled records from `FlowTable` / protocol buffers during `collect_cycle` across the scoped worker pool.
   - Mark state/config/interface inventories as suppressible in `semantics.rs` (`TelemetryStateCache` skips unchanged payloads between `snapshot_interval_secs`), while marking real drained network flow/DNS/notice batches as **unsuppressible security events** (`has_security_events == true`) so zero transactions are deduplicated away.
5. **Wire Real-Time Notice Detection -> Critical Fast Path**:
   - Evaluate high-severity Zeek-style notices inline on the capture/parser stream (`AutonomousEngine` equivalent) and emit `SecurityAlert` onto `crit_alert_tx` -> `WakeCritical` (`BatchPriority::Critical`), giving sub-second alert delivery independent of the 180s rollup cadence.
6. **Tune High-Rate Memory & Spool Limits (`agent_config.json`)**:
   - Network sensors burst heavily under scans/floods: cap per-cycle `connections_sample` / event arrays, enforce `batch_max_events <= 1000` (`MAX_WIRE_BATCH_BYTES = 1_900_000`), configure `spool_high_watermark_percent` / `spool_critical_watermark_percent` so `should_collect_for_pressure` automatically pauses verbose metadata enrichment (`Inventory`) during backpressure while preserving `Notice`/`Alert` critical streams, and rely on `EgressProfile::Strict` phase-offset scheduling (`0..179s`) if deploying hundreds of sensors against one central collector.
7. **Add Domain Control Actions (`src/control/`)**:
   - Keep `apply_signed_policy` (for dynamic watchlist/detection thresholds), `update_runtime_config` (hot toggle capture filters/inspection flags), `export_diagnostics`, and `retrieve_case_evidence` (e.g., `"pcap_slice"` or `"flow_snapshot"`), and add signed domain mitigation tasks (e.g., `"update_bpf_filter"` or `"block_peer_ip"`).
8. **Verify Contract End-to-End Before Deployment**:
   - Reuse the protobuf cross-verification pattern (`tests/protobuf_serialization_test.rs` + `tests/cross_verify.rs`): prove your sensor's `WireEnvelopeProto` bytes decrypt cleanly in your central ingestion service, confirm zero admission rejections (`status` in `{"success", "failed", "critical", "unsupported"}`, valid UUID `batch_id`, `sequence_start <= sequence <= sequence_end`), and measure steady-state RSS, WAL write growth, and packet-loss behavior under synthetic traffic bursts.
