# InsiEDR Agent: Endpoint Telemetry & Threat Sensor

[![Rust](https://img.shields.io/badge/Rust-stable-B7410E.svg?style=flat&logo=rust)](https://www.rust-lang.org)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20%2F%20Server-0078D6.svg?style=flat&logo=windows)](https://microsoft.com)
[![Cryptography](https://img.shields.io/badge/Encryption-AES--256--GCM%20%2F%20HPKE-critical.svg)](https://en.wikipedia.org/wiki/Galois/Counter_Mode)
[![Server](https://img.shields.io/badge/Server-InsiEDR%20Central-green.svg)](https://github.com/soms36-DefSec/InsiEDR)

**InsiEDR Agent** is a lightweight, tamper-resistant endpoint telemetry sensor designed for Windows machines. It serves as the front-line collection layer for the [InsiEDR Ecosystem](https://github.com/soms36-DefSec/InsiEDR).

While conventional antivirus agents focus solely on static file signatures and known exploits, the InsiEDR Agent continuously tracks **user behavioral telemetry, authentication anomalies, file-system staging, hardware peripheral insertions, and exfiltration attempts**—encrypting all data at the endpoint before transmission to the central analysis server.

---

## 🏛️ System Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│                        Windows Endpoint Host                           │
│                                                                        │
│   ┌──────────────────────────────────────────────────────────────┐     │
│   │                  23 Telemetry Collectors                     │     │
│   │  • Logon & Lateral Movement    • Decoy / Honeytokens         │     │
│   │  • File Staging & USN Journal  • USB & Peripheral Devices    │     │
│   │  • HTTP & Network Outbound     • Process Tree & LSASS Monitor│     │
│   │  • Keystroke Dynamics          • Clipboard & Persistence     │     │
│   └──────────────────────────────┬───────────────────────────────┘     │
│                                  │ Normalized Event Vector             │
│                                  ▼                                     │
│   ┌──────────────────────────────────────────────────────────────┐     │
│   │             Local Encrypted Queue (Spooler)                  │     │
│   │   • Resilient SQLite/File Buffering during Network Outages   │     │
│   │   • Automatic Exponential Backoff & Retry Logic              │     │
│   └──────────────────────────────┬───────────────────────────────┘     │
│                                  │                                     │
│                                  ▼                                     │
│   ┌──────────────────────────────────────────────────────────────┐     │
│   │               Cryptographic Envelope Engine                  │     │
│   │   • Client-side AES-256-GCM / HPKE Zero-Trust Encryption     │     │
│   │   • Tamper-proof Payload Integrity & Agent Authentication    │     │
│   └──────────────────────────────┬───────────────────────────────┘     │
└──────────────────────────────────┼─────────────────────────────────────┘
                                   │ HTTPS / Encrypted JSON
                                   ▼
          ┌──────────────────────────────────────────────────┐
          │      InsiEDR Central Server (FastAPI / ASGI)     │
          │   Decryption ──> Multi-Stage ML ──> Dashboard    │
          └──────────────────────────────────────────────────┘
```

---

## 🔍 Telemetry Collectors

The agent includes 23 collectors (`src/collectors/`) grouped into core domains:

| Domain | Collector Module | Description |
| :--- | :--- | :--- |
| **Authentication & Access** | `logon.rs` | Monitors Windows Security Event Logs (Events 4624, 4625, 4634, 4672), tracks unique machines accessed, logon spikes, and off-hour activity. |
| **File System & Honeytokens** | `file_integrity.rs`, `usn.rs`, `decoy.rs` | Tracks mass file reads/modifications, USN journal changes, and triggers instant alerts upon access to planted honeytoken decoy files. |
| **Hardware & Peripherals** | `usb_devices.rs`, `data_movement.rs` | Inspects USB plug/unplug events, device class IDs, and unauthorized external storage connections. |
| **Network & Exfiltration** | `browser_history.rs`, `network.rs`, `dns.rs` | Evaluates HTTP upload bursts, connections to known cloud/file-sharing domains, and suspicious DNS requests. |
| **Process & Memory Internals** | `process_watcher.rs`, `lsass.rs`, `memory_scanner.rs` | Detects unauthorized process memory access targeting LSASS, anomalous child process trees, and credential harvesting tools. |
| **Behavioral Dynamics** | `keystroke_biometrics.rs`, `clipboard.rs` | Extracts privacy-preserving behavioral cadences (flight/dwell times) and tracks sensitive clipboard copy-paste bursts. |
| **Persistence & System State** | `persistence.rs`, `wmi_activity.rs` | Audits Run keys, startup folders, scheduled tasks, and anomalous WMI subscriptions. |

---

## 🛡️ Zero-Trust Security & Resilience

* **End-to-End Encryption**: Every telemetry payload is encrypted on the endpoint using **AES-256-GCM** (or **HPKE**) before leaving memory. The transmission channel operates under zero-trust assumptions.
* **Offline Spooling & Resilient Delivery**: If network connectivity to the central server is interrupted, telemetry is automatically stored in a local encrypted buffer (SQLite spool). When connectivity is restored, queued payloads are flushed in chronological order with rate limiting and exponential backoff.
* **Windows Service**: The sensor runs as the `InsiEDR` service under SCM. `insiedr-broker.exe` runs unprivileged in each user session.

---

## 🚀 Build & Install

Endpoints need only Windows 10/11 or Server 2016+ and network access to the InsiEDR server; nothing else is installed on them.

### Build
Needs Rust stable (MSVC toolchain) and the Visual Studio C++ Build Tools.
```powershell
cargo build --release --locked --workspace
```
CI builds the same binaries and publishes them, with the installer scripts, as the `unsigned-windows-agent` artifact.

### Install
From an elevated prompt in a folder holding the complete package (`unsigned-windows-agent`):
```cmd
install.bat --server-url https://your-server --aes-key "<BASE64_32_BYTE_KEY>" --agent-token "<AGENT_TOKEN>"
```
Remove it with `uninstall.bat`.

### Run in the foreground (development)
```powershell
.\target\release\insiedr-service.exe --console
.\target\release\insiedr-service.exe --once
```

---

## ⚙️ Configuration

The service reads `C:\ProgramData\InsiEDR\agent_config.json`; see `agent_config.json.example`. Generate a key per deployment and never commit it. Service output is kept in `C:\ProgramData\InsiEDR\logs\insiedr-service.log`.

---

## 🧪 Testing

```powershell
cargo test --locked --workspace
```

---

## 🔗 Related Repositories

* **[InsiEDR Central Server](https://github.com/soms36-DefSec/InsiEDR)** — The central FastAPI backend, multi-tier ML engine (Isolation Forest, XGBoost, RedRVFL), and React SOC analyst dashboard.
