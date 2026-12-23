use crate::core::window::{SealedWindowRecord, WindowReducerState};
use crate::crypto::aesgcm::AesGcmEngine;
use crate::protocol::heartbeat::TaskResultPayload;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, Connection, OptionalExtension, Result as SqlResult, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpoolPressure {
    Normal,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpoolHealthMetrics {
    pub queue_depth: usize,
    pub quarantined_count: usize,
    pub logical_bytes_used: usize,
    pub disk_bytes_used: usize,
    pub wal_bytes_used: usize,
    pub critical_reserve_bytes: usize,
    pub oldest_uncommitted_obs_age_secs: Option<f64>,
    pub oldest_unsent_batch_age_secs: Option<f64>,
    pub ack_receipt_count: usize,
}

pub struct SpooledRecord {
    pub id: i64,
    pub payload_id: String,
    pub envelope_json: String,
    pub wire_bytes: Option<Vec<u8>>,
    pub headers_json: String,
    pub retry_count: i32,
    /// ACK-dependent state to commit only after this exact envelope is accepted.
    /// Records written by older agents do not carry this metadata.
    pub state_json: Option<String>,
    /// Target ingest route: "legacy" (/api/logs) or "batch" (/api/v1/ingest/batch).
    pub endpoint_kind: String,
    pub expected_event_count: usize,
    pub sequence_start: u64,
    pub sequence_end: u64,
    pub member_window_ids_json: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredCursor {
    pub source_id: String,
    pub partition_key: String,
    pub generation: String,
    pub cursor_value: String,
    pub last_event_time: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct DecryptedObservation {
    pub id: i64,
    pub source_id: String,
    pub partition_key: String,
    pub source_record_id: String,
    pub occurred_at: String,
    pub observed_at: String,
    pub window_id: String,
    pub coverage_status: String,
    pub payload_json: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageGapRecord {
    pub id: i64,
    pub source_id: String,
    pub partition_key: String,
    pub gap_started_at: Option<String>,
    pub gap_ended_at: String,
    pub reason: String,
    pub window_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationCommitOutcome {
    Committed { obs_id: i64 },
    Duplicate,
}

pub struct ObservationInput<'a> {
    pub source_id: &'a str,
    pub partition_key: &'a str,
    pub source_record_id: &'a str,
    pub occurred_at: &'a str,
    pub observed_at: &'a str,
    pub window_id: &'a str,
    pub coverage_status: &'a str,
    pub payload_bytes: &'a [u8],
}

pub struct CursorUpdate<'a> {
    pub source_id: &'a str,
    pub partition_key: &'a str,
    pub generation: &'a str,
    pub cursor_value: &'a str,
    pub last_event_time: Option<&'a str>,
}

/// Rows nothing reads any more are kept this long for troubleshooting.
const DONE_RETENTION_DAYS: i64 = 7;
/// Batches the server permanently rejected.
const QUARANTINE_RETENTION_DAYS: i64 = 30;
/// Bounds each cleanup pass so it never holds the database for long.
const CLEANUP_ROWS_PER_PASS: i64 = 5_000;
/// Larger databases skip the startup check because it would delay the service start.
const STARTUP_CHECK_MAX_BYTES: u64 = 64 * 1024 * 1024;

pub struct SqliteSpooler {
    conn: Mutex<Connection>,
    db_path: Option<PathBuf>,
    _owner_lock: Option<File>,
    local_key: [u8; 32],
    max_records: usize,
    max_bytes: usize,
    recovery_reasons: Mutex<Vec<&'static str>>,
}

fn acquire_single_writer_lock(db_path: &Path) -> SqlResult<File> {
    let lock_path = db_path.with_extension("lock");
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Exclusive access across processes on Windows; OS auto-releases on crash/exit.
        opts.share_mode(0);
    }
    opts.open(&lock_path).map_err(|e| {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            Some(format!(
                "spool single-writer lock failed for {}: {e}",
                lock_path.display()
            )),
        )
    })
}

fn load_or_create_local_key(db_path: Option<&Path>) -> [u8; 32] {
    let Some(path) = db_path else {
        return [0x5A; 32];
    };
    let key_path = path.with_extension("key");
    if let Ok(blob) = std::fs::read(&key_path) {
        #[cfg(windows)]
        if let Ok(plain) = crate::crypto::dpapi::dpapi_unprotect(&blob) {
            if plain.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&plain);
                return key;
            }
        }
        #[cfg(not(windows))]
        if blob.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&blob);
            return key;
        }
    }

    if key_path.exists() {
        eprintln!(
            "[Spool] Local key is unreadable; keeping it as .key.unreadable and creating a new one"
        );
        let _ = std::fs::rename(&key_path, path_with_suffix(&key_path, ".unreadable"));
    }

    let mut raw = [0u8; 32];
    let rng = ring::rand::SystemRandom::new();
    if ring::rand::SecureRandom::fill(&rng, &mut raw).is_err() {
        raw = [0x5A; 32];
    }

    #[cfg(windows)]
    {
        if let Ok(protected) = crate::crypto::dpapi::dpapi_protect(&raw) {
            let _ = std::fs::write(&key_path, protected);
            return raw;
        }
    }
    let _ = std::fs::write(&key_path, raw);
    raw
}

fn rfc3339_days_ago(days: i64) -> String {
    (Utc::now() - ChronoDuration::days(days)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn is_corrupt(e: &rusqlite::Error) -> bool {
    matches!(
        e.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase)
    )
}

fn path_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Keeps the newest damaged database as `<db>.corrupt` for salvage and support.
fn move_aside(path: &Path) -> std::io::Result<PathBuf> {
    let damaged = path_with_suffix(path, ".corrupt");
    // The WAL moves first: a new database must never replay the old one's WAL.
    for suffix in ["-wal", "-shm", ""] {
        let from = path_with_suffix(path, suffix);
        let to = path_with_suffix(&damaged, suffix);
        if to.exists() {
            std::fs::remove_file(&to)?;
        }
        if from.exists() {
            std::fs::rename(&from, &to)?;
        }
    }
    Ok(damaged)
}

/// Copies whatever is still readable. Each table is independent, so one bad table loses only itself.
fn salvage(conn: &Connection, damaged: &Path) {
    if let Err(e) = conn.execute(
        "ATTACH DATABASE ?1 AS damaged",
        params![damaged.to_string_lossy()],
    ) {
        eprintln!("[Spool] Nothing could be read from the corrupt database: {e}");
        return;
    }
    // The ledger stops an already executed server task from running again.
    let _ = conn.execute_batch(crate::control::TASK_LEDGER_SCHEMA);
    for (table, cols) in [
        (
            "task_ledger",
            "task_id, command, status, exit_code, message, executed_at, expires_at",
        ),
        (
            "source_cursors",
            "source_id, partition_key, generation, cursor_value, last_event_time, updated_at",
        ),
        (
            "telemetry_spool",
            "payload_id, envelope_json, headers_json, priority, created_at, retry_count, state_json,
             endpoint_kind, quarantined, quarantine_reason, byte_len, expected_event_count,
             sequence_start, sequence_end, member_window_ids_json, wire_bytes",
        ),
        (
            "window_state",
            "window_id, endpoint_id, window_start_ms, window_end_ms, boot_generation, status, partial,
             journal_cutoff_obs_id, batch_id, state_nonce_b64, state_blob_b64, sealed_summary_json,
             updated_at, sealed_at",
        ),
    ] {
        let sql = format!(
            "INSERT OR IGNORE INTO main.{table} ({cols}) SELECT {cols} FROM damaged.{table} ORDER BY rowid"
        );
        match conn.execute(&sql, []) {
            Ok(n) => println!("[Spool] Salvaged {n} row(s) from {table}"),
            Err(e) => eprintln!("[Spool] Could not salvage {table}: {e}"),
        }
    }
    // A frozen window whose batch was lost has not been sent, so it is packed again.
    let _ = conn.execute(
        "UPDATE main.window_state SET status = 'sealed', batch_id = NULL
         WHERE status = 'frozen' AND batch_id NOT IN (SELECT payload_id FROM main.telemetry_spool)",
        [],
    );
    let _ = conn.execute("DETACH DATABASE damaged", []);
}

/// Opens the database, checks it and brings the schema up to date.
fn open_database(path: &Path) -> SqlResult<Connection> {
    let mut conn = Connection::open(path)?;

    // Enterprise SQLite Performance & Durability Configuration
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA busy_timeout = 5000;
         PRAGMA journal_size_limit = 67108864;",
    )?;

    if std::fs::metadata(path).is_ok_and(|m| m.len() <= STARTUP_CHECK_MAX_BYTES) {
        let check: String = conn.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
        if check != "ok" {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
                Some(check),
            ));
        }
    }

    // Serialize schema upgrades with other spool handles. Existing envelopes
    // remain replayable when upgrading from a schema without ACK metadata.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS telemetry_spool (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             payload_id TEXT UNIQUE NOT NULL,
             envelope_json TEXT NOT NULL,
             headers_json TEXT NOT NULL,
             priority INTEGER DEFAULT 1,
             created_at TEXT NOT NULL,
             retry_count INTEGER DEFAULT 0,
             state_json TEXT,
             endpoint_kind TEXT NOT NULL DEFAULT 'legacy',
             quarantined INTEGER NOT NULL DEFAULT 0,
             quarantine_reason TEXT,
             byte_len INTEGER NOT NULL DEFAULT 0,
             expected_event_count INTEGER NOT NULL DEFAULT 0,
             sequence_start INTEGER NOT NULL DEFAULT 0,
             sequence_end INTEGER NOT NULL DEFAULT 0,
             member_window_ids_json TEXT,
             wire_bytes BLOB
         );

         CREATE TABLE IF NOT EXISTS agent_meta (
             name TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS source_cursors (
             source_id TEXT NOT NULL,
             partition_key TEXT NOT NULL,
             generation TEXT NOT NULL,
             cursor_value TEXT NOT NULL,
             last_event_time TEXT,
             updated_at TEXT NOT NULL,
             PRIMARY KEY (source_id, partition_key)
         );

         CREATE TABLE IF NOT EXISTS observations (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             source_id TEXT NOT NULL,
             partition_key TEXT NOT NULL,
             source_record_id TEXT NOT NULL,
             occurred_at TEXT NOT NULL,
             observed_at TEXT NOT NULL,
             window_id TEXT NOT NULL,
             coverage_status TEXT NOT NULL,
             sealed_nonce_b64 TEXT NOT NULL,
             sealed_payload_b64 TEXT NOT NULL,
             created_at TEXT NOT NULL,
             UNIQUE (source_id, partition_key, source_record_id)
         );

         CREATE TABLE IF NOT EXISTS window_state (
             window_id TEXT PRIMARY KEY,
             endpoint_id TEXT NOT NULL,
             window_start_ms INTEGER NOT NULL,
             window_end_ms INTEGER NOT NULL,
             boot_generation INTEGER NOT NULL,
             status TEXT NOT NULL DEFAULT 'open',
             partial INTEGER NOT NULL DEFAULT 0,
             journal_cutoff_obs_id INTEGER NOT NULL DEFAULT 0,
             batch_id TEXT,
             state_nonce_b64 TEXT NOT NULL,
             state_blob_b64 TEXT NOT NULL,
             sealed_summary_json TEXT,
             updated_at TEXT NOT NULL,
             sealed_at TEXT
         );

         CREATE TABLE IF NOT EXISTS ack_receipts (
             batch_id TEXT PRIMARY KEY,
             endpoint_id TEXT NOT NULL,
             accepted_events INTEGER NOT NULL,
             sequence_start INTEGER NOT NULL,
             sequence_end INTEGER NOT NULL,
             acked_at TEXT NOT NULL,
             expires_at TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS coverage_gaps (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             source_id TEXT NOT NULL,
             partition_key TEXT NOT NULL,
             gap_started_at TEXT,
             gap_ended_at TEXT NOT NULL,
             reason TEXT NOT NULL,
             window_id TEXT,
             reported INTEGER NOT NULL DEFAULT 0,
             created_at TEXT NOT NULL
         );

         CREATE INDEX IF NOT EXISTS idx_spool_created ON telemetry_spool(created_at);
         CREATE INDEX IF NOT EXISTS idx_spool_priority ON telemetry_spool(priority DESC, id ASC);
         CREATE INDEX IF NOT EXISTS idx_obs_window ON observations(window_id, id);
         CREATE INDEX IF NOT EXISTS idx_window_status ON window_state(status, window_start_ms);
         CREATE INDEX IF NOT EXISTS idx_receipts_expires ON ack_receipts(expires_at);
         CREATE INDEX IF NOT EXISTS idx_gaps_unreported ON coverage_gaps(reported, id);",
    )?;

    let existing_cols = {
        let mut stmt = tx.prepare("PRAGMA table_info(telemetry_spool)")?;
        let columns = stmt.query_map([], |row| row.get::<_, String>(1))?;
        let mut set = std::collections::HashSet::new();
        for column in columns {
            set.insert(column?);
        }
        set
    };
    for (col, ddl) in [
        ("state_json", "ALTER TABLE telemetry_spool ADD COLUMN state_json TEXT;"),
        ("endpoint_kind", "ALTER TABLE telemetry_spool ADD COLUMN endpoint_kind TEXT NOT NULL DEFAULT 'legacy';"),
        ("quarantined", "ALTER TABLE telemetry_spool ADD COLUMN quarantined INTEGER NOT NULL DEFAULT 0;"),
        ("quarantine_reason", "ALTER TABLE telemetry_spool ADD COLUMN quarantine_reason TEXT;"),
        ("byte_len", "ALTER TABLE telemetry_spool ADD COLUMN byte_len INTEGER NOT NULL DEFAULT 0;"),
        ("expected_event_count", "ALTER TABLE telemetry_spool ADD COLUMN expected_event_count INTEGER NOT NULL DEFAULT 0;"),
        ("sequence_start", "ALTER TABLE telemetry_spool ADD COLUMN sequence_start INTEGER NOT NULL DEFAULT 0;"),
        ("sequence_end", "ALTER TABLE telemetry_spool ADD COLUMN sequence_end INTEGER NOT NULL DEFAULT 0;"),
        ("member_window_ids_json", "ALTER TABLE telemetry_spool ADD COLUMN member_window_ids_json TEXT;"),
        ("wire_bytes", "ALTER TABLE telemetry_spool ADD COLUMN wire_bytes BLOB;"),
    ] {
        if !existing_cols.contains(col) {
            tx.execute_batch(ddl)?;
        }
    }
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_spool_active_priority
         ON telemetry_spool(quarantined, priority DESC, id ASC);",
    )?;

    let existing_epoch: Option<String> = tx
        .query_row(
            "SELECT value FROM agent_meta WHERE name = 'agent_epoch'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if existing_epoch.is_none() {
        let epoch = uuid::Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO agent_meta (name, value) VALUES ('agent_epoch', ?1)",
            params![epoch],
        )?;
    }
    tx.execute(
        "INSERT OR IGNORE INTO agent_meta (name, value) VALUES ('next_sequence', '1')",
        [],
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO agent_meta (name, value) VALUES ('boot_generation', '0')",
        [],
    )?;
    tx.commit()?;
    Ok(conn)
}

impl SqliteSpooler {
    /// A panicking collector must not block the spool for the rest of the process.
    /// An unfinished transaction is rolled back when it is dropped.
    fn db(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What was lost or recovered since the last call, for the open window's gap reasons.
    pub fn take_recovery_reasons(&self) -> Vec<&'static str> {
        std::mem::take(
            &mut *self
                .recovery_reasons
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        )
    }

    pub fn new<P: AsRef<Path>>(db_path: P, max_records: usize) -> SqlResult<Self> {
        let path_ref = db_path.as_ref();
        let is_memory = path_ref == Path::new(":memory:");

        if !is_memory {
            if let Some(parent) = path_ref.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
        }

        let owner_lock = if !is_memory {
            Some(acquire_single_writer_lock(path_ref)?)
        } else {
            None
        };

        let mut recovery_reasons = Vec::new();
        let conn = match open_database(path_ref) {
            Err(e) if !is_memory && is_corrupt(&e) => {
                eprintln!(
                    "[Spool] Database is corrupt ({e}); moving it aside and starting a new one"
                );
                let damaged = move_aside(path_ref).map_err(|io| {
                    eprintln!("[Spool] Could not move the corrupt database: {io}");
                    e
                })?;
                let conn = open_database(path_ref)?;
                salvage(&conn, &damaged);
                recovery_reasons.push("spool_database_recovered");
                conn
            }
            other => other?,
        };

        let db_opt = if is_memory {
            None
        } else {
            Some(path_ref.to_path_buf())
        };
        let local_key = load_or_create_local_key(db_opt.as_deref());

        Ok(Self {
            conn: Mutex::new(conn),
            db_path: db_opt,
            _owner_lock: owner_lock,
            local_key,
            max_records,
            max_bytes: 1024 * 1024 * 1024,
            recovery_reasons: Mutex::new(recovery_reasons),
        })
    }

    pub fn with_byte_budget(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    pub fn with_local_key(mut self, key: [u8; 32]) -> Self {
        self.local_key = key;
        self
    }

    fn encrypt_local(&self, plaintext: &[u8]) -> SqlResult<(String, String)> {
        let engine = AesGcmEngine::new(&self.local_key).map_err(|e| {
            rusqlite::Error::InvalidParameterName(format!("spool encryption init error: {e}"))
        })?;
        engine.encrypt(plaintext).map_err(|e| {
            rusqlite::Error::InvalidParameterName(format!("spool encryption error: {e}"))
        })
    }

    fn decrypt_local(&self, nonce_b64: &str, cipher_b64: &str) -> SqlResult<Vec<u8>> {
        let engine = AesGcmEngine::new(&self.local_key).map_err(|e| {
            rusqlite::Error::InvalidParameterName(format!("spool decryption init error: {e}"))
        })?;
        engine.decrypt(nonce_b64, cipher_b64).map_err(|e| {
            rusqlite::Error::InvalidParameterName(format!("spool decryption error: {e}"))
        })
    }

    /// Detects OS boot transitions across restarts and advances `boot_generation`.
    pub fn init_boot_generation(&self, current_boot_time_secs: i64) -> SqlResult<u64> {
        let mut conn = self.db();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prev_gen: u64 = tx
            .query_row(
                "SELECT value FROM agent_meta WHERE name = 'boot_generation'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let prev_boot_time: Option<i64> = tx
            .query_row(
                "SELECT value FROM agent_meta WHERE name = 'last_boot_time_secs'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| s.parse().ok());

        let new_gen = match prev_boot_time {
            Some(prev_bt) if (current_boot_time_secs - prev_bt).abs() <= 30 && prev_gen > 0 => {
                prev_gen
            }
            _ => prev_gen.saturating_add(1),
        };
        tx.execute(
            "INSERT INTO agent_meta (name, value) VALUES ('boot_generation', ?1)
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            params![new_gen.to_string()],
        )?;
        tx.execute(
            "INSERT INTO agent_meta (name, value) VALUES ('last_boot_time_secs', ?1)
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            params![current_boot_time_secs.to_string()],
        )?;
        tx.commit()?;
        Ok(new_gen)
    }

    /// Task results waiting for the server, encrypted because they can contain case evidence.
    pub fn save_task_results(&self, results: &[TaskResultPayload]) -> SqlResult<()> {
        if results.is_empty() {
            self.db().execute(
                "DELETE FROM agent_meta WHERE name = 'pending_task_results'",
                [],
            )?;
            return Ok(());
        }
        let plain = serde_json::to_vec(results).map_err(|e| {
            rusqlite::Error::InvalidParameterName(format!("task results serialize error: {e}"))
        })?;
        let (nonce, cipher) = self.encrypt_local(&plain)?;
        self.db().execute(
            "INSERT INTO agent_meta (name, value) VALUES ('pending_task_results', ?1)
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            params![format!("{nonce}:{cipher}")],
        )?;
        Ok(())
    }

    /// Empty if nothing is waiting or the stored results cannot be read any more.
    pub fn load_task_results(&self) -> Vec<TaskResultPayload> {
        let stored: Option<String> = self
            .db()
            .query_row(
                "SELECT value FROM agent_meta WHERE name = 'pending_task_results'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or_default();
        stored
            .as_deref()
            .and_then(|value| value.split_once(':'))
            .and_then(|(nonce, cipher)| self.decrypt_local(nonce, cipher).ok())
            .and_then(|plain| serde_json::from_slice(&plain).ok())
            .unwrap_or_default()
    }

    pub fn ensure_epoch(&self) -> SqlResult<String> {
        let conn = self.db();
        conn.query_row(
            "SELECT value FROM agent_meta WHERE name = 'agent_epoch'",
            [],
            |row| row.get(0),
        )
    }

    /// Atomically reserves a monotonic [start_seq, start_seq + count - 1] range for this agent_epoch.
    pub fn reserve_sequence_range(&self, count: u64) -> SqlResult<(String, u64)> {
        let count = count.max(1);
        let mut conn = self.db();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let epoch: String = tx.query_row(
            "SELECT value FROM agent_meta WHERE name = 'agent_epoch'",
            [],
            |row| row.get(0),
        )?;
        let cur_raw: String = tx.query_row(
            "SELECT value FROM agent_meta WHERE name = 'next_sequence'",
            [],
            |row| row.get(0),
        )?;
        let start_seq = cur_raw.parse::<u64>().unwrap_or(1);
        let next_seq = start_seq.saturating_add(count);
        tx.execute(
            "UPDATE agent_meta SET value = ?1 WHERE name = 'next_sequence'",
            params![next_seq.to_string()],
        )?;
        tx.commit()?;
        Ok((epoch, start_seq))
    }

    /// Boundary 1: Atomically persists an encrypted observation (deduplicated by source identity),
    /// advances the contiguous source cursor, and optionally records a coverage gap in ONE transaction.
    pub fn commit_observation_with_cursor(
        &self,
        obs: Option<&ObservationInput<'_>>,
        cursor: &CursorUpdate<'_>,
        gap: Option<(
            &str,         /* window_id */
            Option<&str>, /* started_at */
            &str,         /* ended_at */
            &str,         /* reason */
        )>,
    ) -> SqlResult<ObservationCommitOutcome> {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let sealed_pair = if let Some(o) = obs {
            Some(self.encrypt_local(o.payload_bytes)?)
        } else {
            None
        };

        let mut conn = self.db();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let mut outcome = ObservationCommitOutcome::Duplicate;
        if let (Some(o), Some((nonce_b64, payload_b64))) = (obs, sealed_pair) {
            let existing: Option<i64> = tx
                .query_row(
                    "SELECT id FROM observations
                     WHERE source_id = ?1 AND partition_key = ?2 AND source_record_id = ?3",
                    params![o.source_id, o.partition_key, o.source_record_id],
                    |r| r.get(0),
                )
                .optional()?;
            if existing.is_none() {
                tx.execute(
                    "INSERT INTO observations
                     (source_id, partition_key, source_record_id, occurred_at, observed_at,
                      window_id, coverage_status, sealed_nonce_b64, sealed_payload_b64, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        o.source_id,
                        o.partition_key,
                        o.source_record_id,
                        o.occurred_at,
                        o.observed_at,
                        o.window_id,
                        o.coverage_status,
                        nonce_b64,
                        payload_b64,
                        now,
                    ],
                )?;
                let obs_id = tx.last_insert_rowid();
                outcome = ObservationCommitOutcome::Committed { obs_id };
            }
        }

        tx.execute(
            "INSERT INTO source_cursors
             (source_id, partition_key, generation, cursor_value, last_event_time, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(source_id, partition_key) DO UPDATE SET
                 generation = excluded.generation,
                 cursor_value = excluded.cursor_value,
                 last_event_time = COALESCE(excluded.last_event_time, source_cursors.last_event_time),
                 updated_at = excluded.updated_at",
            params![
                cursor.source_id,
                cursor.partition_key,
                cursor.generation,
                cursor.cursor_value,
                cursor.last_event_time,
                now,
            ],
        )?;

        if let Some((window_id, started_at, ended_at, reason)) = gap {
            tx.execute(
                "INSERT INTO coverage_gaps
                 (source_id, partition_key, gap_started_at, gap_ended_at, reason, window_id, reported, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
                params![
                    cursor.source_id,
                    cursor.partition_key,
                    started_at,
                    ended_at,
                    reason,
                    window_id,
                    now,
                ],
            )?;
        }

        tx.commit()?;
        Ok(outcome)
    }

    pub fn load_cursor(
        &self,
        source_id: &str,
        partition_key: &str,
    ) -> SqlResult<Option<StoredCursor>> {
        let conn = self.db();
        conn.query_row(
            "SELECT source_id, partition_key, generation, cursor_value, last_event_time, updated_at
             FROM source_cursors WHERE source_id = ?1 AND partition_key = ?2",
            params![source_id, partition_key],
            |r| {
                Ok(StoredCursor {
                    source_id: r.get(0)?,
                    partition_key: r.get(1)?,
                    generation: r.get(2)?,
                    cursor_value: r.get(3)?,
                    last_event_time: r.get(4)?,
                    updated_at: r.get(5)?,
                })
            },
        )
        .optional()
    }

    pub fn list_observations_after(
        &self,
        after_obs_id: i64,
        window_id: Option<&str>,
    ) -> SqlResult<Vec<DecryptedObservation>> {
        let conn = self.db();
        let rows_raw: Vec<(
            i64,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
        )> = if let Some(wid) = window_id {
            let mut stmt = conn.prepare(
                    "SELECT id, source_id, partition_key, source_record_id, occurred_at,
                            observed_at, window_id, coverage_status, sealed_nonce_b64, sealed_payload_b64
                     FROM observations WHERE id > ?1 AND window_id = ?2 ORDER BY id ASC",
                )?;
            let mapped = stmt.query_map(params![after_obs_id, wid], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            })?;
            mapped.collect::<SqlResult<Vec<_>>>()?
        } else {
            let mut stmt = conn.prepare(
                    "SELECT id, source_id, partition_key, source_record_id, occurred_at,
                            observed_at, window_id, coverage_status, sealed_nonce_b64, sealed_payload_b64
                     FROM observations WHERE id > ?1 ORDER BY id ASC",
                )?;
            let mapped = stmt.query_map(params![after_obs_id], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            })?;
            mapped.collect::<SqlResult<Vec<_>>>()?
        };

        let mut out = Vec::with_capacity(rows_raw.len());
        for (
            id,
            source_id,
            partition_key,
            source_record_id,
            occurred_at,
            observed_at,
            wid,
            cov,
            nonce,
            cipher,
        ) in rows_raw
        {
            let plain = self.decrypt_local(&nonce, &cipher)?;
            let payload_json = serde_json::from_slice(&plain).unwrap_or(serde_json::Value::Null);
            out.push(DecryptedObservation {
                id,
                source_id,
                partition_key,
                source_record_id,
                occurred_at,
                observed_at,
                window_id: wid,
                coverage_status: cov,
                payload_json,
            });
        }
        Ok(out)
    }

    pub fn record_coverage_gap(
        &self,
        source_id: &str,
        partition_key: &str,
        started_at: Option<&str>,
        ended_at: &str,
        reason: &str,
        window_id: Option<&str>,
    ) -> SqlResult<()> {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let conn = self.db();
        conn.execute(
            "INSERT INTO coverage_gaps
             (source_id, partition_key, gap_started_at, gap_ended_at, reason, window_id, reported, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
            params![source_id, partition_key, started_at, ended_at, reason, window_id, now],
        )?;
        Ok(())
    }

    pub fn list_unreported_gaps(&self) -> SqlResult<Vec<CoverageGapRecord>> {
        let conn = self.db();
        let mut stmt = conn.prepare(
            "SELECT id, source_id, partition_key, gap_started_at, gap_ended_at, reason, window_id
             FROM coverage_gaps WHERE reported = 0 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(CoverageGapRecord {
                id: r.get(0)?,
                source_id: r.get(1)?,
                partition_key: r.get(2)?,
                gap_started_at: r.get(3)?,
                gap_ended_at: r.get(4)?,
                reason: r.get(5)?,
                window_id: r.get(6)?,
            })
        })?;
        rows.collect()
    }

    /// Boundary 2a: Saves the open window reducer checkpoint encrypted in SQLite.
    pub fn save_open_window_checkpoint(&self, state: &WindowReducerState) -> SqlResult<()> {
        let state_bytes = serde_json::to_vec(state).map_err(|e| {
            rusqlite::Error::InvalidParameterName(format!("window state serialize error: {e}"))
        })?;
        let (nonce_b64, blob_b64) = self.encrypt_local(&state_bytes)?;
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut conn = self.db();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO window_state
             (window_id, endpoint_id, window_start_ms, window_end_ms, boot_generation, status,
              partial, journal_cutoff_obs_id, state_nonce_b64, state_blob_b64, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'open', ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(window_id) DO UPDATE SET
                 boot_generation = excluded.boot_generation,
                 partial = excluded.partial,
                 journal_cutoff_obs_id = excluded.journal_cutoff_obs_id,
                 state_nonce_b64 = excluded.state_nonce_b64,
                 state_blob_b64 = excluded.state_blob_b64,
                 updated_at = excluded.updated_at
             WHERE window_state.status = 'open'",
            params![
                state.window_id,
                state.endpoint_id,
                state.bounds.start_unix_ms,
                state.bounds.end_unix_ms,
                state.boot_generation as i64,
                i32::from(state.partial),
                state.journal_cutoff_obs_id,
                nonce_b64,
                blob_b64,
                now,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Boundary 2b: Atomically seals a completed/partial window as immutable and optionally opens its successor.
    pub fn seal_window_atomic(
        &self,
        sealed: &SealedWindowRecord,
        final_state: &WindowReducerState,
        next_open: Option<&WindowReducerState>,
    ) -> SqlResult<()> {
        let final_bytes = serde_json::to_vec(final_state).map_err(|e| {
            rusqlite::Error::InvalidParameterName(format!("window state serialize error: {e}"))
        })?;
        let (final_nonce, final_blob) = self.encrypt_local(&final_bytes)?;
        let summary = serde_json::to_vec(&sealed.summary_payload).map_err(|e| {
            rusqlite::Error::InvalidParameterName(format!("window summary serialize error: {e}"))
        })?;
        let (nonce, ciphertext) = self.encrypt_local(&summary)?;
        let summary_json = format!("enc1:{nonce}:{ciphertext}");

        let next_sealed = if let Some(next) = next_open {
            let next_bytes = serde_json::to_vec(next).map_err(|e| {
                rusqlite::Error::InvalidParameterName(format!("next window serialize error: {e}"))
            })?;
            Some((next, self.encrypt_local(&next_bytes)?))
        } else {
            None
        };

        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut conn = self.db();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO window_state
             (window_id, endpoint_id, window_start_ms, window_end_ms, boot_generation, status,
              partial, journal_cutoff_obs_id, state_nonce_b64, state_blob_b64, sealed_summary_json,
              updated_at, sealed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'sealed', ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(window_id) DO UPDATE SET
                 status = 'sealed',
                 partial = excluded.partial,
                 journal_cutoff_obs_id = excluded.journal_cutoff_obs_id,
                 state_nonce_b64 = excluded.state_nonce_b64,
                 state_blob_b64 = excluded.state_blob_b64,
                 sealed_summary_json = excluded.sealed_summary_json,
                 updated_at = excluded.updated_at,
                 sealed_at = excluded.sealed_at
             WHERE window_state.status = 'open'",
            params![
                sealed.window_id,
                sealed.endpoint_id,
                sealed.bounds.start_unix_ms,
                sealed.bounds.end_unix_ms,
                sealed.boot_generation as i64,
                i32::from(sealed.partial),
                final_state.journal_cutoff_obs_id,
                final_nonce,
                final_blob,
                summary_json,
                now,
                sealed.sealed_at,
            ],
        )?;

        if let Some((next, (next_nonce, next_blob))) = next_sealed {
            tx.execute(
                "INSERT OR IGNORE INTO window_state
                 (window_id, endpoint_id, window_start_ms, window_end_ms, boot_generation, status,
                  partial, journal_cutoff_obs_id, state_nonce_b64, state_blob_b64, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'open', ?6, ?7, ?8, ?9, ?10)",
                params![
                    next.window_id,
                    next.endpoint_id,
                    next.bounds.start_unix_ms,
                    next.bounds.end_unix_ms,
                    next.boot_generation as i64,
                    i32::from(next.partial),
                    next.journal_cutoff_obs_id,
                    next_nonce,
                    next_blob,
                    now,
                ],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    /// An open window that cannot be decrypted (lost key) is set aside, so it never blocks startup.
    pub fn load_latest_open_window(&self) -> SqlResult<Option<WindowReducerState>> {
        loop {
            let row: Option<(String, String, String)> = self
                .db()
                .query_row(
                    "SELECT window_id, state_nonce_b64, state_blob_b64
                     FROM window_state WHERE status = 'open'
                     ORDER BY window_start_ms DESC LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((window_id, nonce, blob)) = row else {
                return Ok(None);
            };
            let decoded: Result<WindowReducerState, String> = self
                .decrypt_local(&nonce, &blob)
                .map_err(|e| e.to_string())
                .and_then(|plain| serde_json::from_slice(&plain).map_err(|e| e.to_string()));
            match decoded {
                Ok(state) => return Ok(Some(state)),
                Err(e) => {
                    eprintln!(
                        "[Spool] Open window {window_id} is unreadable and was set aside: {e}"
                    );
                    self.db().execute(
                        "UPDATE window_state SET status = 'unreadable', updated_at = ?2 WHERE window_id = ?1",
                        params![window_id, rfc3339_days_ago(0)],
                    )?;
                    self.recovery_reasons
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push("open_window_unreadable");
                }
            }
        }
    }

    /// Older sealed rows contain a JSON object. New rows reuse the spool's local encryption.
    fn decode_window_summary(&self, stored: &str) -> SqlResult<serde_json::Value> {
        let plaintext;
        let bytes = if let Some(encrypted) = stored.strip_prefix("enc1:") {
            let (nonce, ciphertext) = encrypted.split_once(':').ok_or_else(|| {
                rusqlite::Error::InvalidParameterName("malformed encrypted window summary".into())
            })?;
            plaintext = self.decrypt_local(nonce, ciphertext)?;
            plaintext.as_slice()
        } else {
            stored.as_bytes()
        };
        serde_json::from_slice(bytes).map_err(|e| {
            rusqlite::Error::InvalidParameterName(format!("window summary decode error: {e}"))
        })
    }

    pub fn list_windows_by_status(
        &self,
        status: &str,
        limit: usize,
    ) -> SqlResult<Vec<(String, serde_json::Value)>> {
        let conn = self.db();
        let mut stmt = conn.prepare(
            "SELECT window_id, COALESCE(sealed_summary_json, '{}')
             FROM window_state WHERE status = ?1
             ORDER BY window_start_ms ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![status, limit], |r| {
            let wid: String = r.get(0)?;
            let raw: String = r.get(1)?;
            let val = self.decode_window_summary(&raw)?;
            Ok((wid, val))
        })?;
        rows.collect()
    }

    fn critical_reserve_limits(&self) -> (usize, usize) {
        if self.max_records >= 10 && self.max_bytes >= 1024 {
            (self.max_records / 10, self.max_bytes / 10)
        } else {
            (0, 0)
        }
    }

    /// Boundary 3: Atomically checks spool budget (reserving headroom for critical alerts),
    /// reserves `[seq_start, seq_start + event_count - 1]`, invokes `build_wire(epoch, seq_start)`
    /// to freeze immutable envelope bytes, binds `member_window_ids`, and enqueues into `telemetry_spool`.
    pub fn freeze_batch_atomic<F>(
        &self,
        batch_id: &str,
        event_count: usize,
        priority: i32,
        member_window_ids: &[String],
        state_json: Option<&str>,
        build_wire: F,
    ) -> SqlResult<(String, u64, u64)>
    where
        F: FnOnce(&str, u64) -> Result<(String, String), String>,
    {
        self.freeze_batch_atomic_wire(
            batch_id,
            event_count,
            priority,
            member_window_ids,
            state_json,
            |epoch, seq_start| {
                let (env_json, hdr_json) = build_wire(epoch, seq_start)?;
                Ok((env_json.into_bytes(), false, hdr_json))
            },
        )
    }

    /// Binary-aware batch freeze supporting Protobuf (`is_binary = true`) and JSON (`is_binary = false`) wire envelopes.
    pub fn freeze_batch_atomic_wire<F>(
        &self,
        batch_id: &str,
        event_count: usize,
        priority: i32,
        member_window_ids: &[String],
        state_json: Option<&str>,
        build_wire: F,
    ) -> SqlResult<(String, u64, u64)>
    where
        F: FnOnce(&str, u64) -> Result<(Vec<u8>, bool, String), String>,
    {
        self.freeze_wire_for_endpoint(
            batch_id,
            event_count,
            priority,
            member_window_ids,
            state_json,
            true,
            build_wire,
        )
    }

    pub(crate) fn freeze_wire_for_endpoint<F>(
        &self,
        batch_id: &str,
        event_count: usize,
        priority: i32,
        member_window_ids: &[String],
        state_json: Option<&str>,
        use_batch_ingest: bool,
        build_wire: F,
    ) -> SqlResult<(String, u64, u64)>
    where
        F: FnOnce(&str, u64) -> Result<(Vec<u8>, bool, String), String>,
    {
        let count_u64 = (event_count as u64).max(1);
        let mut conn = self.db();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let (active_count, used_bytes): (usize, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(byte_len), 0) FROM telemetry_spool WHERE quarantined = 0",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        let (reserve_rows, reserve_bytes) = self.critical_reserve_limits();
        let effective_max_rows = if priority < 2 {
            self.max_records.saturating_sub(reserve_rows)
        } else {
            self.max_records
        };
        let effective_max_bytes = if priority < 2 {
            self.max_bytes.saturating_sub(reserve_bytes)
        } else {
            self.max_bytes
        };

        if active_count >= effective_max_rows || (used_bytes as usize) >= effective_max_bytes {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
                Some(
                    "telemetry spool capacity/reserve reached; unacknowledged records preserved"
                        .into(),
                ),
            ));
        }

        let epoch: String = tx.query_row(
            "SELECT value FROM agent_meta WHERE name = 'agent_epoch'",
            [],
            |row| row.get(0),
        )?;
        let cur_raw: String = tx.query_row(
            "SELECT value FROM agent_meta WHERE name = 'next_sequence'",
            [],
            |row| row.get(0),
        )?;
        let seq_start = cur_raw.parse::<u64>().unwrap_or(1);
        let seq_end = seq_start.saturating_add(count_u64).saturating_sub(1);
        let next_seq = seq_end.saturating_add(1);

        let (wire_payload, is_binary, headers_json) =
            build_wire(&epoch, seq_start).map_err(|msg| {
                rusqlite::Error::InvalidParameterName(format!(
                    "freeze_batch build_wire error: {msg}"
                ))
            })?;

        let record_bytes = wire_payload.len() + headers_json.len();
        if active_count >= effective_max_rows
            || (used_bytes as usize).saturating_add(record_bytes) > effective_max_bytes
        {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
                Some(
                    "telemetry spool byte budget exceeded during freeze; sequence NOT burned"
                        .into(),
                ),
            ));
        }

        let (envelope_json, wire_blob): (String, Option<Vec<u8>>) = if is_binary {
            (String::new(), Some(wire_payload))
        } else {
            let txt = String::from_utf8(wire_payload).map_err(|e| {
                rusqlite::Error::InvalidParameterName(format!("non-UTF8 JSON envelope: {e}"))
            })?;
            (txt, None)
        };

        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let member_json = if member_window_ids.is_empty() {
            None
        } else {
            Some(serde_json::to_string(member_window_ids).unwrap_or_else(|_| "[]".into()))
        };

        tx.execute(
            "UPDATE agent_meta SET value = ?1 WHERE name = 'next_sequence'",
            params![next_seq.to_string()],
        )?;
        tx.execute(
            "INSERT INTO telemetry_spool
             (payload_id, envelope_json, headers_json, priority, created_at, retry_count,
              state_json, endpoint_kind, quarantined, byte_len, expected_event_count,
              sequence_start, sequence_end, member_window_ids_json, wire_bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?13, 0, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                batch_id,
                envelope_json,
                headers_json,
                priority,
                now,
                state_json,
                record_bytes as i64,
                event_count as i64,
                seq_start as i64,
                seq_end as i64,
                member_json,
                wire_blob,
                if use_batch_ingest { "batch" } else { "legacy" },
            ],
        )?;

        for wid in member_window_ids {
            let claimed = tx.execute(
                "UPDATE window_state SET status = 'frozen', batch_id = ?1, updated_at = ?2
                 WHERE window_id = ?3 AND status = 'sealed'",
                params![batch_id, now, wid],
            )?;
            if claimed != 1 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
        }

        tx.commit()?;
        Ok((epoch, seq_start, seq_end))
    }

    /// Boundary 5: Atomically writes durable ACK receipt, marks member windows `acked`,
    /// and removes the retired batch from `telemetry_spool`.
    pub fn retire_acknowledged_batch(
        &self,
        row_id: i64,
        batch_id: &str,
        endpoint_id: &str,
        accepted_events: usize,
        retention_hours: u64,
    ) -> SqlResult<()> {
        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let expires = (now_dt + ChronoDuration::hours(retention_hours as i64))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

        let mut conn = self.db();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let meta: Option<(i64, i64, Option<String>)> = tx
            .query_row(
                "SELECT sequence_start, sequence_end, member_window_ids_json
                 FROM telemetry_spool WHERE id = ?1",
                params![row_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (seq_start, seq_end, members_json) = meta.unwrap_or((0, 0, None));

        tx.execute(
            "INSERT INTO ack_receipts
             (batch_id, endpoint_id, accepted_events, sequence_start, sequence_end, acked_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(batch_id) DO UPDATE SET
                 accepted_events = excluded.accepted_events,
                 acked_at = excluded.acked_at,
                 expires_at = excluded.expires_at",
            params![
                batch_id,
                endpoint_id,
                accepted_events as i64,
                seq_start,
                seq_end,
                now,
                expires,
            ],
        )?;

        if let Some(raw) = members_json {
            if let Ok(wids) = serde_json::from_str::<Vec<String>>(&raw) {
                for wid in wids {
                    tx.execute(
                        "UPDATE window_state SET status = 'acked', sealed_summary_json = NULL, updated_at = ?1
                         WHERE window_id = ?2",
                        params![now, wid],
                    )?;
                }
            }
        }
        tx.execute(
            "UPDATE window_state SET status = 'acked', sealed_summary_json = NULL, updated_at = ?1 WHERE batch_id = ?2",
            params![now, batch_id],
        )?;
        tx.execute("DELETE FROM telemetry_spool WHERE id = ?1", params![row_id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn has_ack_receipt(&self, batch_id: &str) -> SqlResult<bool> {
        let conn = self.db();
        let found: Option<String> = conn
            .query_row(
                "SELECT batch_id FROM ack_receipts WHERE batch_id = ?1",
                params![batch_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn purge_expired_receipts(&self) -> SqlResult<usize> {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let conn = self.db();
        conn.execute(
            "DELETE FROM ack_receipts WHERE expires_at < ?1",
            params![now],
        )
    }

    /// Cleanup after each slot. Never deletes telemetry that is still waiting to be sent.
    pub fn maintain(&self) {
        let result = self
            .purge_expired_receipts()
            .and_then(|_| self.purge_finished_rows());
        if let Err(e) = result {
            eprintln!("[Spool] Cleanup failed: {e}");
        }
    }

    fn purge_finished_rows(&self) -> SqlResult<()> {
        let done_before = rfc3339_days_ago(DONE_RETENTION_DAYS);
        let quarantine_before = rfc3339_days_ago(QUARANTINE_RETENTION_DAYS);
        let mut conn = self.db();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Ids grow with time, so looking only at the lowest ones avoids a full scan.
        for table in ["observations", "coverage_gaps"] {
            tx.execute(
                &format!(
                    "DELETE FROM {table} WHERE created_at < ?1
                     AND id IN (SELECT id FROM {table} ORDER BY id LIMIT ?2)"
                ),
                params![done_before, CLEANUP_ROWS_PER_PASS],
            )?;
        }
        tx.execute(
            "DELETE FROM window_state WHERE window_id IN (
                 SELECT window_id FROM window_state
                 WHERE status IN ('acked', 'unreadable') AND updated_at < ?1 LIMIT ?2)",
            params![done_before, CLEANUP_ROWS_PER_PASS],
        )?;
        let rejected = tx.execute(
            "DELETE FROM telemetry_spool WHERE quarantined = 1 AND (created_at < ?1 OR id IN (
                 SELECT id FROM (
                     SELECT id, SUM(byte_len) OVER (ORDER BY id DESC) AS newest_bytes
                     FROM telemetry_spool WHERE quarantined = 1)
                 WHERE newest_bytes > ?2))",
            params![quarantine_before, (self.max_bytes / 10) as i64],
        )?;
        if rejected > 0 {
            println!("[Spool] Removed {rejected} old batch(es) the server had rejected");
        }
        tx.execute(
            "DELETE FROM window_state WHERE status = 'frozen' AND updated_at < ?1
             AND batch_id NOT IN (SELECT payload_id FROM telemetry_spool)",
            params![quarantine_before],
        )?;
        tx.commit()
    }

    /// Enqueues an encrypted envelope to the SQLite WAL spool with a priority level (1=normal, 2=high).
    pub fn enqueue(
        &self,
        payload_id: &str,
        envelope_json: &str,
        headers_json: &str,
        priority: i32,
    ) -> SqlResult<()> {
        self.enqueue_with_state(payload_id, envelope_json, headers_json, priority, None)
    }

    /// Durably stages the exact envelope and its ACK-dependent state together.
    /// A full spool rejects new records instead of evicting unacknowledged events.
    pub fn enqueue_with_state(
        &self,
        payload_id: &str,
        envelope_json: &str,
        headers_json: &str,
        priority: i32,
        state_json: Option<&str>,
    ) -> SqlResult<()> {
        self.enqueue_internal(
            payload_id,
            envelope_json,
            headers_json,
            priority,
            state_json,
            "legacy",
        )
    }

    pub fn enqueue_batch_with_state(
        &self,
        batch_id: &str,
        envelope_json: &str,
        headers_json: &str,
        priority: i32,
        state_json: Option<&str>,
    ) -> SqlResult<()> {
        self.enqueue_internal(
            batch_id,
            envelope_json,
            headers_json,
            priority,
            state_json,
            "batch",
        )
    }

    /// Stages binary Protobuf wire bytes in `telemetry_spool` with ACK-dependent state.
    pub fn enqueue_wire_with_state(
        &self,
        payload_id: &str,
        wire_bytes: &[u8],
        headers_json: &str,
        priority: i32,
        state_json: Option<&str>,
    ) -> SqlResult<()> {
        self.enqueue_internal_wire(
            payload_id,
            "",
            Some(wire_bytes),
            headers_json,
            priority,
            state_json,
            "legacy",
        )
    }

    fn enqueue_internal(
        &self,
        payload_id: &str,
        envelope_json: &str,
        headers_json: &str,
        priority: i32,
        state_json: Option<&str>,
        endpoint_kind: &str,
    ) -> SqlResult<()> {
        self.enqueue_internal_wire(
            payload_id,
            envelope_json,
            None,
            headers_json,
            priority,
            state_json,
            endpoint_kind,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_internal_wire(
        &self,
        payload_id: &str,
        envelope_json: &str,
        wire_blob: Option<&[u8]>,
        headers_json: &str,
        priority: i32,
        state_json: Option<&str>,
        endpoint_kind: &str,
    ) -> SqlResult<()> {
        let mut conn = self.db();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let existing: Option<(String, Option<Vec<u8>>, String, Option<String>)> = tx
            .query_row(
                "SELECT envelope_json, wire_bytes, headers_json, state_json FROM telemetry_spool WHERE payload_id = ?1",
                params![payload_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        if let Some((envelope, existing_wire, headers, state)) = existing {
            if envelope == envelope_json
                && existing_wire.as_deref() == wire_blob
                && headers == headers_json
                && state.as_deref() == state_json
            {
                // Re-staging identical bytes must not reset identity or retries,
                // including when the queue is already at capacity.
                return Ok(());
            }
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT),
                Some("payload_id already has different unacknowledged telemetry".into()),
            ));
        }

        let (count, used_bytes): (usize, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(byte_len), 0) FROM telemetry_spool WHERE quarantined = 0",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let record_bytes =
            wire_blob.map(|b| b.len()).unwrap_or(envelope_json.len()) + headers_json.len();
        let (reserve_rows, reserve_bytes) = self.critical_reserve_limits();
        let max_rows = if priority < 2 {
            self.max_records.saturating_sub(reserve_rows)
        } else {
            self.max_records
        };
        let max_bytes = if priority < 2 {
            self.max_bytes.saturating_sub(reserve_bytes)
        } else {
            self.max_bytes
        };

        if count >= max_rows || (used_bytes as usize).saturating_add(record_bytes) > max_bytes {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
                Some("telemetry spool is full; unacknowledged records were preserved".into()),
            ));
        }

        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        tx.execute(
            "INSERT INTO telemetry_spool
             (payload_id, envelope_json, headers_json, priority, created_at, retry_count, state_json, endpoint_kind, quarantined, byte_len, wire_bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, 0, ?8, ?9)",
            params![
                payload_id,
                envelope_json,
                headers_json,
                priority,
                now,
                state_json,
                endpoint_kind,
                record_bytes as i64,
                wire_blob,
            ],
        )?;
        tx.commit()?;

        Ok(())
    }

    /// Fetches up to `limit` non-quarantined pending records ordered by priority DESC, id ASC.
    fn map_spooled_row(row: &rusqlite::Row<'_>) -> SqlResult<SpooledRecord> {
        Ok(SpooledRecord {
            id: row.get(0)?,
            payload_id: row.get(1)?,
            envelope_json: row.get(2)?,
            headers_json: row.get(3)?,
            retry_count: row.get(4)?,
            state_json: row.get(5)?,
            endpoint_kind: row
                .get::<_, Option<String>>(6)?
                .unwrap_or_else(|| "legacy".to_string()),
            expected_event_count: row.get::<_, i64>(7).unwrap_or(0).max(0) as usize,
            sequence_start: row.get::<_, i64>(8).unwrap_or(0).max(0) as u64,
            sequence_end: row.get::<_, i64>(9).unwrap_or(0).max(0) as u64,
            member_window_ids_json: row.get(10)?,
            created_at: row.get(11)?,
            wire_bytes: row.get(12)?,
        })
    }

    pub fn peek_batch(&self, limit: usize) -> SqlResult<Vec<SpooledRecord>> {
        let conn = self.db();
        let mut stmt = conn.prepare(
            "SELECT id, payload_id, envelope_json, headers_json, retry_count, state_json,
                    endpoint_kind, expected_event_count, sequence_start, sequence_end,
                    member_window_ids_json, created_at, wire_bytes
             FROM telemetry_spool 
             WHERE quarantined = 0
             ORDER BY priority DESC, id ASC 
             LIMIT ?1",
        )?;

        let rows = stmt.query_map(params![limit], Self::map_spooled_row)?;
        let mut results = Vec::new();
        for r in rows {
            results.push(r?);
        }
        Ok(results)
    }

    pub fn peek_batch_with_min_priority(
        &self,
        limit: usize,
        min_priority: i32,
    ) -> SqlResult<Vec<SpooledRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, payload_id, envelope_json, headers_json, retry_count, state_json,
                    endpoint_kind, expected_event_count, sequence_start, sequence_end,
                    member_window_ids_json, created_at, wire_bytes
             FROM telemetry_spool
             WHERE quarantined = 0 AND priority >= ?1
             ORDER BY priority DESC, id ASC
             LIMIT ?2",
        )?;

        let rows = stmt.query_map(params![min_priority, limit], Self::map_spooled_row)?;
        let mut results = Vec::new();
        for r in rows {
            results.push(r?);
        }
        Ok(results)
    }

    /// Deletes a successfully acknowledged payload from the spool.
    pub fn acknowledge(&self, id: i64) -> SqlResult<()> {
        let conn = self.db();
        conn.execute("DELETE FROM telemetry_spool WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Deletes a successfully acknowledged payload by its stable wire identity.
    pub fn acknowledge_payload(&self, payload_id: &str) -> SqlResult<()> {
        let conn = self.db();
        conn.execute(
            "DELETE FROM telemetry_spool WHERE payload_id = ?1",
            params![payload_id],
        )?;
        Ok(())
    }

    /// Quarantines a permanently rejected record (e.g., 409 conflict / 422 schema failure)
    /// so it never wedges head-of-line spool delivery while preserving audit evidence.
    pub fn quarantine(&self, id: i64, reason: &str) -> SqlResult<()> {
        let conn = self.db();
        let trimmed: String = reason.chars().take(500).collect();
        conn.execute(
            "UPDATE telemetry_spool SET quarantined = 1, quarantine_reason = ?2 WHERE id = ?1",
            params![id, trimmed],
        )?;
        Ok(())
    }

    /// Increments retry count on transmission failure.
    pub fn increment_retry(&self, id: i64) -> SqlResult<()> {
        let conn = self.db();
        conn.execute(
            "UPDATE telemetry_spool SET retry_count = retry_count + 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    /// Returns the current number of active (non-quarantined) items in the spool.
    pub fn queue_depth(&self) -> usize {
        let conn = self.db();
        conn.query_row(
            "SELECT COUNT(*) FROM telemetry_spool WHERE quarantined = 0",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0)
    }

    /// Returns total serialized bytes retained for active records in the spool.
    pub fn bytes_used(&self) -> usize {
        let conn = self.db();
        let used: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(byte_len), 0) FROM telemetry_spool WHERE quarantined = 0",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        used.max(0) as usize
    }

    fn compute_health_metrics(
        conn: &Connection,
        db_path: Option<&Path>,
        critical_reserve_bytes: usize,
    ) -> SpoolHealthMetrics {
        let queue_depth: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM telemetry_spool WHERE quarantined = 0",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let quarantined_count: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM telemetry_spool WHERE quarantined = 1",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let logical_bytes: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(byte_len), 0) FROM telemetry_spool WHERE quarantined = 0",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let oldest_batch_str: Option<String> = conn
            .query_row(
                "SELECT MIN(created_at) FROM telemetry_spool WHERE quarantined = 0",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        let oldest_obs_str: Option<String> = conn
            .query_row(
                "SELECT MIN(o.created_at) FROM observations o
                 LEFT JOIN window_state w ON o.window_id = w.window_id
                 WHERE w.window_id IS NULL OR w.status = 'open'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        let ack_receipt_count: usize = conn
            .query_row("SELECT COUNT(*) FROM ack_receipts", [], |r| r.get(0))
            .unwrap_or(0);

        let now = Utc::now();
        let parse_age = |s: Option<String>| -> Option<f64> {
            s.and_then(|v| DateTime::parse_from_rfc3339(&v).ok())
                .map(|dt| (now - dt.with_timezone(&Utc)).num_milliseconds().max(0) as f64 / 1000.0)
        };

        let (disk_bytes_used, wal_bytes_used) = if let Some(p) = db_path {
            let db_len = std::fs::metadata(p).map(|m| m.len() as usize).unwrap_or(0);
            let wal_path = PathBuf::from(format!("{}-wal", p.display()));
            let wal_len = std::fs::metadata(wal_path)
                .map(|m| m.len() as usize)
                .unwrap_or(0);
            (db_len, wal_len)
        } else {
            (0, 0)
        };

        SpoolHealthMetrics {
            queue_depth,
            quarantined_count,
            logical_bytes_used: logical_bytes.max(0) as usize,
            disk_bytes_used,
            wal_bytes_used,
            critical_reserve_bytes,
            oldest_uncommitted_obs_age_secs: parse_age(oldest_obs_str),
            oldest_unsent_batch_age_secs: parse_age(oldest_batch_str),
            ack_receipt_count,
        }
    }

    pub fn health_metrics(&self) -> SpoolHealthMetrics {
        let conn = self.db();
        let (_, critical_reserve_bytes) = self.critical_reserve_limits();
        Self::compute_health_metrics(&conn, self.db_path.as_deref(), critical_reserve_bytes)
    }

    /// Reads spool health metrics using a non-blocking read-only SQLite WAL connection
    /// without acquiring the single-writer file lock (safe when `insiedr-service` owns the DB).
    pub fn read_health_metrics_readonly<P: AsRef<Path>>(
        db_path: P,
        max_bytes: usize,
    ) -> Result<SpoolHealthMetrics, String> {
        let p = db_path.as_ref();
        let conn = Self::open_readonly(p)?;
        let reserve_bytes = max_bytes / 10;
        Ok(Self::compute_health_metrics(&conn, Some(p), reserve_bytes))
    }

    fn open_readonly(p: &Path) -> Result<Connection, String> {
        if !p.exists() {
            return Err("Spool database file does not exist".to_string());
        }
        Connection::open_with_flags(
            p,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("Read-only spool open failed: {e}"))
    }

    /// Hands the encrypted bytes of every stored batch to `each`, oldest first. Read-only like
    /// `read_health_metrics_readonly`, so it also works while the service is running.
    pub fn for_each_batch_readonly(
        db_path: &Path,
        mut each: impl FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        let failed = |e: rusqlite::Error| format!("Read-only spool read failed: {e}");
        let conn = Self::open_readonly(db_path)?;
        let mut stmt = conn
            .prepare("SELECT envelope_json, wire_bytes FROM telemetry_spool ORDER BY id")
            .map_err(failed)?;
        let mut rows = stmt.query([]).map_err(failed)?;
        while let Some(row) = rows.next().map_err(failed)? {
            let json: String = row.get(0).map_err(failed)?;
            let binary: Option<Vec<u8>> = row.get(1).map_err(failed)?;
            each(binary.as_deref().unwrap_or(json.as_bytes()))?;
        }
        Ok(())
    }

    pub fn pressure(&self, high_pct: u8, crit_pct: u8) -> SpoolPressure {
        let used = self.bytes_used();
        let pct_bytes = if self.max_bytes > 0 {
            (used.saturating_mul(100)) / self.max_bytes
        } else {
            100
        };
        let depth = self.queue_depth();
        let pct_rows = if self.max_records > 0 {
            (depth.saturating_mul(100)) / self.max_records
        } else {
            100
        };
        let pct = pct_bytes.max(pct_rows);
        if pct >= crit_pct as usize {
            SpoolPressure::Critical
        } else if pct >= high_pct as usize {
            SpoolPressure::High
        } else {
            SpoolPressure::Normal
        }
    }

    pub fn list_pending_sealed_windows(
        &self,
        limit: usize,
    ) -> SqlResult<Vec<(String, String, bool, serde_json::Value)>> {
        let conn = self.db();
        let mut stmt = conn.prepare(
            "SELECT window_id, COALESCE(sealed_at, updated_at), partial, COALESCE(sealed_summary_json, '{}')
             FROM window_state
             WHERE status = 'sealed' AND sealed_summary_json IS NOT NULL
             ORDER BY window_start_ms ASC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
            let wid: String = r.get(0)?;
            let sealed_at: String = r.get(1)?;
            let partial: i32 = r.get(2)?;
            let raw: String = r.get(3)?;
            let val = self.decode_window_summary(&raw)?;
            Ok((wid, sealed_at, partial != 0, val))
        })?;
        rows.collect()
    }

    pub fn count_windows_by_status(&self, status: &str) -> usize {
        let conn = self.db();
        conn.query_row(
            "SELECT COUNT(*) FROM window_state WHERE status = ?1",
            params![status],
            |r| r.get(0),
        )
        .unwrap_or(0)
    }

    pub fn has_pending_priority_at_or_above(&self, min_priority: i32) -> bool {
        let conn = self.db();
        let cnt: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM telemetry_spool WHERE quarantined = 0 AND priority >= ?1",
                params![min_priority],
                |r| r.get(0),
            )
            .unwrap_or(0);
        cnt > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::window::WindowBounds;

    #[test]
    fn test_spooler_lifecycle() {
        let spooler = SqliteSpooler::new(":memory:", 100).unwrap();
        assert_eq!(spooler.queue_depth(), 0);

        spooler
            .enqueue("payload-1", "{\"envelope\": 1}", "{}", 1)
            .unwrap();
        assert_eq!(spooler.queue_depth(), 1);

        let batch = spooler.peek_batch(10).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].payload_id, "payload-1");

        spooler.acknowledge(batch[0].id).unwrap();
        assert_eq!(spooler.queue_depth(), 0);
    }

    #[test]
    fn full_spool_preserves_events_instead_of_shedding_for_priority() {
        let spooler = SqliteSpooler::new(":memory:", 1).unwrap();
        spooler.enqueue("original", "event-bytes", "{}", 1).unwrap();

        let error = spooler
            .enqueue("urgent", "urgent-bytes", "{}", 2)
            .unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DiskFull)
        );
        let pending = spooler.peek_batch(10).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].payload_id, "original");
        assert_eq!(pending[0].envelope_json, "event-bytes");

        spooler.acknowledge_payload("original").unwrap();
        spooler.enqueue("urgent", "urgent-bytes", "{}", 2).unwrap();
        assert_eq!(spooler.peek_batch(1).unwrap()[0].payload_id, "urgent");
    }

    #[test]
    fn duplicate_identity_preserves_bytes_state_and_retry_history() {
        let spooler = SqliteSpooler::new(":memory:", 1).unwrap();
        let state = Some("{\"generation\":7}");
        spooler
            .enqueue_with_state("same-id", "original", "headers", 1, state)
            .unwrap();
        let id = spooler.peek_batch(1).unwrap()[0].id;
        spooler.increment_retry(id).unwrap();
        spooler
            .enqueue_with_state("same-id", "original", "headers", 2, state)
            .unwrap();

        for (envelope, headers, metadata) in [
            ("changed", "headers", state),
            ("original", "changed", state),
            ("original", "headers", Some("{\"generation\":8}")),
            ("original", "headers", None),
        ] {
            assert!(spooler
                .enqueue_with_state("same-id", envelope, headers, 1, metadata)
                .is_err());
        }

        let record = &spooler.peek_batch(10).unwrap()[0];
        assert_eq!(record.id, id);
        assert_eq!(record.envelope_json, "original");
        assert_eq!(record.headers_json, "headers");
        assert_eq!(record.state_json.as_deref(), state);
        assert_eq!(record.retry_count, 1);
        assert_eq!(spooler.queue_depth(), 1);
    }

    #[test]
    fn legacy_database_migrates_and_ack_state_survives_reopen() {
        let path = std::env::temp_dir().join(format!(
            "insiedr-spool-test-{}.sqlite",
            uuid::Uuid::new_v4()
        ));
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE telemetry_spool (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    payload_id TEXT UNIQUE NOT NULL,
                    envelope_json TEXT NOT NULL,
                    headers_json TEXT NOT NULL,
                    priority INTEGER DEFAULT 1,
                    created_at TEXT NOT NULL,
                    retry_count INTEGER DEFAULT 0
                );
                INSERT INTO telemetry_spool
                    (payload_id, envelope_json, headers_json, created_at, retry_count)
                    VALUES ('legacy-id', 'legacy-ciphertext', '{}', '2026-01-01', 3);",
            )
            .unwrap();
        }
        {
            let spooler = SqliteSpooler::new(&path, 10).unwrap();
            let old = &spooler.peek_batch(10).unwrap()[0];
            assert_eq!(old.envelope_json, "legacy-ciphertext");
            assert_eq!(old.retry_count, 3);
            assert_eq!(old.state_json, None);
            let synchronous: i32 = spooler
                .conn
                .lock()
                .unwrap()
                .query_row("PRAGMA synchronous", [], |row| row.get(0))
                .unwrap();
            assert_eq!(synchronous, 2);
            spooler
                .enqueue_with_state(
                    "new-id",
                    "new-ciphertext",
                    "new-headers",
                    1,
                    Some("{\"generation\":9}"),
                )
                .unwrap();
        }
        {
            let spooler = SqliteSpooler::new(&path, 10).unwrap();
            let pending = spooler.peek_batch(10).unwrap();
            assert_eq!(pending.len(), 2);
            assert_eq!(pending[1].envelope_json, "new-ciphertext");
            assert_eq!(pending[1].headers_json, "new-headers");
            assert_eq!(pending[1].state_json.as_deref(), Some("{\"generation\":9}"));
            spooler.acknowledge_payload("new-id").unwrap();
            assert_eq!(spooler.peek_batch(10).unwrap()[0].payload_id, "legacy-id");
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("lock"));
        let _ = std::fs::remove_file(path.with_extension("key"));
    }

    #[test]
    fn zero_capacity_cannot_accept_a_record() {
        let spooler = SqliteSpooler::new(":memory:", 0).unwrap();
        assert!(spooler.enqueue("payload", "event", "{}", 1).is_err());
        assert_eq!(spooler.queue_depth(), 0);
    }

    #[test]
    fn sequence_epoch_persists_and_quarantine_unblocks_head_of_line() {
        let path = std::env::temp_dir().join(format!(
            "insiedr-spool-meta-{}.sqlite",
            uuid::Uuid::new_v4()
        ));
        let epoch_first = {
            let spooler = SqliteSpooler::new(&path, 100)
                .unwrap()
                .with_byte_budget(128);
            let (e1, s1) = spooler.reserve_sequence_range(5).unwrap();
            let (e2, s2) = spooler.reserve_sequence_range(3).unwrap();
            assert_eq!(e1, e2);
            assert_eq!(s1, 1);
            assert_eq!(s2, 6);

            spooler
                .enqueue_batch_with_state("batch-poison", "payload-1", "{}", 2, None)
                .unwrap();
            spooler
                .enqueue_batch_with_state("batch-ok", "payload-2", "{}", 1, None)
                .unwrap();
            // Next insert exceeds 128-byte cap cleanly
            let big = "x".repeat(120);
            assert!(spooler
                .enqueue_batch_with_state("batch-full", &big, "{}", 1, None)
                .is_err());

            let head = &spooler.peek_batch(1).unwrap()[0];
            assert_eq!(head.payload_id, "batch-poison");
            assert_eq!(head.endpoint_kind, "batch");
            spooler.quarantine(head.id, "http_409_conflict").unwrap();
            assert_eq!(spooler.queue_depth(), 1);
            assert_eq!(spooler.peek_batch(1).unwrap()[0].payload_id, "batch-ok");
            e1
        };
        {
            let reopened = SqliteSpooler::new(&path, 100).unwrap();
            let (epoch_second, seq_after) = reopened.reserve_sequence_range(2).unwrap();
            assert_eq!(epoch_first, epoch_second);
            assert_eq!(seq_after, 9);
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("lock"));
        let _ = std::fs::remove_file(path.with_extension("key"));
    }

    #[test]
    fn commit_boundaries_1_to_5_preserve_cursors_encrypted_state_sequences_and_receipts() {
        let path = std::env::temp_dir().join(format!(
            "insiedr-boundaries-{}.sqlite",
            uuid::Uuid::new_v4()
        ));
        let bounds = WindowBounds::for_timestamp_ms(1_700_000_000_000, 0);
        let mut window_state = WindowReducerState::new("ep-usb", bounds, 1, "v1", 0);
        let wid = window_state.window_id.clone();

        {
            let spooler = SqliteSpooler::new(&path, 100).unwrap();
            let boot_gen = spooler.init_boot_generation(1_700_000_000).unwrap();
            assert_eq!(boot_gen, 1);

            // Boundary 1: Commit encrypted observation + cursor atomically (and verify duplicate no-op)
            let payload =
                serde_json::to_vec(&serde_json::json!({"device": "USB-A", "op": "insert"}))
                    .unwrap();
            let obs = ObservationInput {
                source_id: "usb-pnp",
                partition_key: "USB-A",
                source_record_id: "rec-1",
                occurred_at: "2026-11-26T00:00:05Z",
                observed_at: "2026-11-26T00:00:05Z",
                window_id: &wid,
                coverage_status: "observed",
                payload_bytes: &payload,
            };
            let cur = CursorUpdate {
                source_id: "usb-pnp",
                partition_key: "USB-A",
                generation: "gen-1",
                cursor_value: "101",
                last_event_time: Some("2026-11-26T00:00:05Z"),
            };
            let first = spooler
                .commit_observation_with_cursor(Some(&obs), &cur, None)
                .unwrap();
            assert!(matches!(first, ObservationCommitOutcome::Committed { .. }));
            let dup = spooler
                .commit_observation_with_cursor(Some(&obs), &cur, None)
                .unwrap();
            assert_eq!(dup, ObservationCommitOutcome::Duplicate);

            // Confirm SQLite file does not store plaintext observation secret
            let raw_cipher: String = spooler
                .conn
                .lock()
                .unwrap()
                .query_row(
                    "SELECT sealed_payload_b64 FROM observations LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(!raw_cipher.contains("USB-A"));

            let decrypted = spooler.list_observations_after(0, Some(&wid)).unwrap();
            assert_eq!(decrypted.len(), 1);
            assert_eq!(decrypted[0].payload_json["device"], "USB-A");
            window_state.journal_cutoff_obs_id = decrypted[0].id;

            // Boundary 2: Checkpoint + seal window atomically
            spooler.save_open_window_checkpoint(&window_state).unwrap();
            assert!(spooler.load_latest_open_window().unwrap().is_some());
            let sealed = window_state.into_sealed_record(bounds.end_unix_ms);
            let next_bounds = WindowBounds::for_timestamp_ms(bounds.end_unix_ms, 0);
            let next_win = window_state.start_successor(next_bounds, 1);
            spooler
                .seal_window_atomic(&sealed, &window_state, Some(&next_win))
                .unwrap();

            // Boundary 3: Freeze failure does NOT burn sequence numbers
            let full_err =
                spooler.freeze_batch_atomic("batch-fail", 3, 1, &[wid.clone()], None, |_, _| {
                    Err("simulated encryption abort".to_string())
                });
            assert!(full_err.is_err());

            let (_, s1, e1) = spooler
                .freeze_batch_atomic("batch-1", 3, 1, &[wid.clone()], None, |_epoch, seq| {
                    Ok((format!("{{\"seq\":{seq}}}"), "{}".to_string()))
                })
                .unwrap();
            assert_eq!(s1, 1);
            assert_eq!(e1, 3);
        }

        // Reopen across simulated restart with same boot time -> single-writer lock released and boot_generation unchanged
        {
            let reopened = SqliteSpooler::new(&path, 100).unwrap();
            assert_eq!(reopened.init_boot_generation(1_700_000_005).unwrap(), 1);
            let loaded_cursor = reopened.load_cursor("usb-pnp", "USB-A").unwrap().unwrap();
            assert_eq!(loaded_cursor.cursor_value, "101");

            let pending = reopened.peek_batch(10).unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].expected_event_count, 3);
            assert_eq!(pending[0].sequence_start, 1);
            assert_eq!(pending[0].sequence_end, 3);

            // Boundary 5: Retire batch atomically into durable ack_receipts + window acked
            reopened
                .retire_acknowledged_batch(pending[0].id, "batch-1", "ep-usb", 3, 48)
                .unwrap();
            assert_eq!(reopened.queue_depth(), 0);
            assert!(reopened.has_ack_receipt("batch-1").unwrap());
            assert_eq!(
                reopened.list_windows_by_status("acked", 10).unwrap().len(),
                1
            );
        }

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("lock"));
        let _ = std::fs::remove_file(path.with_extension("key"));
    }

    fn temp_db(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("insiedr-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        (dir.join("spool.db"), dir)
    }

    fn open_state() -> WindowReducerState {
        WindowReducerState::new(
            "ep",
            WindowBounds::for_timestamp_ms(1_700_000_000_000, 0),
            1,
            "v1",
            0,
        )
    }

    #[test]
    fn a_file_that_is_not_a_database_is_moved_aside() {
        let (path, dir) = temp_db("garbage");
        std::fs::write(&path, vec![0x41u8; 8192]).unwrap();
        let spooler = SqliteSpooler::new(&path, 10).unwrap();
        assert_eq!(
            spooler.take_recovery_reasons(),
            ["spool_database_recovered"]
        );
        assert!(spooler.take_recovery_reasons().is_empty());
        spooler.enqueue("after", "event", "{}", 1).unwrap();
        assert_eq!(
            std::fs::read(path_with_suffix(&path, ".corrupt")).unwrap(),
            vec![0x41u8; 8192]
        );
        drop(spooler);
        // A healthy database is left alone.
        let reopened = SqliteSpooler::new(&path, 10).unwrap();
        assert!(reopened.take_recovery_reasons().is_empty());
        assert_eq!(reopened.queue_depth(), 1);
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_damaged_table_does_not_lose_unsent_batches_or_the_task_ledger() {
        let (path, dir) = temp_db("salvage");
        let (root, page_size) = {
            let spooler = SqliteSpooler::new(&path, 10).unwrap();
            spooler.enqueue("unsent", "event", "{}", 1).unwrap();
            let state = open_state();
            let sealed = state.into_sealed_record(state.bounds.end_unix_ms);
            spooler.seal_window_atomic(&sealed, &state, None).unwrap();
            let conn = spooler.db();
            conn.execute_batch(crate::control::TASK_LEDGER_SCHEMA)
                .unwrap();
            conn.execute(
                "INSERT INTO task_ledger VALUES ('t1', 'c', 'completed', 0, '', 'x', 'y')",
                [],
            )
            .unwrap();
            // Frozen, but its batch is missing.
            conn.execute(
                "UPDATE window_state SET status = 'frozen', batch_id = 'gone'",
                [],
            )
            .unwrap();
            let root: i64 = conn
                .query_row(
                    "SELECT rootpage FROM sqlite_master WHERE name = 'coverage_gaps'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let page_size: i64 = conn
                .query_row("PRAGMA page_size", [], |r| r.get(0))
                .unwrap();
            (root as usize, page_size as usize)
        };
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[(root - 1) * page_size..root * page_size].fill(0xFF);
        std::fs::write(&path, bytes).unwrap();

        let spooler = SqliteSpooler::new(&path, 10).unwrap();
        assert_eq!(
            spooler.take_recovery_reasons(),
            ["spool_database_recovered"]
        );
        assert_eq!(spooler.peek_batch(10).unwrap()[0].payload_id, "unsent");
        assert_eq!(spooler.count_windows_by_status("sealed"), 1);
        let tasks: i64 = spooler
            .db()
            .query_row("SELECT COUNT(*) FROM task_ledger", [], |r| r.get(0))
            .unwrap();
        assert_eq!(tasks, 1);
        drop(spooler);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lost_local_key_does_not_block_startup() {
        let spooler = SqliteSpooler::new(":memory:", 10).unwrap();
        spooler.save_open_window_checkpoint(&open_state()).unwrap();
        let spooler = spooler.with_local_key([7; 32]);
        assert!(spooler.load_latest_open_window().unwrap().is_none());
        assert_eq!(spooler.take_recovery_reasons(), ["open_window_unreadable"]);
        assert_eq!(spooler.count_windows_by_status("unreadable"), 1);
    }

    #[test]
    fn cleanup_removes_finished_rows_and_keeps_unsent_ones() {
        let spooler = SqliteSpooler::new(":memory:", 100).unwrap();
        for id in ["unsent", "rejected-old", "rejected-new"] {
            spooler.enqueue(id, "event", "{}", 1).unwrap();
        }
        spooler
            .record_coverage_gap("s", "p", None, "x", "old", None)
            .unwrap();
        {
            let conn = spooler.db();
            conn.execute(
                "UPDATE telemetry_spool SET quarantined = 1 WHERE payload_id != 'unsent'",
                [],
            )
            .unwrap();
            conn.execute(
                "UPDATE telemetry_spool SET created_at = ?1 WHERE payload_id != 'rejected-new'",
                params![rfc3339_days_ago(60)],
            )
            .unwrap();
            conn.execute(
                "UPDATE coverage_gaps SET created_at = ?1",
                params![rfc3339_days_ago(8)],
            )
            .unwrap();
            for status in ["open", "sealed", "frozen", "acked", "unreadable"] {
                let batch = (status == "frozen").then_some("unsent");
                conn.execute(
                    "INSERT INTO window_state (window_id, endpoint_id, window_start_ms, window_end_ms,
                     boot_generation, status, batch_id, state_nonce_b64, state_blob_b64, updated_at)
                     VALUES (?1, 'ep', 0, 1, 1, ?1, ?2, '', '', ?3)",
                    params![status, batch, rfc3339_days_ago(60)],
                )
                .unwrap();
            }
        }
        spooler
            .record_coverage_gap("s", "p", None, "x", "recent", None)
            .unwrap();
        spooler.maintain();

        assert_eq!(spooler.peek_batch(10).unwrap()[0].payload_id, "unsent");
        assert_eq!(spooler.health_metrics().quarantined_count, 1);
        let gaps = spooler.list_unreported_gaps().unwrap();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].reason, "recent");
        for (status, kept) in [
            ("open", 1),
            ("sealed", 1),
            ("frozen", 1),
            ("acked", 0),
            ("unreadable", 0),
        ] {
            assert_eq!(spooler.count_windows_by_status(status), kept, "{status}");
        }

        // Rejected batches may use at most a tenth of the spool budget.
        let spooler = spooler.with_byte_budget(10);
        spooler.maintain();
        assert_eq!(spooler.health_metrics().quarantined_count, 0);
        assert_eq!(spooler.queue_depth(), 1);
    }

    #[test]
    fn single_writer_lock_rejects_second_concurrent_owner() {
        let path =
            std::env::temp_dir().join(format!("insiedr-lock-{}.sqlite", uuid::Uuid::new_v4()));
        let first = SqliteSpooler::new(&path, 10).unwrap();
        let second = SqliteSpooler::new(&path, 10);
        assert!(
            second.is_err(),
            "Second concurrent owner on same spool file must fail"
        );
        drop(first);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("lock"));
        let _ = std::fs::remove_file(path.with_extension("key"));
    }
}
