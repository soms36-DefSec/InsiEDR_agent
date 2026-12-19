use super::Collector;
use crate::core::config::AgentConfig;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use chrono::Timelike;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserExtensionEvent {
    pub event_id: String,
    pub timestamp: String,
    pub session_id: u32,
    pub user_name: String,
    pub browser: String,
    pub action: String, // "upload_attempt" | "confirmed_upload" | "paste"
    pub destination_domain: String,
    pub account_tenant: Option<String>,
    pub tenant_class: String, // "corporate" | "personal" | "unknown"
    pub file_name: Option<String>,
    pub size_bytes: Option<u64>,
    pub outcome: String,
}

#[derive(Debug, Default)]
struct BrowserBridgeState {
    visit_cursors: HashMap<String, i64>, // profile db path -> max visit_time seen
    seen_domains: HashSet<String>,
    extension_events: Vec<BrowserExtensionEvent>,
    extension_seen: bool,
    last_extension_heartbeat_ms: i64,
}

static BROWSER_BRIDGE: OnceLock<Mutex<BrowserBridgeState>> = OnceLock::new();

fn bridge() -> &'static Mutex<BrowserBridgeState> {
    BROWSER_BRIDGE.get_or_init(|| Mutex::new(BrowserBridgeState::default()))
}

/// Classifies a domain / account tenant strictly into `corporate`, `personal`, or `unknown`
/// so same-domain consumer vs corporate tenants (e.g. SharePoint/Google Workspace vs gmail) are separated.
pub fn classify_account_tenant(
    domain: &str,
    account_tenant: Option<&str>,
    corporate_domains: &[String],
) -> &'static str {
    let d_low = domain.to_ascii_lowercase();
    let t_low = account_tenant
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let personal_indicators = [
        "gmail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "yahoo.com",
        "proton.me",
        "protonmail.com",
        "personal",
        "consumer",
    ];
    if !t_low.is_empty() {
        if corporate_domains.iter().any(|c| {
            let cl = c.trim().to_ascii_lowercase();
            !cl.is_empty()
                && (t_low == cl
                    || t_low.ends_with(&format!(".{cl}"))
                    || t_low.ends_with(&format!("@{cl}")))
        }) {
            return "corporate";
        }
        if personal_indicators.iter().any(|p| t_low.contains(p)) {
            return "personal";
        }
    }
    if corporate_domains.iter().any(|c| {
        let cl = c.trim().to_ascii_lowercase();
        !cl.is_empty() && (d_low == cl || d_low.ends_with(&format!(".{cl}")))
    }) {
        return "corporate";
    }
    if personal_indicators.iter().any(|p| d_low.contains(p)) {
        return "personal";
    }
    "unknown"
}

pub fn ingest_browser_extension_event(
    session_id: u32,
    user_name: &str,
    val: &serde_json::Value,
    corporate_domains: &[String],
) {
    let action = val
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("upload_attempt")
        .to_string();
    let domain = val
        .get("destination_domain")
        .or_else(|| val.get("domain"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let account_tenant = val
        .get("account_tenant")
        .or_else(|| val.get("tenant"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let tenant_class =
        classify_account_tenant(&domain, account_tenant.as_deref(), corporate_domains).to_string();
    let event_timestamp = val
        .get("event_time")
        .or_else(|| val.get("timestamp"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        });
    let ev = BrowserExtensionEvent {
        event_id: val
            .get("event_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| Uuid::new_v4().to_string()),
        timestamp: event_timestamp,
        session_id,
        user_name: user_name.to_string(),
        browser: val
            .get("browser")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string(),
        action,
        destination_domain: domain,
        account_tenant,
        tenant_class,
        file_name: val
            .get("file_name")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        size_bytes: val.get("size_bytes").and_then(|v| v.as_u64()),
        outcome: val
            .get("outcome")
            .and_then(|v| v.as_str())
            .unwrap_or("observed")
            .to_string(),
    };
    if let Ok(mut st) = bridge().lock() {
        st.extension_seen = true;
        st.last_extension_heartbeat_ms = chrono::Utc::now().timestamp_millis();
        if st.extension_events.len() < 1000 {
            st.extension_events.push(ev);
        }
    }
}

const CHROME_EPOCH_OFFSET_US: i64 = 11_644_473_600 * 1_000_000;
const MAX_VISIT_EVENTS: usize = 500;

/// The Windows user a profile path under `C:\Users` belongs to.
fn profile_owner(db_path: &Path) -> Option<String> {
    let mut parts = db_path
        .components()
        .map(|c| c.as_os_str().to_string_lossy());
    parts.find(|p| p.eq_ignore_ascii_case("Users"))?;
    parts.next().map(|p| p.into_owned())
}

/// True when the browser extension has sent uploads or pastes that no collection has reported yet.
pub fn has_pending_extension_events() -> bool {
    bridge()
        .lock()
        .map(|st| !st.extension_events.is_empty())
        .unwrap_or(false)
}

static DEFAULT_BROWSER_CORP_DOMAINS: OnceLock<Vec<String>> = OnceLock::new();

#[derive(Clone)]
pub struct BrowserHistoryCollector {
    corporate_domains: Option<Vec<String>>,
}

impl BrowserHistoryCollector {
    pub fn with_corporate_domains(domains: Vec<String>) -> Self {
        Self {
            corporate_domains: Some(domains),
        }
    }

    fn effective_corporate_domains(&self) -> &[String] {
        if let Some(ref domains) = self.corporate_domains {
            return domains;
        }
        DEFAULT_BROWSER_CORP_DOMAINS.get_or_init(|| {
            AgentConfig::shared()
                .map(|c| c.corporate_domains.clone())
                .unwrap_or_default()
        })
    }

    fn drain_extension_metrics() -> (serde_json::Map<String, serde_json::Value>, bool) {
        let (events, connected) = bridge()
            .lock()
            .map(|mut st| {
                let connected = st.extension_seen
                    && chrono::Utc::now().timestamp_millis() - st.last_extension_heartbeat_ms
                        < 300_000;
                (std::mem::take(&mut st.extension_events), connected)
            })
            .unwrap_or_default();
        let available = connected || !events.is_empty();
        let count =
            |action: &str| available.then(|| events.iter().filter(|e| e.action == action).count());
        let metrics = serde_json::Map::from_iter([
            (
                "browser_extension_status".into(),
                json!(if available {
                    "available"
                } else {
                    "unavailable"
                }),
            ),
            (
                "browser_upload_attempts".into(),
                json!(count("upload_attempt")),
            ),
            (
                "cloud_storage_uploads".into(),
                json!(count("confirmed_upload")),
            ),
            ("browser_paste_events".into(), json!(count("paste"))),
            ("extension_events".into(), json!(events)),
        ]);
        (metrics, available)
    }

    /// Drain live uploads and pastes between the once-per-window history database polls.
    pub fn collect_pending_extension_events() -> Option<CollectorResult> {
        if bridge().lock().ok()?.extension_events.is_empty() {
            return None;
        }
        let (metrics, _) = Self::drain_extension_metrics();
        Some(CollectorResult::success(
            crate::collectors::CollectorId::Http.as_str(),
            chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            metrics.into(),
            QualityFlags {
                exact: true,
                ..Default::default()
            },
        ))
    }

    pub fn new() -> Self {
        Self {
            corporate_domains: None,
        }
    }

    /// Discovers Chromium & Firefox history databases across all C:\Users profiles plus LOCALAPPDATA.
    fn candidate_db_paths() -> Vec<(String, PathBuf)> {
        let mut bases: Vec<PathBuf> = Vec::new();
        if let Ok(lad) = std::env::var("LOCALAPPDATA") {
            let p = PathBuf::from(lad);
            if p.exists() {
                bases.push(p);
            }
        }
        if let Ok(entries) = fs::read_dir(r"C:\Users") {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_ascii_lowercase();
                if name.starts_with("default") || name == "public" || name == "all users" {
                    continue;
                }
                let lad = ent.path().join(r"AppData\Local");
                if lad.exists() && !bases.contains(&lad) {
                    bases.push(lad);
                }
                let ff_profiles = ent.path().join(r"AppData\Roaming\Mozilla\Firefox\Profiles");
                if ff_profiles.exists() && !bases.contains(&ff_profiles) {
                    bases.push(ff_profiles);
                }
            }
        }

        let mut results: Vec<(String, PathBuf)> = Vec::new();
        let mut seen = HashSet::new();
        for base in bases {
            // Firefox places.sqlite
            if base.ends_with("Profiles") {
                if let Ok(subs) = fs::read_dir(&base) {
                    for sub in subs.flatten() {
                        let p = sub.path().join("places.sqlite");
                        if p.exists() && seen.insert(p.clone()) {
                            results.push(("firefox".to_string(), p));
                        }
                    }
                }
                continue;
            }
            for (kind, user_data_rel) in [
                ("chromium", r"Google\Chrome\User Data"),
                ("chromium", r"Microsoft\Edge\User Data"),
                ("chromium", r"BraveSoftware\Brave-Browser\User Data"),
            ] {
                let ud = base.join(user_data_rel);
                if let Ok(subs) = fs::read_dir(&ud) {
                    for sub in subs.flatten() {
                        let p = sub.path().join("History");
                        if p.exists() && seen.insert(p.clone()) {
                            results.push((kind.to_string(), p));
                        }
                    }
                }
            }
        }
        results
    }

    pub fn collect_profile_db_with_spool(
        kind: &str,
        db_path: &Path,
        spooler: &crate::spool::sqlite_spool::SqliteSpooler,
        window_id: &str,
    ) -> rusqlite::Result<(usize, Option<i64>)> {
        let Some(visits) = Self::query_profile_visits(kind, db_path, Some(spooler)) else {
            return Ok((0, None));
        };
        Self::persist_visits_with_spool(kind, db_path, &visits, spooler, window_id)
    }

    fn persist_visits_with_spool(
        kind: &str,
        db_path: &Path,
        visits: &[(String, i64, bool)],
        spooler: &crate::spool::sqlite_spool::SqliteSpooler,
        window_id: &str,
    ) -> rusqlite::Result<(usize, Option<i64>)> {
        let db_key = db_path.to_string_lossy().to_string();
        let offset = if kind == "firefox" {
            0
        } else {
            CHROME_EPOCH_OFFSET_US
        };
        let owner = profile_owner(db_path);
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut committed = 0usize;
        let max_ts = visits.iter().map(|(_, t, _)| *t).max();
        for (url, raw_ts, is_after_hours) in visits {
            let unix_us = raw_ts - offset;
            let rest = url
                .trim_start_matches("https://")
                .trim_start_matches("http://");
            let domain = rest.split('/').next().unwrap_or("unknown").to_lowercase();
            let owner_key = owner.as_deref().unwrap_or("unknown");
            let record_id = format!("visit:{kind}:{owner_key}:{unix_us}:{domain}");
            let occurred_at = chrono::DateTime::from_timestamp_micros(unix_us)
                .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
                .unwrap_or_else(|| now.clone());
            let payload = json!({
                "event_id": record_id,
                "event_time": occurred_at,
                "action": "web_visit",
                "destination_domain": domain,
                "browser": kind,
                "user_name": owner,
                "is_after_hours": is_after_hours,
            });
            let payload_bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let cursor_val = raw_ts.to_string();
            let obs = crate::spool::sqlite_spool::ObservationInput {
                source_id: "browser-history",
                partition_key: &db_key,
                source_record_id: &record_id,
                occurred_at: &occurred_at,
                observed_at: &now,
                window_id,
                coverage_status: "available",
                payload_bytes: &payload_bytes,
            };
            let cur = crate::spool::sqlite_spool::CursorUpdate {
                source_id: "browser-history",
                partition_key: &db_key,
                generation: kind,
                cursor_value: &cursor_val,
                last_event_time: Some(&occurred_at),
            };
            if matches!(
                spooler.commit_observation_with_cursor(Some(&obs), &cur, None)?,
                crate::spool::sqlite_spool::ObservationCommitOutcome::Committed { .. }
            ) {
                committed += 1;
            }
            if let Ok(mut g) = bridge().lock() {
                g.visit_cursors.insert(db_key.clone(), *raw_ts);
            }
        }
        Ok((committed, max_ts))
    }

    fn query_profile_visits(
        kind: &str,
        db_path: &Path,
        spooler: Option<&crate::spool::sqlite_spool::SqliteSpooler>,
    ) -> Option<Vec<(String, i64, bool)>> {
        let tmp_dir = std::env::temp_dir();
        let tmp_path = tmp_dir.join(format!("insiedr_hist_{}.db", Uuid::new_v4()));
        if fs::copy(db_path, &tmp_path).is_err() {
            return None;
        }
        // Firefox keeps its newest visits in the write-ahead log. Applying it needs write access
        // to the temporary copy.
        let with_suffix = |path: &Path, suffix: &str| {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            PathBuf::from(name)
        };
        let _ = fs::copy(with_suffix(db_path, "-wal"), with_suffix(&tmp_path, "-wal"));
        let conn = Connection::open_with_flags(
            &tmp_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok();
        let mut out = Vec::new();
        if let Some(c) = conn {
            let db_key = db_path.to_string_lossy().to_string();
            let prev_cursor = bridge()
                .lock()
                .ok()
                .and_then(|g| g.visit_cursors.get(&db_key).copied())
                .or_else(|| {
                    let sp = spooler?;
                    let cur = sp.load_cursor("browser-history", &db_key).ok()??;
                    let ts = cur.cursor_value.parse::<i64>().ok()?;
                    if let Ok(mut g) = bridge().lock() {
                        g.visit_cursors.insert(db_key.clone(), ts);
                    }
                    Some(ts)
                });

            if kind == "firefox" {
                let default_cutoff =
                    (chrono::Utc::now().timestamp_micros()) - 86_400 * 1_000_000_i64;
                let since = prev_cursor.unwrap_or(default_cutoff);
                if let Ok(mut stmt) = c.prepare(
                    "SELECT p.url, h.visit_date FROM moz_historyvisits h JOIN moz_places p ON p.id = h.place_id WHERE h.visit_date > ?1 ORDER BY h.visit_date ASC LIMIT 2000",
                ) {
                    if let Ok(rows) = stmt.query_map([since], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) {
                        for (url, raw_ts) in rows.flatten() {
                            let unix_secs = raw_ts / 1_000_000;
                            let is_after_hours = chrono::DateTime::from_timestamp(unix_secs, 0)
                                .map(|dt| {
                                    let h = dt.with_timezone(&chrono::Local).hour();
                                    !(7..19).contains(&h)
                                })
                                .unwrap_or(false);
                            out.push((url, raw_ts, is_after_hours));
                        }
                    }
                }
            } else {
                let chrome_offset_us: i64 = 11_644_473_600 * 1_000_000;
                let default_cutoff = (chrono::Utc::now().timestamp_micros() + chrome_offset_us)
                    - 86_400 * 1_000_000_i64;
                let since = prev_cursor.unwrap_or(default_cutoff);
                if let Ok(mut stmt) = c.prepare(
                    "SELECT u.url, v.visit_time FROM visits v JOIN urls u ON u.id = v.url WHERE v.visit_time > ?1 ORDER BY v.visit_time ASC LIMIT 2000",
                ) {
                    if let Ok(rows) = stmt.query_map([since], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) {
                        for (url, raw_ts) in rows.flatten() {
                            let unix_secs = (raw_ts - chrome_offset_us) / 1_000_000;
                            let is_after_hours = chrono::DateTime::from_timestamp(unix_secs, 0)
                                .map(|dt| {
                                    let h = dt.with_timezone(&chrono::Local).hour();
                                    !(7..19).contains(&h)
                                })
                                .unwrap_or(false);
                            out.push((url, raw_ts, is_after_hours));
                        }
                    }
                }
            }

            // Cursor persistence is handled atomically alongside observations in
            // `persist_visits_with_spool` (and when no spooler is attached, in memory by the caller).
        }
        for suffix in ["", "-wal", "-shm"] {
            let _ = fs::remove_file(with_suffix(&tmp_path, suffix));
        }
        Some(out)
    }
}

impl Default for BrowserHistoryCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for BrowserHistoryCollector {
    fn id(&self) -> crate::collectors::CollectorId {
        crate::collectors::CollectorId::Http
    }

    fn collect(&self) -> CollectorResult {
        self.collect_with_spool(None, "")
    }

    fn collect_with_spool(
        &self,
        spooler: Option<&crate::spool::sqlite_spool::SqliteSpooler>,
        _window_id: &str,
    ) -> CollectorResult {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let candidates = Self::candidate_db_paths();
        let corporate_domains = self.effective_corporate_domains();

        let mut all_urls = Vec::new();
        let mut after_hours_visits = 0usize;
        let mut profiles_scanned = 0usize;
        let mut visits_with_time = Vec::new();
        for (kind, path) in &candidates {
            if let Some(visits) = Self::query_profile_visits(kind, path, spooler) {
                if let Some(spool) = spooler {
                    if let Err(err) =
                        Self::persist_visits_with_spool(kind, path, &visits, spool, _window_id)
                    {
                        log::warn!(
                            "browser_history: failed to persist visits for {}: {err}",
                            path.display()
                        );
                    }
                } else if let Some(max_ts) = visits.iter().map(|(_, t, _)| *t).max() {
                    if let Ok(mut g) = bridge().lock() {
                        g.visit_cursors
                            .insert(path.to_string_lossy().to_string(), max_ts);
                    }
                }
                profiles_scanned += 1;
                let owner = profile_owner(path);
                for (u, raw_ts, after_hr) in visits {
                    let offset = if kind == "firefox" {
                        0
                    } else {
                        CHROME_EPOCH_OFFSET_US
                    };
                    visits_with_time.push((
                        u.clone(),
                        raw_ts - offset,
                        kind.clone(),
                        owner.clone(),
                    ));
                    if after_hr {
                        after_hours_visits += 1;
                    }
                    all_urls.push(u);
                }
            }
        }

        let domains: Vec<String> = all_urls
            .iter()
            .filter_map(|u| {
                let s = u
                    .trim_start_matches("https://")
                    .trim_start_matches("http://");
                s.split('/').next().map(|h| h.to_lowercase())
            })
            .collect();

        let mut domain_freq: HashMap<String, usize> = HashMap::new();
        for d in &domains {
            *domain_freq.entry(d.clone()).or_insert(0) += 1;
        }
        let unique_urls: HashSet<&String> = all_urls.iter().collect();
        let total_f = domains.len() as f64;
        let entropy = if total_f > 0.0 {
            domain_freq
                .values()
                .map(|&cnt| {
                    let p = cnt as f64 / total_f;
                    -p * p.log2()
                })
                .sum::<f64>()
        } else {
            0.0
        };

        let file_sharing_kw = [
            "drive.google",
            "onedrive",
            "dropbox",
            "mega.nz",
            "wetransfer",
            "box.com",
        ];
        let job_search_kw = [
            "linkedin",
            "indeed",
            "glassdoor",
            "monster",
            "naukri",
            "jobsite",
        ];
        let suspicious_tlds = [".ru", ".cn", ".tk", ".xyz", ".top", ".pw"];

        // Visits that matter for a leak or an attack, each with its own time. Only the domain is
        // sent: the rest of an address can hold personal data or tokens.
        let visit_events: Vec<serde_json::Value> = visits_with_time
            .iter()
            .filter_map(|(url, unix_us, browser, owner)| {
                let rest = url
                    .trim_start_matches("https://")
                    .trim_start_matches("http://");
                let domain = rest.split('/').next()?.to_lowercase();
                let category = if file_sharing_kw.iter().any(|k| domain.contains(k)) {
                    "file_sharing"
                } else if suspicious_tlds.iter().any(|t| domain.ends_with(t)) {
                    "suspicious_domain"
                } else {
                    return None;
                };
                let time = chrono::DateTime::from_timestamp_micros(*unix_us)?;
                let owner_key = owner.as_deref().unwrap_or("unknown");
                Some(json!({
                    "event_id": format!("visit:{browser}:{owner_key}:{unix_us}:{domain}"),
                    "event_time": time.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    "action": "web_visit",
                    "destination_domain": domain,
                    "category": category,
                    "browser": browser,
                    "user_name": owner,
                }))
            })
            .take(MAX_VISIT_EVENTS)
            .collect();

        let file_sharing_visits = domains
            .iter()
            .filter(|d| file_sharing_kw.iter().any(|k| d.contains(k)))
            .count();
        let job_search_visits = domains
            .iter()
            .filter(|d| job_search_kw.iter().any(|k| d.contains(k)))
            .count();
        let suspicious_urls = domains
            .iter()
            .filter(|d| suspicious_tlds.iter().any(|t| d.ends_with(t)))
            .count();
        let corporate_visits = domains
            .iter()
            .filter(|d| classify_account_tenant(d, None, corporate_domains) == "corporate")
            .count();
        let external_domains = domains
            .iter()
            .filter(|d| {
                !d.starts_with("127.")
                    && !d.starts_with("192.168.")
                    && !d.starts_with("10.")
                    && *d != "localhost"
            })
            .count();
        let external_ratio = if !domains.is_empty() {
            external_domains as f64 / domains.len() as f64
        } else {
            0.0
        };

        let (extension, ext_available) = Self::drain_extension_metrics();

        let new_domain_count = if let Ok(mut st) = bridge().lock() {
            let mut new_cnt = 0usize;
            for d in domain_freq.keys() {
                if st.seen_domains.insert(d.clone()) {
                    new_cnt += 1;
                }
            }
            new_cnt
        } else {
            domain_freq.len()
        };

        let found = profiles_scanned > 0;
        let opt_num = |v: f64| if found { json!(v) } else { serde_json::Value::Null };
        let opt_usize = |v: usize| if found { json!(v) } else { serde_json::Value::Null };
        let mut result = CollectorResult::success(
            self.name(),
            now,
            json!({
                "http_count": opt_num(all_urls.len() as f64),
                "daily_http_request_count": opt_num(all_urls.len() as f64),
                "http_request_count": opt_num(all_urls.len() as f64),
                "unique_url_count": opt_num(unique_urls.len() as f64),
                "suspicious_url_count": opt_num(suspicious_urls as f64),
                "file_sharing_site_visits": opt_num(file_sharing_visits as f64),
                "file_sharing_visit_count": opt_num(file_sharing_visits as f64),
                "job_search_site_visits": opt_num(job_search_visits as f64),
                "corporate_domain_visits": opt_num(corporate_visits as f64),
                "http_after_hours": opt_num(after_hours_visits as f64),
                "daily_unique_domain_count": opt_num(domain_freq.len() as f64),
                "unique_domain_count": opt_num(domain_freq.len() as f64),
                "daily_new_domain_count": opt_num(new_domain_count as f64),
                "new_domain_count": opt_num(new_domain_count as f64),
                "daily_domain_access_entropy": opt_num((entropy * 1000.0).round() / 1000.0),
                "domain_access_entropy": opt_num((entropy * 1000.0).round() / 1000.0),
                "daily_external_domain_ratio": opt_num((external_ratio * 1000.0).round() / 1000.0),
                "external_domain_ratio": opt_num((external_ratio * 1000.0).round() / 1000.0),
                "url_access_count": opt_usize(all_urls.len()),
                "profiles_scanned": profiles_scanned,
                "domain_entropy": opt_num((entropy * 1000.0).round() / 1000.0),
                "watchlisted_domain_hits": opt_usize(suspicious_urls),
                "external_url_ratio": opt_num((external_ratio * 1000.0).round() / 1000.0),
                "browser_db_found": found,
                "visit_events": visit_events,
            }),
            QualityFlags {
                exact: found,
                partial: !found || !ext_available,
                elevated: false,
                heuristic: false,
            },
        );
        if let Some(metrics) = result.metrics.as_object_mut() {
            metrics.extend(extension);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_browser_history_collector_runs() {
        let collector = BrowserHistoryCollector::new();
        let res = collector.collect();
        assert_eq!(res.name, "http");
        assert!(res.success);
        assert!(res.metrics.get("daily_http_request_count").is_some());
    }

    #[test]
    fn tenant_classifier_separates_corporate_and_personal_on_same_domain() {
        let corp = vec!["acme.com".to_string(), "acme-my.sharepoint.com".to_string()];
        assert_eq!(
            classify_account_tenant("drive.google.com", Some("alice@acme.com"), &corp),
            "corporate"
        );
        assert_eq!(
            classify_account_tenant("drive.google.com", Some("alice@gmail.com"), &corp),
            "personal"
        );
        assert_eq!(
            classify_account_tenant("upload.example.org", None, &corp),
            "unknown"
        );
    }

    #[test]
    fn tenant_classifier_rejects_substring_spoofing() {
        let corp = vec!["acme.com".to_string()];
        assert_eq!(
            classify_account_tenant("evil-acme.com", None, &corp),
            "unknown"
        );
        assert_eq!(
            classify_account_tenant("acme.com.attacker.tld", None, &corp),
            "unknown"
        );
        assert_eq!(
            classify_account_tenant("share.acme.com", None, &corp),
            "corporate"
        );
        assert_eq!(
            classify_account_tenant("acme.com", None, &corp),
            "corporate"
        );
    }

    #[test]
    fn profile_owner_extracts_windows_username() {
        let p = Path::new(r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\History");
        assert_eq!(profile_owner(p).as_deref(), Some("alice"));
        let other = Path::new(r"C:\Temp\History");
        assert_eq!(profile_owner(other), None);
    }
}
