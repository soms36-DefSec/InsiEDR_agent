use super::{Collector, CollectorId};
use crate::protocol::payload::{CollectorResult, QualityFlags};
use crate::spool::sqlite_spool::{CursorUpdate, ObservationInput, SqliteSpooler};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::ffi::c_void;
use std::fs;
use std::path::PathBuf;
use std::ptr;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::{
    USN_REASON_CLOSE, USN_REASON_DATA_EXTEND, USN_REASON_DATA_OVERWRITE, USN_REASON_FILE_CREATE,
    USN_REASON_FILE_DELETE, USN_REASON_RENAME_NEW_NAME, USN_REASON_RENAME_OLD_NAME,
};
use windows::Win32::System::IO::DeviceIoControl;

// From Windows' own definitions: a hand-typed QUERY code (0x900e4 instead of 0x900f4) made every
// volume fail with "Incorrect function".
const QUERY_USN: u32 = windows::Win32::System::Ioctl::FSCTL_QUERY_USN_JOURNAL;
const READ_USN: u32 = windows::Win32::System::Ioctl::FSCTL_READ_USN_JOURNAL;
const UNIX_EPOCH_FILETIME: i64 = 116_444_736_000_000_000;
const MAX_DETAILED_USN_EVENTS_PER_CYCLE: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsnFileEvent {
    pub volume: String,
    pub usn: i64,
    pub file_ref: u64,
    pub parent_ref: u64,
    pub timestamp_ms: i64,
    pub reason: u32,
    pub action: String,
    pub file_name: String,
}

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct Bookmark {
    pub journal_id: u64,
    pub next_usn: i64,
    #[serde(default)]
    pub last_collected_unix: i64,
}

#[derive(Debug, Clone)]
pub struct UsnGapInterval {
    pub started_at: Option<String>,
    pub ended_at: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct UsnVolumeDelta {
    pub bookmark: Bookmark,
    pub gap: Option<UsnGapInterval>,
    pub days: BTreeMap<String, u64>,
    pub records: u64,
    pub file_events: Vec<UsnFileEvent>,
    /// More journal records were waiting than one cycle may read. The cursor still advances to where
    /// reading stopped, so the rest is read next cycle instead of the volume failing forever.
    pub backlog_pending: bool,
}

/// Marker in the error text for a volume without an active change journal (Win32 1179). Windows only
/// creates the journal on the system volume by default, so a second NTFS disk is normal, not a failure.
pub const JOURNAL_NOT_ACTIVE: &str = "journal_not_active";
const ERROR_JOURNAL_NOT_ACTIVE: u32 = 1179;

fn u16le(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
fn u32le(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64le(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}
fn i64le(b: &[u8], i: usize) -> i64 {
    i64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

fn event_day(filetime: i64) -> Option<String> {
    let ticks = filetime.checked_sub(UNIX_EPOCH_FILETIME)?;
    DateTime::<Utc>::from_timestamp(
        ticks.div_euclid(10_000_000),
        (ticks.rem_euclid(10_000_000) * 100) as u32,
    )
    .map(|d| d.format("%Y-%m-%d").to_string())
}

fn fixed_ntfs_volumes() -> Result<Vec<String>, String> {
    unsafe {
        let needed = GetLogicalDriveStringsW(None) as usize;
        if needed == 0 {
            return Err("drive enumeration failed".into());
        }
        let mut buffer = vec![0u16; needed + 1];
        if GetLogicalDriveStringsW(Some(&mut buffer)) == 0 {
            return Err("drive enumeration failed".into());
        }
        let mut volumes = Vec::new();
        for drive in buffer.split(|c| *c == 0).filter(|s| !s.is_empty()) {
            if GetDriveTypeW(PCWSTR::from_raw(drive.as_ptr())) != 3 {
                continue;
            }
            let mut fs_name = [0u16; 32];
            GetVolumeInformationW(
                PCWSTR::from_raw(drive.as_ptr()),
                None,
                None,
                None,
                None,
                Some(&mut fs_name),
            )
            .map_err(|e| e.to_string())?;
            let len = fs_name
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(fs_name.len());
            if String::from_utf16_lossy(&fs_name[..len]).eq_ignore_ascii_case("NTFS") {
                volumes.push(
                    String::from_utf16_lossy(drive)
                        .trim_end_matches('\\')
                        .to_string(),
                );
            }
        }
        if volumes.is_empty() {
            return Err("no fixed NTFS volume".into());
        }
        Ok(volumes)
    }
}

fn filetime_to_unix_ms(filetime: i64) -> Option<i64> {
    let ticks = filetime.checked_sub(UNIX_EPOCH_FILETIME)?;
    Some(ticks.div_euclid(10_000))
}

fn classify_usn_reason(reason: u32) -> Option<&'static str> {
    if reason & USN_REASON_FILE_DELETE != 0 {
        Some("delete")
    } else if reason & USN_REASON_RENAME_OLD_NAME != 0 {
        Some("rename_old")
    } else if reason & USN_REASON_RENAME_NEW_NAME != 0 {
        Some("rename_new")
    } else if reason & USN_REASON_FILE_CREATE != 0 {
        Some("create")
    } else if reason & (USN_REASON_DATA_EXTEND | USN_REASON_DATA_OVERWRITE) != 0 {
        Some("write")
    } else if reason & USN_REASON_CLOSE != 0 {
        Some("close")
    } else {
        None
    }
}

pub fn parse_records(data: &[u8], days: &mut BTreeMap<String, u64>) -> Result<u64, String> {
    parse_records_with_events(data, "", days, None)
}

pub fn parse_records_with_events(
    data: &[u8],
    volume: &str,
    days: &mut BTreeMap<String, u64>,
    mut out_events: Option<&mut Vec<UsnFileEvent>>,
) -> Result<u64, String> {
    let mut offset = 8;
    let mut records = 0;
    while offset < data.len() {
        if data.len() - offset < 60 {
            return Err("short USN record".into());
        }
        let len = u32le(data, offset) as usize;
        if len > data.len() - offset {
            return Err("invalid USN record".into());
        }
        let (minimum, timestamp_offset, reason_offset, usn_offset, fn_len_off, fn_off_off) =
            match u16le(data, offset + 4) {
                2 => (60, 32, 40, 24, 56, 58),
                3 => (76, 48, 56, 40, 72, 74),
                _ => return Err("unsupported USN version".into()),
            };
        if len < minimum {
            return Err("short USN record".into());
        }
        let reason = u32le(data, offset + reason_offset);
        let raw_ts = i64le(data, offset + timestamp_offset);
        if reason & USN_REASON_FILE_DELETE != 0 {
            let day = event_day(raw_ts).ok_or("invalid USN timestamp")?;
            *days.entry(day).or_default() += 1;
        }
        if let Some(ref mut events_vec) = out_events {
            if events_vec.len() < MAX_DETAILED_USN_EVENTS_PER_CYCLE {
                if let Some(action) = classify_usn_reason(reason) {
                    let name_len = u16le(data, offset + fn_len_off) as usize;
                    let name_off = u16le(data, offset + fn_off_off) as usize;
                    if name_len > 0 && name_off >= minimum && name_off + name_len <= len {
                        let utf16_units: Vec<u16> = data
                            [offset + name_off..offset + name_off + name_len]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        let file_name = String::from_utf16_lossy(&utf16_units);
                        let file_ref = u64le(data, offset + 8);
                        let parent_ref = u64le(data, offset + 16);
                        let usn = i64le(data, offset + usn_offset);
                        events_vec.push(UsnFileEvent {
                            volume: volume.to_string(),
                            usn,
                            file_ref,
                            parent_ref,
                            timestamp_ms: filetime_to_unix_ms(raw_ts).unwrap_or(0),
                            reason,
                            action: action.to_string(),
                            file_name,
                        });
                    }
                }
            }
        }
        records += 1;
        offset += len;
    }
    Ok(records)
}

/// Evaluates whether the prior cursor matches the current journal generation and retained range.
pub fn evaluate_journal_continuity(
    old: Option<Bookmark>,
    journal_id: u64,
    end: i64,
    lowest_valid: i64,
    now_rfc3339: &str,
) -> (i64, Option<UsnGapInterval>) {
    match old {
        None => (
            end,
            Some(UsnGapInterval {
                started_at: None,
                ended_at: now_rfc3339.to_string(),
                reason: "usn_initial_baseline_no_prior_cursor".to_string(),
            }),
        ),
        Some(prev) => {
            let prev_time = DateTime::from_timestamp(prev.last_collected_unix, 0)
                .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
            if prev.journal_id != journal_id {
                (
                    end,
                    Some(UsnGapInterval {
                        started_at: prev_time,
                        ended_at: now_rfc3339.to_string(),
                        reason: format!(
                            "usn_journal_generation_changed ({} -> {})",
                            prev.journal_id, journal_id
                        ),
                    }),
                )
            } else if prev.next_usn < lowest_valid || prev.next_usn > end {
                (
                    end,
                    Some(UsnGapInterval {
                        started_at: prev_time,
                        ended_at: now_rfc3339.to_string(),
                        reason: format!(
                            "usn_cursor_outside_retained_history (cursor={}, lowest_valid={}, end={})",
                            prev.next_usn, lowest_valid, end
                        ),
                    }),
                )
            } else {
                (prev.next_usn, None)
            }
        }
    }
}

pub fn read_volume_with_cursor(
    volume: &str,
    old: Option<Bookmark>,
) -> Result<UsnVolumeDelta, String> {
    let path: Vec<u16> = format!(r"\\.\{}", volume)
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let now_dt = Utc::now();
    let now_str = now_dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    unsafe {
        // Volume handles need administrator rights. Backup semantics and the backup/volume privileges
        // let the SYSTEM service open them even when another program holds the volume; without them
        // every read failed with access denied and the sensor stayed silent.
        let open = || {
            CreateFileW(
                PCWSTR::from_raw(path.as_ptr()),
                FILE_GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                windows::Win32::Foundation::HANDLE(ptr::null_mut()),
            )
        };
        let handle = match open() {
            Ok(h) => h,
            Err(e) if e.code() == windows::Win32::Foundation::E_ACCESSDENIED => {
                let _ = crate::core::privileges::enable_privilege("SeBackupPrivilege");
                let _ = crate::core::privileges::enable_privilege("SeManageVolumePrivilege");
                open().map_err(|e| format!("volume handle denied (needs elevation): {e}"))?
            }
            Err(e) => return Err(e.to_string()),
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err("invalid volume handle".into());
        }
        let result = (|| {
            let mut info = [0u8; 80];
            let mut returned = 0u32;
            DeviceIoControl(
                handle,
                QUERY_USN,
                None,
                0,
                Some(info.as_mut_ptr() as *mut c_void),
                info.len() as u32,
                Some(&mut returned),
                None,
            )
            .map_err(|e| {
                if e.code() == windows::core::HRESULT::from_win32(ERROR_JOURNAL_NOT_ACTIVE) {
                    format!("{JOURNAL_NOT_ACTIVE}: {e}")
                } else {
                    e.to_string()
                }
            })?;
            if returned < 32 {
                return Err("short USN journal metadata".into());
            }
            let journal_id = u64le(&info, 0);
            let end = i64le(&info, 16);
            let lowest_valid = i64le(&info, 24);
            let (mut cursor, gap) =
                evaluate_journal_continuity(old, journal_id, end, lowest_valid, &now_str);
            let mut days = BTreeMap::new();
            let mut records = 0;
            let mut file_events = Vec::new();
            for _ in 0..256 {
                if cursor >= end {
                    break;
                }
                let mut request = [0u8; 40];
                request[0..8].copy_from_slice(&cursor.to_le_bytes());
                request[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
                request[32..40].copy_from_slice(&journal_id.to_le_bytes());
                let mut output = [0u8; 65536];
                DeviceIoControl(
                    handle,
                    READ_USN,
                    Some(request.as_ptr() as *const c_void),
                    request.len() as u32,
                    Some(output.as_mut_ptr() as *mut c_void),
                    output.len() as u32,
                    Some(&mut returned),
                    None,
                )
                .map_err(|e| e.to_string())?;
                if returned < 8 {
                    return Err("short USN read".into());
                }
                let next = i64le(&output, 0);
                if next <= cursor {
                    return Err("USN read made no progress".into());
                }
                records += parse_records_with_events(
                    &output[..returned as usize],
                    volume,
                    &mut days,
                    Some(&mut file_events),
                )?;
                cursor = next;
            }
            // A busy PC can write more than the per-cycle budget. Failing here used to leave the cursor
            // where it was, so the backlog only grew and the sensor reported nothing ever again.
            let backlog_pending = cursor < end;
            Ok(UsnVolumeDelta {
                bookmark: Bookmark {
                    journal_id,
                    next_usn: cursor,
                    last_collected_unix: now_dt.timestamp(),
                },
                gap,
                days,
                records,
                file_events,
                backlog_pending,
            })
        })();
        let _ = CloseHandle(handle);
        result
    }
}

pub struct UsnCollector;
impl UsnCollector {
    pub fn new() -> Self {
        Self
    }

    fn load_legacy_bookmarks() -> HashMap<String, Bookmark> {
        std::env::var_os("PROGRAMDATA")
            .map(|p| PathBuf::from(p).join("InsiEDR/usn_bookmarks.json"))
            .and_then(|p| fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Collects USN journal changes using SQLite-backed atomic cursors so a bookmark
    /// never advances ahead of its committed observation record.
    pub fn collect_with_spool(
        &self,
        spool: Option<&SqliteSpooler>,
        window_id: &str,
    ) -> CollectorResult {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let legacy_bookmarks = Self::load_legacy_bookmarks();

        let mut gap = false;
        let mut errors = Vec::new();
        let mut loss_intervals = Vec::new();
        let mut days = BTreeMap::<String, u64>::new();
        let mut records = 0u64;
        let mut volumes = BTreeMap::new();
        let mut volumes_read = 0usize;
        let mut volumes_without_journal = Vec::new();
        let mut backlog_volumes = Vec::new();
        let mut gap_days = BTreeMap::<String, u64>::new();

        match fixed_ntfs_volumes() {
            Ok(found) => {
                for volume in found {
                    let old_cursor = spool
                        .and_then(|s| s.load_cursor("usn-monitor", &volume).ok().flatten())
                        .and_then(|stored| {
                            let jid = stored.generation.parse::<u64>().ok()?;
                            let next_usn = stored.cursor_value.parse::<i64>().ok()?;
                            let last_unix = stored
                                .last_event_time
                                .as_deref()
                                .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                                .map(|dt| dt.timestamp())
                                .unwrap_or(0);
                            Some(Bookmark {
                                journal_id: jid,
                                next_usn,
                                last_collected_unix: last_unix,
                            })
                        })
                        .or_else(|| legacy_bookmarks.get(&volume).copied());

                    match read_volume_with_cursor(&volume, old_cursor) {
                        Ok(delta) => {
                            let volume_gap = delta.gap.is_some();
                            gap |= volume_gap;
                            volumes_read += 1;
                            if delta.backlog_pending {
                                backlog_volumes.push(volume.clone());
                            }
                            records += delta.records;
                            // Deletes from a volume with a gap are kept apart: they are real, but the
                            // interval is incomplete, so they must not be mistaken for a full count.
                            let target = if volume_gap { &mut gap_days } else { &mut days };
                            for (day, count) in &delta.days {
                                *target.entry(day.clone()).or_default() += *count;
                            }

                            if let Some(ref g) = delta.gap {
                                loss_intervals.push(json!({
                                    "volume": volume,
                                    "started_at": g.started_at,
                                    "ended_at": g.ended_at,
                                    "reason": g.reason,
                                }));
                            }

                            let vol_payload = json!({
                                "volume": volume,
                                "journal_id": delta.bookmark.journal_id,
                                "next_usn": delta.bookmark.next_usn,
                                "records_captured": delta.records,
                                "daily_file_deletes_utc": delta.days,
                                "recent_file_events_count": delta.file_events.len(),
                                "journal_gap_detected": volume_gap,
                                "gap_interval": delta.gap.as_ref().map(|g| json!({
                                    "started_at": g.started_at,
                                    "ended_at": g.ended_at,
                                    "reason": g.reason,
                                })),
                            });

                            if let Some(s) = spool {
                                let payload_bytes =
                                    serde_json::to_vec(&vol_payload).unwrap_or_default();
                                let source_rec_id = format!(
                                    "{}:{}",
                                    delta.bookmark.journal_id, delta.bookmark.next_usn
                                );
                                let gen_str = delta.bookmark.journal_id.to_string();
                                let cur_str = delta.bookmark.next_usn.to_string();
                                let obs_in = ObservationInput {
                                    source_id: "usn-monitor",
                                    partition_key: &volume,
                                    source_record_id: &source_rec_id,
                                    occurred_at: &now,
                                    observed_at: &now,
                                    window_id,
                                    coverage_status: if volume_gap {
                                        "partial"
                                    } else {
                                        "observed"
                                    },
                                    payload_bytes: &payload_bytes,
                                };
                                let cur_up = CursorUpdate {
                                    source_id: "usn-monitor",
                                    partition_key: &volume,
                                    generation: &gen_str,
                                    cursor_value: &cur_str,
                                    last_event_time: Some(&now),
                                };
                                let gap_ref = delta.gap.as_ref().map(|g| {
                                    (
                                        window_id,
                                        g.started_at.as_deref(),
                                        g.ended_at.as_str(),
                                        g.reason.as_str(),
                                    )
                                });
                                if let Err(e) = s.commit_observation_with_cursor(
                                    Some(&obs_in),
                                    &cur_up,
                                    gap_ref,
                                ) {
                                    gap = true;
                                    errors.push(format!(
                                        "{volume}: SQLite cursor commit failed: {e}"
                                    ));
                                }
                            }

                            volumes.insert(volume.clone(), vol_payload);
                        }
                        Err(e) if e.starts_with(JOURNAL_NOT_ACTIVE) => {
                            volumes_without_journal.push(volume.clone());
                        }
                        Err(e) => {
                            gap = true;
                            let reason = format!("{volume}: {e}");
                            errors.push(reason.clone());
                            if let Some(s) = spool {
                                let _ = s.record_coverage_gap(
                                    "usn-monitor",
                                    &volume,
                                    old_cursor
                                        .and_then(|b| {
                                            DateTime::from_timestamp(b.last_collected_unix, 0).map(
                                                |d| {
                                                    d.to_rfc3339_opts(
                                                        chrono::SecondsFormat::Millis,
                                                        true,
                                                    )
                                                },
                                            )
                                        })
                                        .as_deref(),
                                    &now,
                                    &reason,
                                    Some(window_id),
                                );
                            }
                        }
                    }
                }
            }
            Err(e) => {
                gap = true;
                errors.push(e.clone());
                if let Some(s) = spool {
                    let _ =
                        s.record_coverage_gap("usn-monitor", "*", None, &now, &e, Some(window_id));
                }
            }
        }

        // Count deletes from every volume read without a gap. Only when no volume could be read at all is
        // the count unknown (null). Before, one failing or journal-less disk nulled the count for good.
        let file_delete_count = if volumes_read == 0 {
            serde_json::Value::Null
        } else {
            json!(days.values().copied().sum::<u64>())
        };
        let partial_file_delete_count = gap_days.values().copied().sum::<u64>();
        let backlog_pending = !backlog_volumes.is_empty();
        CollectorResult::success(
            self.name(),
            now,
            json!({
                "usn_records_captured": records,
                "daily_file_deletes_utc": days,
                "file_delete_count": file_delete_count,
                "volumes": volumes,
                "journal_gap_detected": gap,
                "partial_interval_file_deletes": partial_file_delete_count,
                "volumes_read": volumes_read,
                "volumes_without_journal": volumes_without_journal,
                "backlog_pending_volumes": backlog_volumes,
                "loss_intervals": loss_intervals,
                "errors": errors,
            }),
            QualityFlags {
                exact: !gap && !backlog_pending,
                partial: gap || backlog_pending,
                elevated: true,
                heuristic: false,
            },
        )
    }
}

impl Default for UsnCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for UsnCollector {
    fn id(&self) -> CollectorId {
        CollectorId::UsnMonitor
    }

    fn collect(&self) -> CollectorResult {
        self.collect_with_spool(None, "stateless")
    }

    fn collect_with_spool(
        &self,
        spooler: Option<&crate::spool::sqlite_spool::SqliteSpooler>,
        window_id: &str,
    ) -> CollectorResult {
        UsnCollector::collect_with_spool(self, spooler, window_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_request_codes_match_windows() {
        assert_eq!(QUERY_USN, 0x0009_00f4);
        assert_eq!(READ_USN, 0x0009_00bb);
    }

    #[test]
    fn bins_v2_and_v3_deletions_on_record_dates() {
        let timestamp = UNIX_EPOCH_FILETIME + 1_700_000_000_i64 * 10_000_000;
        let mut records = vec![0u8; 8 + 60 + 76];
        records[8..12].copy_from_slice(&60u32.to_le_bytes());
        records[12..14].copy_from_slice(&2u16.to_le_bytes());
        records[40..48].copy_from_slice(&timestamp.to_le_bytes());
        records[48..52].copy_from_slice(&USN_REASON_FILE_DELETE.to_le_bytes());
        let v3 = 8 + 60;
        records[v3..v3 + 4].copy_from_slice(&76u32.to_le_bytes());
        records[v3 + 4..v3 + 6].copy_from_slice(&3u16.to_le_bytes());
        records[v3 + 48..v3 + 56].copy_from_slice(&timestamp.to_le_bytes());
        records[v3 + 56..v3 + 60].copy_from_slice(&USN_REASON_FILE_DELETE.to_le_bytes());
        let mut days = BTreeMap::new();
        assert_eq!(parse_records(&records, &mut days).unwrap(), 2);
        assert_eq!(days.values().next(), Some(&2));
    }

    #[test]
    fn usn_continuity_detects_journal_reset_and_retention_loss_intervals() {
        let now = "2026-11-26T10:00:00.000Z";
        let old = Bookmark {
            journal_id: 100,
            next_usn: 5000,
            last_collected_unix: 1_700_000_000,
        };

        // Normal contiguous continuation
        let (cursor_ok, gap_ok) = evaluate_journal_continuity(Some(old), 100, 9000, 4000, now);
        assert_eq!(cursor_ok, 5000);
        assert!(gap_ok.is_none());

        // Journal generation changed -> explicit loss interval returned
        let (cursor_gen, gap_gen) = evaluate_journal_continuity(Some(old), 101, 200, 0, now);
        assert_eq!(cursor_gen, 200);
        let g1 = gap_gen.expect("must emit loss interval on journal_id change");
        assert!(g1.reason.contains("generation_changed"));
        assert!(g1.started_at.is_some());

        // Cursor fell behind lowest_valid_usn -> explicit loss interval returned
        let (cursor_low, gap_low) = evaluate_journal_continuity(Some(old), 100, 9000, 6000, now);
        assert_eq!(cursor_low, 9000);
        let g2 = gap_low.expect("must emit loss interval when cursor < lowest_valid");
        assert!(g2.reason.contains("outside_retained_history"));
    }
}
