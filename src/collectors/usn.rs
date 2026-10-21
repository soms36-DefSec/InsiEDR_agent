use super::Collector;
use crate::protocol::payload::{CollectorResult, QualityFlags};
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
use windows::Win32::Storage::FileSystem::{CreateFileW, GetDriveTypeW, GetLogicalDriveStringsW,
    GetVolumeInformationW, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::USN_REASON_FILE_DELETE;

const QUERY_USN: u32 = 0x000900e4;
const READ_USN: u32 = 0x000900bb;
const UNIX_EPOCH_FILETIME: i64 = 116_444_736_000_000_000;

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Bookmark {
    journal_id: u64,
    next_usn: i64,
    #[serde(default)]
    last_collected_unix: i64,
}

fn u16le(b: &[u8], i: usize) -> u16 { u16::from_le_bytes(b[i..i+2].try_into().unwrap()) }
fn u32le(b: &[u8], i: usize) -> u32 { u32::from_le_bytes(b[i..i+4].try_into().unwrap()) }
fn u64le(b: &[u8], i: usize) -> u64 { u64::from_le_bytes(b[i..i+8].try_into().unwrap()) }
fn i64le(b: &[u8], i: usize) -> i64 { i64::from_le_bytes(b[i..i+8].try_into().unwrap()) }

fn event_day(filetime: i64) -> Option<String> {
    let ticks = filetime.checked_sub(UNIX_EPOCH_FILETIME)?;
    DateTime::<Utc>::from_timestamp(ticks.div_euclid(10_000_000),
        (ticks.rem_euclid(10_000_000) * 100) as u32)
        .map(|d| d.format("%Y-%m-%d").to_string())
}

fn fixed_ntfs_volumes() -> Result<Vec<String>, String> {
    unsafe {
        let needed = GetLogicalDriveStringsW(None) as usize;
        if needed == 0 { return Err("drive enumeration failed".into()); }
        let mut buffer = vec![0u16; needed + 1];
        if GetLogicalDriveStringsW(Some(&mut buffer)) == 0 { return Err("drive enumeration failed".into()); }
        let mut volumes = Vec::new();
        for drive in buffer.split(|c| *c == 0).filter(|s| !s.is_empty()) {
            if GetDriveTypeW(PCWSTR::from_raw(drive.as_ptr())) != 3 { continue; }
            let mut fs_name = [0u16; 32];
            GetVolumeInformationW(PCWSTR::from_raw(drive.as_ptr()), None, None, None, None,
                Some(&mut fs_name)).map_err(|e| e.to_string())?;
            let len = fs_name.iter().position(|c| *c == 0).unwrap_or(fs_name.len());
            if String::from_utf16_lossy(&fs_name[..len]).eq_ignore_ascii_case("NTFS") {
                volumes.push(String::from_utf16_lossy(drive).trim_end_matches('\\').to_string());
            }
        }
        if volumes.is_empty() { return Err("no fixed NTFS volume".into()); }
        Ok(volumes)
    }
}

fn parse_records(data: &[u8], days: &mut BTreeMap<String, u64>) -> Result<u64, String> {
    let mut offset = 8;
    let mut records = 0;
    while offset < data.len() {
        if data.len() - offset < 60 { return Err("short USN record".into()); }
        let len = u32le(data, offset) as usize;
        if len > data.len() - offset { return Err("invalid USN record".into()); }
        let (minimum, timestamp_offset, reason_offset) = match u16le(data, offset + 4) {
            2 => (60, 32, 40),
            3 => (76, 48, 56),
            _ => return Err("unsupported USN version".into()),
        };
        if len < minimum { return Err("short USN record".into()); }
        if u32le(data, offset + reason_offset) & USN_REASON_FILE_DELETE != 0 {
            let day = event_day(i64le(data, offset + timestamp_offset)).ok_or("invalid USN timestamp")?;
            *days.entry(day).or_default() += 1;
        }
        records += 1;
        offset += len;
    }
    Ok(records)
}

fn read_volume(volume: &str, old: Option<Bookmark>) -> Result<(Bookmark, bool, BTreeMap<String, u64>, u64), String> {
    let path: Vec<u16> = format!(r"\\.\{}", volume).encode_utf16().chain(Some(0)).collect();
    unsafe {
        let handle = CreateFileW(PCWSTR::from_raw(path.as_ptr()), FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0), windows::Win32::Foundation::HANDLE(ptr::null_mut()))
            .map_err(|e| e.to_string())?;
        if handle == INVALID_HANDLE_VALUE { return Err("invalid volume handle".into()); }
        let result = (|| {
            let mut info = [0u8; 80];
            let mut returned = 0u32;
            DeviceIoControl(handle, QUERY_USN, None, 0, Some(info.as_mut_ptr() as *mut c_void),
                info.len() as u32, Some(&mut returned), None).map_err(|e| e.to_string())?;
            if returned < 32 { return Err("short USN journal metadata".into()); }
            let journal_id = u64le(&info, 0);
            let end = i64le(&info, 16);
            let lowest_valid = i64le(&info, 24);
            let gap = old.map_or(true, |b| b.journal_id != journal_id || b.next_usn < lowest_valid || b.next_usn > end);
            let mut cursor = if gap { end } else { old.unwrap().next_usn };
            let mut days = BTreeMap::new();
            let mut records = 0;
            for _ in 0..256 {
                if cursor >= end { break; }
                let mut request = [0u8; 40];
                request[0..8].copy_from_slice(&cursor.to_le_bytes());
                request[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
                request[32..40].copy_from_slice(&journal_id.to_le_bytes());
                let mut output = [0u8; 65536];
                DeviceIoControl(handle, READ_USN, Some(request.as_ptr() as *const c_void),
                    request.len() as u32, Some(output.as_mut_ptr() as *mut c_void),
                    output.len() as u32, Some(&mut returned), None).map_err(|e| e.to_string())?;
                if returned < 8 { return Err("short USN read".into()); }
                let next = i64le(&output, 0);
                if next <= cursor { return Err("USN read made no progress".into()); }
                records += parse_records(&output[..returned as usize], &mut days)?;
                cursor = next;
            }
            if cursor < end { return Err("USN backlog exceeded read budget".into()); }
            Ok((Bookmark { journal_id, next_usn: cursor,
                last_collected_unix: Utc::now().timestamp() }, gap, days, records))
        })();
        let _ = CloseHandle(handle);
        result
    }
}

pub struct UsnCollector;
impl UsnCollector { pub fn new() -> Self { Self } }
impl Collector for UsnCollector {
    fn name(&self) -> &'static str { "usn-monitor" }
    fn collect(&self) -> CollectorResult {
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let path = std::env::var_os("PROGRAMDATA").map(|p| PathBuf::from(p).join("InsiEDR/usn_bookmarks.json"));
        let old: HashMap<String, Bookmark> = path.as_ref().and_then(|p| fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let mut next = old.clone();
        let mut gap = false;
        let mut errors = Vec::new();
        let mut days = BTreeMap::<String, u64>::new();
        let mut records = 0u64;
        let mut volumes = BTreeMap::new();
        match fixed_ntfs_volumes() {
            Ok(found) => for volume in found {
                match read_volume(&volume, old.get(&volume).copied()) {
                    Ok((bookmark, volume_gap, counts, volume_records)) => {
                        gap |= volume_gap;
                        records += volume_records;
                        for (day, count) in counts { *days.entry(day).or_default() += count; }
                        volumes.insert(volume.clone(), json!({"journal_id": bookmark.journal_id,
                            "next_usn": bookmark.next_usn, "journal_gap_detected": volume_gap,
                            "journal_gap_since_unix": if volume_gap {old.get(&volume).map(|b| b.last_collected_unix)} else {None}}));
                        next.insert(volume, bookmark);
                    }
                    Err(e) => { gap = true; errors.push(format!("{volume}: {e}")); }
                }
            },
            Err(e) => { gap = true; errors.push(e); }
        }
        if let Some(path) = path {
            if path.parent().map_or(true, |p| fs::create_dir_all(p).is_err()) { gap = true; }
            let temp = path.with_extension("tmp");
            if fs::write(&temp, serde_json::to_vec(&next).unwrap_or_default()).is_err()
                || fs::rename(&temp, &path).is_err() {
                gap = true; errors.push("cannot persist USN bookmarks".into());
            }
        } else { gap = true; errors.push("PROGRAMDATA unavailable".into()); }
        if gap { days.clear(); }
        CollectorResult::success(self.name(), now,
            json!({"usn_records_captured": records, "daily_file_deletes_utc": days, "volumes": volumes,
                "journal_gap_detected": gap, "errors": errors}),
            QualityFlags { exact: !gap, partial: gap, elevated: true, heuristic: false })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
