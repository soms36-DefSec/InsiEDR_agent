use crate::etw::types::{
    EtwDnsQuery, EtwEvent, EtwFileIo, EtwFileOp, EtwImageLoad, EtwLsassOpenProcess,
    EtwProcessStart, EtwProcessStop,
};
use chrono::Utc;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows::core::{GUID, HSTRING, PWSTR};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Diagnostics::Etw::{
    TdhGetEventInformation, TdhGetProperty, TdhGetPropertySize, EVENT_RECORD,
    PROPERTY_DATA_DESCRIPTOR, TRACE_EVENT_INFO,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

pub const KERNEL_PROCESS_GUID: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
pub const DNS_CLIENT_GUID: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
pub const KERNEL_FILE_GUID: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
pub const KERNEL_AUDIT_API_CALLS_GUID: GUID =
    GUID::from_u128(0xe02a841c_75a3_4fa7_afc8_ae09cf9b7f23);
pub const KERNEL_AUDIT_API_OPENPROCESS_EVENT_ID: u16 = 5;

static LSASS_PID_CACHE: OnceLock<Mutex<(u32, Instant)>> = OnceLock::new();

fn find_lsass_pid() -> u32 {
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return 0;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut pid = 0u32;
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                if name.eq_ignore_ascii_case("lsass.exe") {
                    pid = entry.th32ProcessID;
                    break;
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        pid
    }
}

pub fn get_lsass_pid_cached() -> u32 {
    let cache =
        LSASS_PID_CACHE.get_or_init(|| Mutex::new((0, Instant::now() - Duration::from_secs(60))));
    if let Ok(mut guard) = cache.lock() {
        if guard.0 != 0 && guard.1.elapsed() < Duration::from_secs(30) {
            return guard.0;
        }
        let pid = find_lsass_pid();
        *guard = (pid, Instant::now());
        pid
    } else {
        find_lsass_pid()
    }
}

fn query_process_image_path(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    if pid == 4 {
        return Some("system".to_string());
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 520];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        );
        let _ = CloseHandle(handle);
        if ok.is_ok() && size > 0 {
            Some(String::from_utf16_lossy(&buf[..size as usize]).to_lowercase())
        } else {
            None
        }
    }
}

/// Microsoft-Windows-DNS-Client event 3008, "DNS query is completed": one per lookup, carrying the final
/// status and answers. The provider also writes 3006/3009/3010/3011/3020 for the same lookup, so taking
/// every event with a QueryName counted one lookup several times.
pub const DNS_QUERY_COMPLETED_EVENT_ID: u16 = 3008;

/// DNS-Client events seen and parsed, so a silent DNS sensor can be told apart in the field: no events
/// at all (provider not delivering) versus events that arrive but cannot be decoded.
pub static DNS_EVENTS_SEEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static DNS_EVENTS_UNPARSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Debug, Clone)]
pub enum EtwPropertyValue {
    String(String),
    UInt32(u32),
    UInt64(u64),
    Int32(i32),
    Int64(i64),
    Bytes(Vec<u8>),
}

impl EtwPropertyValue {
    pub fn as_string(&self) -> String {
        match self {
            EtwPropertyValue::String(s) => s.clone(),
            EtwPropertyValue::UInt32(u) => u.to_string(),
            EtwPropertyValue::UInt64(u) => u.to_string(),
            EtwPropertyValue::Int32(i) => i.to_string(),
            EtwPropertyValue::Int64(i) => i.to_string(),
            EtwPropertyValue::Bytes(b) => format!("<{} bytes>", b.len()),
        }
    }

    pub fn as_u32(&self) -> u32 {
        match self {
            EtwPropertyValue::UInt32(u) => *u,
            EtwPropertyValue::Int32(i) => *i as u32,
            EtwPropertyValue::UInt64(u) => *u as u32,
            EtwPropertyValue::Int64(i) => *i as u32,
            EtwPropertyValue::String(s) => s.parse().unwrap_or(0),
            _ => 0,
        }
    }

    pub fn as_u64(&self) -> u64 {
        match self {
            EtwPropertyValue::UInt64(u) => *u,
            EtwPropertyValue::UInt32(u) => *u as u64,
            EtwPropertyValue::Int64(i) => *i as u64,
            EtwPropertyValue::Int32(i) => *i as u64,
            EtwPropertyValue::String(s) => s.parse().unwrap_or(0),
            _ => 0,
        }
    }
}

pub fn parse_sid_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let revision = bytes[0];
    let sub_auth_count = bytes[1] as usize;
    if bytes.len() < 8 + sub_auth_count * 4 {
        return None;
    }
    let mut id_auth: u64 = 0;
    for &b in &bytes[2..8] {
        id_auth = (id_auth << 8) | (b as u64);
    }
    let mut sid_str = format!("S-{}-{}", revision, id_auth);
    for i in 0..sub_auth_count {
        let offset = 8 + i * 4;
        let sub_auth = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        sid_str.push_str(&format!("-{}", sub_auth));
    }
    Some(sid_str)
}

/// Network files appear as `\Device\Mup\server\share\...`, sometimes with redirector parts that
/// start with `;`. Turns them into `\\server\share\...`; other paths stay as they are.
fn network_path_to_unc(path: &str) -> String {
    const MUP: &str = r"\Device\Mup\";
    match path.get(..MUP.len()) {
        Some(prefix) if prefix.eq_ignore_ascii_case(MUP) => {
            let parts: Vec<&str> = path[MUP.len()..]
                .split('\\')
                .filter(|p| !p.starts_with(';'))
                .collect();
            format!(r"\\{}", parts.join(r"\"))
        }
        _ => path.to_string(),
    }
}

/// Swaps the volume in `\Device\HarddiskVolume3\a.txt` for its drive letter (`C:\a.txt`), the form every
/// other source uses. A volume without a letter keeps its device path.
fn volume_to_drive(path: String, drives: &[(String, String)]) -> String {
    for (device, letter) in drives {
        if let Some(rest) = path.get(device.len()..) {
            if rest.starts_with('\\') && path[..device.len()].eq_ignore_ascii_case(device) {
                return format!("{letter}{rest}");
            }
        }
    }
    path
}

fn mounted_drives() -> Vec<(String, String)> {
    ('A'..='Z')
        .filter_map(|c| {
            let letter = format!("{c}:");
            let mut device = [0u16; 260];
            let len = unsafe { QueryDosDeviceW(&HSTRING::from(&letter), Some(&mut device)) };
            let end = device.iter().position(|&u| u == 0)?;
            (len > 0).then(|| (String::from_utf16_lossy(&device[..end]), letter))
        })
        .collect()
}

/// Path of a kernel event in the form the other sources use.
fn kernel_path(path: &str) -> String {
    type Drives = Option<(Instant, Vec<(String, String)>)>;
    static DRIVES: Mutex<Drives> = Mutex::new(None);
    let path = network_path_to_unc(path);
    if !path.starts_with(r"\Device\") {
        return path;
    }
    let Ok(mut drives) = DRIVES.lock() else {
        return path;
    };
    // Read again every second, so files on a stick that was just plugged in get their drive letter.
    let (read_at, map) = drives.get_or_insert_with(|| (Instant::now(), mounted_drives()));
    if read_at.elapsed() > Duration::from_secs(1) {
        (*read_at, *map) = (Instant::now(), mounted_drives());
    }
    volume_to_drive(path, map)
}

pub unsafe fn parse_event_record(record: *const EVENT_RECORD) -> Option<EtwEvent> {
    if record.is_null() {
        return None;
    }
    let rec = &*record;
    let provider_id = rec.EventHeader.ProviderId;
    let event_id = rec.EventHeader.EventDescriptor.Id;

    if provider_id != KERNEL_PROCESS_GUID
        && provider_id != DNS_CLIENT_GUID
        && provider_id != KERNEL_FILE_GUID
        && provider_id != KERNEL_AUDIT_API_CALLS_GUID
    {
        return None;
    }
    if provider_id == KERNEL_AUDIT_API_CALLS_GUID {
        if event_id != KERNEL_AUDIT_API_OPENPROCESS_EVENT_ID {
            return None;
        }
        // Fast-path filter before TDH decode: Event 5 starts with TargetProcessId (u32).
        if rec.UserDataLength < 4 || rec.UserData.is_null() {
            return None;
        }
        let raw_target = std::slice::from_raw_parts(rec.UserData as *const u8, 4);
        let target_pid_hint =
            u32::from_ne_bytes([raw_target[0], raw_target[1], raw_target[2], raw_target[3]]);
        let lsass_pid = get_lsass_pid_cached();
        if lsass_pid == 0 || target_pid_hint != lsass_pid {
            return None;
        }
    }
    if provider_id == DNS_CLIENT_GUID {
        if event_id != DNS_QUERY_COMPLETED_EVENT_ID {
            return None; // skip the expensive TDH decode for the other events of the same lookup
        }
        DNS_EVENTS_SEEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    // One lookup raises several DNS-Client events. Only 3008 (query completed) has the result.
    if provider_id == DNS_CLIENT_GUID && event_id != 3008 {
        return None;
    }

    // These file events carry no path, and nothing downstream can use them without one.
    if provider_id == KERNEL_FILE_GUID && !matches!(event_id, 12 | 26 | 27 | 30) {
        return None;
    }

    let mut buffer_size = 0u32;
    let _ = TdhGetEventInformation(record, None, None, &mut buffer_size);
    if buffer_size == 0 {
        return None;
    }

    let mut buffer = vec![0u8; buffer_size as usize];
    let p_info = buffer.as_mut_ptr() as *mut TRACE_EVENT_INFO;
    if TdhGetEventInformation(record, None, Some(p_info), &mut buffer_size) != 0 {
        return None;
    }

    let info = &*p_info;
    let count = info.TopLevelPropertyCount;
    let props = std::slice::from_raw_parts(info.EventPropertyInfoArray.as_ptr(), count as usize);

    let mut map: HashMap<String, EtwPropertyValue> = HashMap::with_capacity(count as usize);

    for prop in props {
        if (prop.NameOffset as usize) >= buffer_size as usize {
            continue;
        }
        let name_ptr = (p_info as usize + prop.NameOffset as usize) as *const u16;
        let max_chars = (buffer_size as usize - prop.NameOffset as usize) / 2;
        let mut len = 0;
        while len < max_chars && *name_ptr.add(len) != 0 {
            len += 1;
        }
        let name = String::from_utf16_lossy(std::slice::from_raw_parts(name_ptr, len));

        let pdd = PROPERTY_DATA_DESCRIPTOR {
            PropertyName: name_ptr as u64,
            ArrayIndex: u32::MAX,
            Reserved: 0,
        };

        let mut prop_size = 0u32;
        if TdhGetPropertySize(record, None, &[pdd], &mut prop_size) == 0 && prop_size > 0 {
            let mut val_buf = vec![0u8; prop_size as usize];
            if TdhGetProperty(record, None, &[pdd], &mut val_buf) == 0 {
                let in_type = prop.Anonymous1.nonStructType.InType;
                let parsed_val = match in_type {
                    1 => {
                        // TDH_INTYPE_UNICODESTRING (UTF-16) - Alignment-Safe chunks
                        let u16_vec: Vec<u16> = val_buf
                            .chunks_exact(2)
                            .map(|chunk| u16::from_ne_bytes([chunk[0], chunk[1]]))
                            .collect();
                        let s = String::from_utf16_lossy(&u16_vec)
                            .trim_end_matches('\0')
                            .to_string();
                        EtwPropertyValue::String(s)
                    }
                    2 => {
                        // TDH_INTYPE_ANSISTRING (ASCII/UTF-8)
                        let s = String::from_utf8_lossy(&val_buf)
                            .trim_end_matches('\0')
                            .to_string();
                        EtwPropertyValue::String(s)
                    }
                    7 => {
                        // TDH_INTYPE_INT32
                        if val_buf.len() >= 4 {
                            let val = i32::from_ne_bytes(val_buf[0..4].try_into().unwrap());
                            EtwPropertyValue::Int32(val)
                        } else {
                            EtwPropertyValue::Bytes(val_buf)
                        }
                    }
                    8 => {
                        // TDH_INTYPE_UINT32
                        if val_buf.len() >= 4 {
                            let val = u32::from_ne_bytes(val_buf[0..4].try_into().unwrap());
                            EtwPropertyValue::UInt32(val)
                        } else {
                            EtwPropertyValue::Bytes(val_buf)
                        }
                    }
                    9 => {
                        // TDH_INTYPE_INT64
                        if val_buf.len() >= 8 {
                            let val = i64::from_ne_bytes(val_buf[0..8].try_into().unwrap());
                            EtwPropertyValue::Int64(val)
                        } else {
                            EtwPropertyValue::Bytes(val_buf)
                        }
                    }
                    10 => {
                        // TDH_INTYPE_UINT64
                        if val_buf.len() >= 8 {
                            let val = u64::from_ne_bytes(val_buf[0..8].try_into().unwrap());
                            EtwPropertyValue::UInt64(val)
                        } else {
                            EtwPropertyValue::Bytes(val_buf)
                        }
                    }
                    14 => {
                        // TDH_INTYPE_HEXINT32
                        if val_buf.len() >= 4 {
                            let val = u32::from_ne_bytes(val_buf[0..4].try_into().unwrap());
                            EtwPropertyValue::UInt32(val)
                        } else {
                            EtwPropertyValue::Bytes(val_buf)
                        }
                    }
                    15 => {
                        // TDH_INTYPE_HEXINT64
                        if val_buf.len() >= 8 {
                            let val = u64::from_ne_bytes(val_buf[0..8].try_into().unwrap());
                            EtwPropertyValue::UInt64(val)
                        } else {
                            EtwPropertyValue::Bytes(val_buf)
                        }
                    }
                    16 | 21 => {
                        // TDH_INTYPE_POINTER (16) / TDH_INTYPE_SIZET (21)
                        if val_buf.len() >= 8 {
                            let val = u64::from_ne_bytes(val_buf[0..8].try_into().unwrap());
                            EtwPropertyValue::UInt64(val)
                        } else if val_buf.len() >= 4 {
                            let val = u32::from_ne_bytes(val_buf[0..4].try_into().unwrap());
                            EtwPropertyValue::UInt64(val as u64)
                        } else {
                            EtwPropertyValue::Bytes(val_buf)
                        }
                    }
                    19 => {
                        // TDH_INTYPE_SID - Binary Windows SID parser
                        if let Some(sid) = parse_sid_bytes(&val_buf) {
                            EtwPropertyValue::String(sid)
                        } else {
                            EtwPropertyValue::Bytes(val_buf)
                        }
                    }
                    _ => EtwPropertyValue::Bytes(val_buf),
                };
                map.insert(name, parsed_val);
            }
        }
    }

    let timestamp = {
        const UNIX_EPOCH_FILETIME: i64 = 116_444_736_000_000_000;
        let ft = rec.EventHeader.TimeStamp;
        if ft > UNIX_EPOCH_FILETIME {
            let since_unix_100ns = ft - UNIX_EPOCH_FILETIME;
            let secs = since_unix_100ns / 10_000_000;
            let nsecs = ((since_unix_100ns % 10_000_000) * 100) as u32;
            chrono::DateTime::<Utc>::from_timestamp(secs, nsecs).unwrap_or_else(Utc::now)
        } else {
            Utc::now()
        }
    };

    // Map according to Provider and Event ID
    if provider_id == KERNEL_PROCESS_GUID {
        match event_id {
            1 => {
                // Process Start
                let pid = map
                    .get("ProcessID")
                    .or_else(|| map.get("ProcessId"))
                    .map(|v| v.as_u32())
                    .unwrap_or(rec.EventHeader.ProcessId);
                let parent_pid = map
                    .get("ParentProcessID")
                    .or_else(|| map.get("ParentProcessId"))
                    .map(|v| v.as_u32())
                    .unwrap_or(0);
                let image_name = map
                    .get("ImageFileName")
                    .or_else(|| map.get("ImageName"))
                    .map(|v| kernel_path(&v.as_string()))
                    .unwrap_or_default();
                let command_line = map
                    .get("CommandLine")
                    .map(|v| v.as_string())
                    .unwrap_or_default();
                let user_sid = map
                    .get("UserSID")
                    .or_else(|| map.get("UserSid"))
                    .map(|v| v.as_string());
                let session_id = map.get("SessionID").map(|v| v.as_u32());

                Some(EtwEvent::ProcessStart(EtwProcessStart {
                    pid,
                    parent_pid,
                    image_name,
                    command_line,
                    user_sid,
                    session_id,
                    timestamp,
                }))
            }
            2 => {
                // Process Stop
                let pid = map
                    .get("ProcessID")
                    .or_else(|| map.get("ProcessId"))
                    .map(|v| v.as_u32())
                    .unwrap_or(rec.EventHeader.ProcessId);
                let exit_code = map.get("ExitCode").map(|v| v.as_u32()).unwrap_or(0);

                Some(EtwEvent::ProcessStop(EtwProcessStop {
                    pid,
                    exit_code,
                    timestamp,
                }))
            }
            5 => {
                // Image Load
                let pid = map
                    .get("ProcessID")
                    .or_else(|| map.get("ProcessId"))
                    .map(|v| v.as_u32())
                    .unwrap_or(rec.EventHeader.ProcessId);
                let file_name = map
                    .get("FileName")
                    .or_else(|| map.get("ImageName"))
                    .map(|v| v.as_string())
                    .unwrap_or_default();
                let image_base = map.get("ImageBase").map(|v| v.as_u64()).unwrap_or(0);
                let image_size = map.get("ImageSize").map(|v| v.as_u64()).unwrap_or(0);

                Some(EtwEvent::ImageLoad(EtwImageLoad {
                    pid,
                    file_name,
                    image_base,
                    image_size,
                    timestamp,
                }))
            }
            _ => None,
        }
    } else if provider_id == DNS_CLIENT_GUID {
        // DNS Client Events
        let pid = rec.EventHeader.ProcessId;
        let query_name = map
            .get("QueryName")
            .map(|v| v.as_string())
            .unwrap_or_default();
        let query_type = map.get("QueryType").map(|v| v.as_u32()).unwrap_or(0);
        let query_results = map
            .get("QueryResults")
            .map(|v| v.as_string())
            .unwrap_or_default();
        let status = map
            .get("QueryStatus")
            .or_else(|| map.get("Status"))
            .map(|v| v.as_u32())
            .unwrap_or(0);

        if !query_name.is_empty() {
            Some(EtwEvent::DnsQuery(EtwDnsQuery {
                pid,
                query_name,
                query_type,
                query_results,
                status,
                timestamp,
            }))
        } else {
            DNS_EVENTS_UNPARSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            None
        }
    } else if provider_id == KERNEL_FILE_GUID {
        let op = match event_id {
            30 => EtwFileOp::Create,
            // 12 is any open, most often for reading. Only 30 means a new file.
            12 | 15 => EtwFileOp::Read,
            16 => EtwFileOp::Write,
            19 | 27 => EtwFileOp::Rename,
            26 => EtwFileOp::Delete,
            14 | 25 => EtwFileOp::Close,
            _ => return None,
        };
        let pid = rec.EventHeader.ProcessId;
        let file_path = map
            .get("FileName")
            .or_else(|| map.get("OpenPath"))
            .or_else(|| map.get("FilePath"))
            .map(|v| kernel_path(&v.as_string()))
            .unwrap_or_default();
        let file_key = map.get("FileKey").map(|v| v.as_u64()).unwrap_or(0);
        let file_object = map.get("FileObject").map(|v| v.as_u64()).unwrap_or(0);
        let io_size = map
            .get("IoSize")
            .or_else(|| map.get("TransferSize"))
            .map(|v| v.as_u64())
            .unwrap_or(0);
        if file_path.is_empty() {
            return None;
        }
        Some(EtwEvent::FileIo(EtwFileIo {
            pid,
            op,
            file_path,
            file_key,
            file_object,
            io_size,
            timestamp,
        }))
    } else if provider_id == KERNEL_AUDIT_API_CALLS_GUID
        && event_id == KERNEL_AUDIT_API_OPENPROCESS_EVENT_ID
    {
        let target_pid = map.get("TargetProcessId").map(|v| v.as_u32()).unwrap_or(0);
        let lsass_pid = get_lsass_pid_cached();
        if lsass_pid == 0 || target_pid != lsass_pid {
            return None;
        }
        let source_pid = rec.EventHeader.ProcessId;
        if source_pid == target_pid {
            return None;
        }
        let desired_access = map.get("DesiredAccess").map(|v| v.as_u32()).unwrap_or(0);
        let return_code = map.get("ReturnCode").map(|v| v.as_u32()).unwrap_or(0);

        let (reg_proc, reg_sid) =
            if let Ok(reg) = crate::core::session::ProcessRegistry::global().lock() {
                if let Some(inst) = reg.resolve_at(source_pid, timestamp.timestamp_millis()) {
                    (Some(inst.image_path.to_lowercase()), inst.user_sid.clone())
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };
        let source_process = reg_proc
            .or_else(|| query_process_image_path(source_pid))
            .unwrap_or_else(|| format!("pid:{source_pid}"));

        Some(EtwEvent::LsassOpenProcess(EtwLsassOpenProcess {
            source_pid,
            target_pid,
            desired_access,
            return_code,
            source_process,
            user_sid: reg_sid,
            timestamp,
        }))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows accepts an unknown provider ID without an error and then sends nothing.
    #[test]
    fn provider_ids_are_registered_in_windows() {
        let out = std::process::Command::new("logman")
            .args(["query", "providers"])
            .output()
            .unwrap();
        let listed = String::from_utf8_lossy(&out.stdout).to_lowercase();
        for (name, id) in [
            ("microsoft-windows-kernel-process", KERNEL_PROCESS_GUID),
            ("microsoft-windows-dns-client", DNS_CLIENT_GUID),
            ("microsoft-windows-kernel-file", KERNEL_FILE_GUID),
            (
                "microsoft-windows-kernel-audit-api-calls",
                KERNEL_AUDIT_API_CALLS_GUID,
            ),
        ] {
            let id = format!("{id:?}").to_lowercase();
            assert!(
                listed
                    .lines()
                    .any(|l| l.starts_with(name) && l.contains(&id)),
                "{name} is not {id}"
            );
        }
    }

    #[test]
    fn network_paths_become_unc_paths() {
        assert_eq!(
            network_path_to_unc(r"\Device\Mup\srv\share\a.txt"),
            r"\\srv\share\a.txt"
        );
        assert_eq!(
            network_path_to_unc(
                r"\Device\Mup\;LanmanRedirector\;Z:0000000000012345\srv\share\a.txt"
            ),
            r"\\srv\share\a.txt"
        );
        let local = r"\Device\HarddiskVolume3\a.txt";
        assert_eq!(network_path_to_unc(local), local);
    }

    #[test]
    fn kernel_paths_get_their_drive_letter() {
        let drives = [(r"\Device\HarddiskVolume3".to_string(), "C:".to_string())];
        let to_drive = |p: &str| volume_to_drive(p.to_string(), &drives);
        assert_eq!(to_drive(r"\device\harddiskvolume3\a\ü.txt"), r"C:\a\ü.txt");
        for other in [r"\Device\HarddiskVolume30\a.txt", r"\\srv\share\a.txt", ""] {
            assert_eq!(to_drive(other), other);
        }

        // The real mapping of this PC: the system drive is known and its path exists.
        let (device, letter) = mounted_drives()
            .into_iter()
            .find(|(_, l)| std::env::var("SystemDrive").is_ok_and(|s| s.eq_ignore_ascii_case(l)))
            .expect("system drive");
        assert_eq!(
            kernel_path(&format!(r"{device}\Windows")),
            format!(r"{letter}\Windows")
        );
    }

    #[test]
    fn test_binary_sid_decoding() {
        // S-1-5-18 (NT AUTHORITY\SYSTEM)
        let system_sid_bytes = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        assert_eq!(
            parse_sid_bytes(&system_sid_bytes),
            Some("S-1-5-18".to_string())
        );

        // S-1-5-32-544 (BUILTIN\Administrators)
        let admin_sid_bytes = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0x00, 0x00];
        assert_eq!(
            parse_sid_bytes(&admin_sid_bytes),
            Some("S-1-5-32-544".to_string())
        );

        // Corrupted / too short
        assert_eq!(parse_sid_bytes(&[1, 1, 0, 0]), None);
    }

    #[test]
    fn etw_provider_guids_match_windows_manifests() {
        assert_eq!(
            KERNEL_PROCESS_GUID.to_u128(),
            0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716
        );
        assert_eq!(
            DNS_CLIENT_GUID.to_u128(),
            0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d
        );
        assert_eq!(
            KERNEL_FILE_GUID.to_u128(),
            0xedd08927_9cc4_4e65_b970_c2560fb5c289
        );
        assert_eq!(
            KERNEL_AUDIT_API_CALLS_GUID.to_u128(),
            0xe02a841c_75a3_4fa7_afc8_ae09cf9b7f23
        );
    }
}
