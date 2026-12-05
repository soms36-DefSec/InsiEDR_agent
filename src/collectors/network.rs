use super::{Collector, CollectorId};
use crate::core::session::ProcessRegistry;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetIfTable2, MIB_IF_TABLE2, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};

const MAX_TCP_SAMPLE_ROWS: usize = 2000;
const MAX_FLOW_EVENTS_PER_POLL: usize = 200;
const MIB_TCP_STATE_LISTEN: u32 = 2;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

#[derive(Debug, Clone)]
pub struct TcpFlowRow {
    pub family: &'static str, // "ipv4" | "ipv6"
    pub local_addr: String,
    pub remote_addr: String,
    pub pid: u32,
    pub state: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub family: &'static str,
    pub local_addr: String,
    pub remote_addr: String,
    pub pid: u32,
}

#[derive(Debug, Default)]
pub struct NetworkFlowTracker {
    initialized_flows: bool,
    active_flows: HashSet<FlowKey>,
    if_baselines: HashMap<(u32, u32), (u64, u64)>, // (InterfaceIndex, Type) -> 64-bit (in_octets, out_octets)
}

#[derive(Debug, Default)]
pub struct NetworkDiffOutcome {
    pub connections_opened: u64,
    pub connections_closed: u64,
    pub ending_active_connections: usize,
    pub listening_sockets_count: usize,
    pub rx_bytes_delta: u64,
    pub tx_bytes_delta: u64,
    pub flow_events: Vec<serde_json::Value>,
}

static GLOBAL_FLOW_TRACKER: OnceLock<Mutex<NetworkFlowTracker>> = OnceLock::new();

fn flow_tracker() -> &'static Mutex<NetworkFlowTracker> {
    GLOBAL_FLOW_TRACKER.get_or_init(|| Mutex::new(NetworkFlowTracker::default()))
}

impl NetworkFlowTracker {
    pub fn update(
        &mut self,
        rows: &[TcpFlowRow],
        if_counters: &[(u32, u32, u64, u64)], // (InterfaceIndex, Type, InOctets, OutOctets), 64-bit
        now_rfc: &str,
        proc_reg: Option<&ProcessRegistry>,
    ) -> NetworkDiffOutcome {
        let mut current_active = HashSet::new();
        let mut listening_cnt = 0usize;
        for row in rows {
            if row.state == MIB_TCP_STATE_LISTEN {
                listening_cnt += 1;
                continue;
            }
            current_active.insert(FlowKey {
                family: row.family,
                local_addr: row.local_addr.clone(),
                remote_addr: row.remote_addr.clone(),
                pid: row.pid,
            });
        }

        let mut flow_events = Vec::new();
        let mut opened = 0u64;
        let mut closed = 0u64;

        let now_ms = chrono::Utc::now().timestamp_millis();
        let build_flow_ev = |action: &str, k: &FlowKey| {
            let p_info = proc_reg.and_then(|r| r.resolve_at(k.pid, now_ms));
            json!({
                "event_id": Uuid::new_v4().to_string(),
                "action": action,
                "family": k.family,
                "local_addr": k.local_addr,
                "remote_addr": k.remote_addr,
                "pid": k.pid,
                "process_name": p_info.as_ref().map(|p| p.process_name.clone()),
                "process_guid": p_info.as_ref().map(|p| p.process_guid.clone()),
                "user_name": p_info.as_ref().and_then(|p| p.user_name.clone()),
                "session_id": p_info.as_ref().and_then(|p| p.session_id),
                "observed_at": now_rfc,
            })
        };

        if !self.initialized_flows {
            // Startup snapshot establishes active flow baseline cleanly with zero synthetic opens/closes.
            self.initialized_flows = true;
            self.active_flows = current_active.clone();
        } else {
            for k in current_active.difference(&self.active_flows) {
                opened += 1;
                if flow_events.len() < MAX_FLOW_EVENTS_PER_POLL {
                    flow_events.push(build_flow_ev("connection_opened", k));
                }
            }
            for k in self.active_flows.difference(&current_active) {
                closed += 1;
                if flow_events.len() < MAX_FLOW_EVENTS_PER_POLL {
                    flow_events.push(build_flow_ev("connection_closed", k));
                }
            }
            self.active_flows = current_active.clone();
        }

        // Cumulative interface octet delta calculation with baseline & u32 wrap tolerance
        let mut rx_delta = 0u64;
        let mut tx_delta = 0u64;
        for &(idx, if_type, in_octets, out_octets) in if_counters {
            if if_type == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            let key = (idx, if_type);
            if let Some(&(prev_in, prev_out)) = self.if_baselines.get(&key) {
                // 64-bit counters do not wrap in practice; a smaller value means the adapter was reset
                // (driver reload, sleep), so that interval contributes nothing instead of a huge bogus delta.
                rx_delta = rx_delta.saturating_add(in_octets.checked_sub(prev_in).unwrap_or(0));
                tx_delta = tx_delta.saturating_add(out_octets.checked_sub(prev_out).unwrap_or(0));
            }
            self.if_baselines.insert(key, (in_octets, out_octets));
        }

        NetworkDiffOutcome {
            connections_opened: opened,
            connections_closed: closed,
            ending_active_connections: current_active.len(),
            listening_sockets_count: listening_cnt,
            rx_bytes_delta: rx_delta,
            tx_bytes_delta: tx_delta,
            flow_events,
        }
    }
}

pub struct TcpCombinedSnapshot {
    pub rows: Vec<TcpFlowRow>,
    pub ipv4_sample_count: usize,
    pub ipv6_sample_count: usize,
    pub total_table_rows: usize,
    pub truncated: bool,
}

pub struct NetworkCollector;

impl NetworkCollector {
    pub fn new() -> Self {
        Self
    }

    pub fn collect_with_providers<F1, F2>(
        &self,
        tracker: &Mutex<NetworkFlowTracker>,
        tcp_provider: F1,
        if_provider: F2,
    ) -> CollectorResult
    where
        F1: FnOnce() -> Result<TcpCombinedSnapshot, String>,
        F2: FnOnce() -> Result<Vec<(u32, u32, u64, u64)>, String>,
    {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let tcp_res = tcp_provider();
        match tcp_res {
            Ok(snap) => {
                let if_res = if_provider();
                let if_ok = if_res.is_ok();
                let if_counters = if_res.unwrap_or_default();

                let diff = {
                    let proc_guard = ProcessRegistry::global().lock().ok();
                    let proc_ref = proc_guard.as_deref();
                    if let Ok(mut tr) = tracker.lock() {
                        tr.update(&snap.rows, &if_counters, &now, proc_ref)
                    } else {
                        NetworkDiffOutcome::default()
                    }
                };

                let sample_json: Vec<serde_json::Value> = {
                    let now_ms = chrono::Utc::now().timestamp_millis();
                    let proc_guard = ProcessRegistry::global().lock().ok();
                    snap.rows
                        .iter()
                        .take(MAX_TCP_SAMPLE_ROWS)
                        .map(|r| {
                            let pname = proc_guard
                                .as_deref()
                                .and_then(|reg| reg.resolve_at(r.pid, now_ms))
                                .map(|p| p.process_name);
                            json!({
                                "family": r.family,
                                "local_addr": r.local_addr,
                                "remote_addr": r.remote_addr,
                                "pid": r.pid,
                                "process_name": pname,
                                "state": r.state,
                            })
                        })
                        .collect()
                };

                let mut feature_quality = BTreeMap::new();
                feature_quality.insert(
                    "sampled_ipv4_tcp_count".to_string(),
                    if snap.truncated { "truncated" } else { "sampled" }.to_string(),
                );
                feature_quality.insert("ipv6_connections".to_string(), "sampled".to_string());
                feature_quality.insert("flow_lifecycle".to_string(), "poll_diff".to_string());
                feature_quality.insert(
                    "interface_bytes".to_string(),
                    if if_ok { "delta" } else { "unavailable" }.to_string(),
                );

                let (external_connection_count, unique_remote_ip_count) = {
                    use std::net::IpAddr;
                    let mut uniq_ips: HashSet<String> = HashSet::new();
                    let mut ext_count = 0usize;
                    for r in &snap.rows {
                        let raw_ip = r
                            .remote_addr
                            .strip_prefix('[')
                            .and_then(|s| s.split(']').next())
                            .unwrap_or_else(|| {
                                r.remote_addr
                                    .rsplit_once(':')
                                    .map(|(h, _)| h)
                                    .unwrap_or(&r.remote_addr)
                            });
                        if let Ok(ip) = raw_ip.parse::<IpAddr>() {
                            if !ip.is_unspecified() {
                                uniq_ips.insert(raw_ip.to_string());
                                let is_internal = match ip {
                                    IpAddr::V4(v4) => {
                                        v4.is_loopback()
                                            || v4.is_private()
                                            || v4.is_link_local()
                                            || v4.is_multicast()
                                    }
                                    IpAddr::V6(v6) => {
                                        v6.is_loopback()
                                            || v6.is_multicast()
                                            || (v6.segments()[0] & 0xffc0) == 0xfe80
                                            || (v6.segments()[0] & 0xfe00) == 0xfc00
                                    }
                                };
                                if !is_internal {
                                    ext_count += 1;
                                }
                            }
                        }
                    }
                    (ext_count, uniq_ips.len())
                };

                CollectorResult::success(
                    self.name(),
                    now,
                    json!({
                        "active_connections_count": snap.rows.len(),
                        "ending_active_connections": diff.ending_active_connections,
                        "listening_sockets_count": diff.listening_sockets_count,
                        "connections_opened": diff.connections_opened,
                        "connections_closed": diff.connections_closed,
                        "external_connection_count": external_connection_count,
                        "unique_remote_ip_count": unique_remote_ip_count,
                        "sampled_ipv4_tcp_count": snap.ipv4_sample_count,
                        "sampled_ipv6_tcp_count": snap.ipv6_sample_count,
                        "total_table_rows": snap.total_table_rows,
                        "rx_bytes_delta": if if_ok { Some(diff.rx_bytes_delta) } else { None },
                        "tx_bytes_delta": if if_ok { Some(diff.tx_bytes_delta) } else { None },
                        "bytes_received": if if_ok { Some(diff.rx_bytes_delta) } else { None },
                        "bytes_sent": if if_ok { Some(diff.tx_bytes_delta) } else { None },
                        "bytes_delta_total": if if_ok { Some(diff.rx_bytes_delta.saturating_add(diff.tx_bytes_delta)) } else { None },
                        "truncated": snap.truncated,
                        "measurement_scope": "sampled_ipv4_ipv6_flow_diff_and_if_deltas",
                        "ipv6_covered": true,
                        "flow_lifecycle_covered": "poll_diff",
                        "interface_bytes_covered": if_ok,
                        "flow_events": diff.flow_events,
                        "connections_sample": sample_json,
                    }),
                    QualityFlags {
                        exact: !snap.truncated && if_ok,
                        partial: true, // sub-interval ephemeral sockets closed between polls require Kernel-Network ETW
                        elevated: true,
                        heuristic: false,
                    },
                )
                .with_feature_quality(feature_quality)
            }
            Err(err) => {
                let mut res = CollectorResult::failed(
                    self.name(),
                    now,
                    "Win32IpHelperError",
                    err,
                    QualityFlags {
                        exact: false,
                        partial: true,
                        elevated: false,
                        heuristic: false,
                    },
                );
                res.feature_quality
                    .insert("sampled_ipv4_tcp_count".to_string(), "unavailable".to_string());
                res.feature_quality
                    .insert("interface_bytes".to_string(), "unavailable".to_string());
                res
            }
        }
    }

    fn query_tcp_family(
        af: u32,
        out: &mut Vec<TcpFlowRow>,
    ) -> Result<(usize, usize, bool), String> {
        unsafe {
            let mut size: u32 = 0;
            let probe = GetExtendedTcpTable(None, &mut size, true, af, TCP_TABLE_OWNER_PID_ALL, 0);
            if size == 0 {
                return Err(format!("GetExtendedTcpTable(af={af}) size probe failed ({probe})"));
            }

            let mut buffer = vec![0u8; (size as usize) + 4096];
            let mut ret = 1;
            for _ in 0..4 {
                ret = GetExtendedTcpTable(
                    Some(buffer.as_mut_ptr() as *mut _),
                    &mut size,
                    true,
                    af,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
                if ret == 0 {
                    break;
                }
                buffer.resize((size as usize) + 4096, 0);
            }
            if ret != 0 {
                return Err(format!("GetExtendedTcpTable(af={af}) failed with Win32 code {ret}"));
            }

            if af == 2 {
                let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let total = table.dwNumEntries as usize;
                let cap = total.min(MAX_TCP_SAMPLE_ROWS);
                let ptr = table.table.as_ptr();
                for i in 0..cap {
                    let row = &*ptr.add(i);
                    let lip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
                    let rip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
                    let lp = u16::from_be(row.dwLocalPort as u16);
                    let rp = u16::from_be(row.dwRemotePort as u16);
                    out.push(TcpFlowRow {
                        family: "ipv4",
                        local_addr: format!("{lip}:{lp}"),
                        remote_addr: format!("{rip}:{rp}"),
                        pid: row.dwOwningPid,
                        state: row.dwState,
                    });
                }
                Ok((cap, total, total > MAX_TCP_SAMPLE_ROWS))
            } else {
                let table = &*(buffer.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let total = table.dwNumEntries as usize;
                let cap = total.min(MAX_TCP_SAMPLE_ROWS);
                let ptr = table.table.as_ptr();
                for i in 0..cap {
                    let row = &*ptr.add(i);
                    let lip = Ipv6Addr::from(row.ucLocalAddr);
                    let rip = Ipv6Addr::from(row.ucRemoteAddr);
                    let lp = u16::from_be(row.dwLocalPort as u16);
                    let rp = u16::from_be(row.dwRemotePort as u16);
                    out.push(TcpFlowRow {
                        family: "ipv6",
                        local_addr: format!("[{lip}]:{lp}"),
                        remote_addr: format!("[{rip}]:{rp}"),
                        pid: row.dwOwningPid,
                        state: row.dwState,
                    });
                }
                Ok((cap, total, total > MAX_TCP_SAMPLE_ROWS))
            }
        }
    }

    pub(crate) fn query_all_tcp_sockets() -> Result<TcpCombinedSnapshot, String> {
        let mut rows = Vec::new();
        let (v4_cnt, v4_tot, v4_trunc) = Self::query_tcp_family(2, &mut rows)?;
        let (v6_cnt, v6_tot, v6_trunc) = Self::query_tcp_family(23, &mut rows).unwrap_or((0, 0, false));
        Ok(TcpCombinedSnapshot {
            rows,
            ipv4_sample_count: v4_cnt,
            ipv6_sample_count: v6_cnt,
            total_table_rows: v4_tot.saturating_add(v6_tot),
            truncated: v4_trunc || v6_trunc,
        })
    }

    /// Reads 64-bit octet counters for physical adapters only. The old 32-bit GetIfTable counters wrap
    /// every ~34 s at 1 Gbit/s, and filter/virtual rows (WFP, QoS, VPN shims) count the same bytes twice.
    fn query_interface_counters() -> Result<Vec<(u32, u32, u64, u64)>, String> {
        unsafe {
            let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
            let ret = GetIfTable2(&mut table);
            if ret.0 != 0 || table.is_null() {
                return Err(format!("GetIfTable2 failed with Win32 code {}", ret.0));
            }
            let n = ((*table).NumEntries as usize).min(512);
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), n);
            let mut out = Vec::with_capacity(n);
            for row in rows {
                let flags = row.InterfaceAndOperStatusFlags._bitfield;
                let hardware = flags & 0x01 != 0;
                let filter = flags & 0x02 != 0;
                if !hardware || filter {
                    continue;
                }
                out.push((row.InterfaceIndex, row.Type, row.InOctets, row.OutOctets));
            }
            FreeMibTable(table as *const std::ffi::c_void);
            Ok(out)
        }
    }
}

impl Default for NetworkCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector for NetworkCollector {
    fn id(&self) -> CollectorId {
        CollectorId::Network
    }

    fn collect(&self) -> CollectorResult {
        self.collect_with_providers(
            flow_tracker(),
            Self::query_all_tcp_sockets,
            Self::query_interface_counters,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_network_collector_success_and_denied_os_calls() {
        let collector = NetworkCollector::new();
        let tracker = Mutex::new(NetworkFlowTracker::default());

        // 1. Successful OS call path (IPv4 + IPv6 + truncation + interface delta)
        let r1 = collector.collect_with_providers(
            &tracker,
            || {
                Ok(TcpCombinedSnapshot {
                    rows: vec![
                        TcpFlowRow {
                            family: "ipv4",
                            local_addr: "10.0.0.5:51234".into(),
                            remote_addr: "52.114.77.33:443".into(),
                            pid: 4200,
                            state: 5,
                        },
                        TcpFlowRow {
                            family: "ipv6",
                            local_addr: "[2001:db8::5]:51900".into(),
                            remote_addr: "[2606:4700::6810:1]:443".into(),
                            pid: 7777,
                            state: 5,
                        },
                    ],
                    ipv4_sample_count: 1,
                    ipv6_sample_count: 1,
                    total_table_rows: 2050,
                    truncated: true,
                })
            },
            || Ok(vec![(1, 6, 10_000, 2_000)]),
        );
        assert_eq!(r1.name, "network");
        assert!(r1.success);
        assert_eq!(r1.metrics["sampled_ipv4_tcp_count"], 1);
        assert_eq!(r1.metrics["sampled_ipv6_tcp_count"], 1);
        assert_eq!(r1.metrics["truncated"], true);
        assert_eq!(r1.feature_quality["sampled_ipv4_tcp_count"], "truncated");
        assert_eq!(r1.feature_quality["interface_bytes"], "delta");
        assert_eq!(r1.metrics["ipv6_covered"], true);
        assert_eq!(
            r1.metrics["measurement_scope"],
            "sampled_ipv4_ipv6_flow_diff_and_if_deltas"
        );

        // 2. Denied GetIfTable preserves null byte deltas & unavailable quality flag
        let r_if_denied = collector.collect_with_providers(
            &tracker,
            || {
                Ok(TcpCombinedSnapshot {
                    rows: vec![],
                    ipv4_sample_count: 0,
                    ipv6_sample_count: 0,
                    total_table_rows: 0,
                    truncated: false,
                })
            },
            || Err("GetIfTable failed with Win32 code 5".to_string()),
        );
        assert!(r_if_denied.success);
        assert!(r_if_denied.metrics["rx_bytes_delta"].is_null());
        assert!(r_if_denied.metrics["tx_bytes_delta"].is_null());
        assert_eq!(r_if_denied.metrics["interface_bytes_covered"], false);
        assert_eq!(r_if_denied.feature_quality["interface_bytes"], "unavailable");

        // 3. Denied GetExtendedTcpTable returns explicit failed result (never synthetic zeros)
        let r_tcp_denied = collector.collect_with_providers(
            &tracker,
            || Err("GetExtendedTcpTable(af=2) failed with Win32 code 5".to_string()),
            || Ok(vec![]),
        );
        assert!(!r_tcp_denied.success);
        assert_eq!(r_tcp_denied.status, "failed");
        assert_eq!(
            r_tcp_denied.error.as_ref().map(|e| e.error_type.as_str()),
            Some("Win32IpHelperError")
        );
        assert_eq!(
            r_tcp_denied.feature_quality.get("sampled_ipv4_tcp_count").map(String::as_str),
            Some("unavailable")
        );
    }

    #[test]
    fn flow_tracker_tracks_ipv4_ipv6_opens_closes_and_interface_deltas() {
        let mut tracker = NetworkFlowTracker::default();
        let f1 = TcpFlowRow {
            family: "ipv4",
            local_addr: "10.0.0.5:51234".into(),
            remote_addr: "52.114.77.33:443".into(),
            pid: 4200,
            state: 5,
        };
        let listen = TcpFlowRow {
            family: "ipv6",
            local_addr: "[::]:8080".into(),
            remote_addr: "[::]:0".into(),
            pid: 4200,
            state: MIB_TCP_STATE_LISTEN,
        };

        // Baseline poll establishes active connections & cumulative octets with 0 synthetic opens/deltas
        let d1 = tracker.update(
            &[f1.clone(), listen.clone()],
            &[(1, 6, 10_000, 2_000), (2, IF_TYPE_SOFTWARE_LOOPBACK, 999_999, 999_999)],
            "2026-11-26T10:00:00Z",
            None,
        );
        assert_eq!(d1.connections_opened, 0);
        assert_eq!(d1.connections_closed, 0);
        assert_eq!(d1.ending_active_connections, 1);
        assert_eq!(d1.listening_sockets_count, 1);
        assert_eq!(d1.rx_bytes_delta, 0);
        assert_eq!(d1.tx_bytes_delta, 0);

        // Next poll: f1 closes, new IPv6 connection opens, interface bytes advance
        let f2 = TcpFlowRow {
            family: "ipv6",
            local_addr: "[2001:db8::5]:51900".into(),
            remote_addr: "[2606:4700::6810:1]:443".into(),
            pid: 7777,
            state: 5,
        };
        let d2 = tracker.update(
            &[f2, listen],
            &[(1, 6, 15_000, 8_500), (2, IF_TYPE_SOFTWARE_LOOPBACK, 1_500_000, 1_500_000)],
            "2026-11-26T10:01:00Z",
            None,
        );
        assert_eq!(d2.connections_opened, 1);
        assert_eq!(d2.connections_closed, 1);
        assert_eq!(d2.ending_active_connections, 1);
        assert_eq!(d2.rx_bytes_delta, 5_000);
        assert_eq!(d2.tx_bytes_delta, 6_500);
        assert_eq!(d2.flow_events.len(), 2);
    }
}
