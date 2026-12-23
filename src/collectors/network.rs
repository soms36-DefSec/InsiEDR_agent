use super::{Collector, CollectorId};
use crate::core::session::ProcessRegistry;
use crate::etw::types::EtwNetworkEvent;
use crate::protocol::payload::{CollectorResult, QualityFlags};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetIfTable2, MIB_IF_TABLE2, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};

const MAX_TCP_SAMPLE_ROWS: usize = 2000;
const MAX_FLOW_EVENTS_PER_POLL: usize = 10_000;
const BEHAVIOR_STATE_TTL_SECS: i64 = 900;
const BEHAVIOR_STATE_MAX_KEYS: usize = 2_000;

#[derive(Default)]
struct NetworkBehaviorState {
    beacon_timestamps: HashMap<(u32, String, u16), Vec<i64>>,
    last_seen: HashMap<(u32, String, u16), i64>,
    last_if_instant: Option<std::time::Instant>,
}

static NETWORK_BEHAVIOR_STATE: std::sync::OnceLock<Mutex<NetworkBehaviorState>> =
    std::sync::OnceLock::new();

fn behavior_state() -> &'static Mutex<NetworkBehaviorState> {
    NETWORK_BEHAVIOR_STATE.get_or_init(|| Mutex::new(NetworkBehaviorState::default()))
}

fn is_shell_process(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "powershell.exe" | "pwsh.exe" | "cmd.exe" | "python.exe" | "wscript.exe" | "cscript.exe"
    )
}

fn compute_beaconing_cv(timestamps: &[i64]) -> Option<f64> {
    if timestamps.len() < 4 {
        return None;
    }
    let mut intervals = Vec::with_capacity(timestamps.len() - 1);
    for w in timestamps.windows(2) {
        let dt = (w[1] - w[0]) as f64;
        if dt > 0.0 {
            intervals.push(dt);
        }
    }
    if intervals.len() < 3 {
        return None;
    }
    let mean = intervals.iter().sum::<f64>() / intervals.len() as f64;
    if mean <= 0.0 {
        return None;
    }
    let var = intervals.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / intervals.len() as f64;
    Some(var.sqrt() / mean)
}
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
    last_poll_ms: i64,
    /// Openings and closings reported lately: when, and whether a poll found them.
    reported: HashMap<String, (i64, bool)>,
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
    pub interface_counter_resets_count: u64,
    pub interface_baseline_initialized: bool,
    pub flow_events: Vec<serde_json::Value>,
}

static GLOBAL_FLOW_TRACKER: OnceLock<Mutex<NetworkFlowTracker>> = OnceLock::new();

fn flow_tracker() -> &'static Mutex<NetworkFlowTracker> {
    GLOBAL_FLOW_TRACKER.get_or_init(|| Mutex::new(NetworkFlowTracker::default()))
}

/// One opened or closed connection. `event_time` is known only if the kernel reported it.
#[allow(clippy::too_many_arguments)]
fn flow_event(
    proc_reg: Option<&ProcessRegistry>,
    action: &str,
    family: &str,
    local_addr: &str,
    remote_addr: &str,
    pid: u32,
    seen_ms: i64,
    event_time: Option<String>,
    observed_at: &str,
) -> serde_json::Value {
    let p_info = proc_reg.and_then(|r| r.resolve_at(pid, seen_ms));
    json!({
        "event_id": Uuid::new_v4().to_string(),
        "action": action,
        "family": family,
        "local_addr": local_addr,
        "remote_addr": remote_addr,
        "pid": (pid != 0).then_some(pid),
        "process_name": p_info.as_ref().map(|p| p.process_name.clone()),
        "process_guid": p_info.as_ref().map(|p| p.process_guid.clone()),
        "user_name": p_info.as_ref().and_then(|p| p.user_name.clone()),
        "session_id": p_info.as_ref().and_then(|p| p.session_id),
        "event_time": event_time,
        "observed_at": observed_at,
    })
}

impl NetworkFlowTracker {
    /// Adds what the kernel reported to the result of a poll. Its events carry the exact time and the
    /// owning program, also for connections that came and went between two polls. A poll only adds what
    /// the kernel did not report, and nothing is reported by both.
    pub fn add_kernel_events(
        &mut self,
        diff: &mut NetworkDiffOutcome,
        events: &[EtwNetworkEvent],
        now_rfc: &str,
        proc_reg: Option<&ProcessRegistry>,
    ) {
        let now_ms = self.last_poll_ms;
        // One source can be a poll later than the other.
        self.reported.retain(|_, (at, _)| now_ms - *at < 150_000);
        let mut merged = Vec::new();
        for ev in events {
            let Ok(ip) = ev.remote_addr.parse::<IpAddr>() else {
                continue;
            };
            let remote = SocketAddr::new(ip, ev.remote_port).to_string();
            let key = format!("{} {} {remote}", ev.event_type, ev.local_addr);
            if let Some((_, true)) = self.reported.insert(key, (now_ms, false)) {
                continue;
            }
            let time = ev
                .timestamp
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            merged.push(flow_event(
                proc_reg,
                &ev.event_type,
                &ev.protocol,
                &ev.local_addr,
                &remote,
                ev.pid,
                ev.timestamp.timestamp_millis(),
                Some(time),
                now_rfc,
            ));
        }
        for polled in std::mem::take(&mut diff.flow_events) {
            let text = |key: &str| polled[key].as_str().unwrap_or_default().to_string();
            let key = [text("action"), text("local_addr"), text("remote_addr")].join(" ");
            if let std::collections::hash_map::Entry::Vacant(new) = self.reported.entry(key) {
                new.insert((now_ms, true));
                merged.push(polled);
            }
        }
        let opened = merged
            .iter()
            .filter(|e| e["action"] == "connection_opened")
            .count();
        diff.connections_opened = opened as u64;
        diff.connections_closed = (merged.len() - opened) as u64;
        merged.truncate(MAX_FLOW_EVENTS_PER_POLL);
        diff.flow_events = merged;
    }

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
        let last_poll_ms = std::mem::replace(&mut self.last_poll_ms, now_ms);
        let build_flow_ev = |action: &str, k: &FlowKey, seen_ms: i64| {
            flow_event(
                proc_reg,
                action,
                k.family,
                &k.local_addr,
                &k.remote_addr,
                k.pid,
                seen_ms,
                None,
                now_rfc,
            )
        };

        if !self.initialized_flows {
            // Startup snapshot establishes active flow baseline cleanly with zero synthetic opens/closes.
            self.initialized_flows = true;
        } else {
            // Windows keeps a closed connection listed for a while under PID 0 (TIME_WAIT). If its owner
            // was seen, only the closing is new. If not, it opened and closed since the last poll.
            let owned: HashSet<(&str, &str)> = self
                .active_flows
                .iter()
                .filter(|k| k.pid != 0)
                .map(|k| (k.local_addr.as_str(), k.remote_addr.as_str()))
                .collect();
            let new_flows: Vec<&FlowKey> = current_active
                .difference(&self.active_flows)
                .filter(|k| {
                    k.pid != 0 || !owned.contains(&(k.local_addr.as_str(), k.remote_addr.as_str()))
                })
                .collect();
            for k in &new_flows {
                opened += 1;
                if flow_events.len() < MAX_FLOW_EVENTS_PER_POLL {
                    flow_events.push(build_flow_ev("connection_opened", k, now_ms));
                }
            }
            // The owner may have exited since the last poll, so it is looked up at that time.
            let ended = self.active_flows.difference(&current_active);
            for k in ended
                .filter(|k| k.pid != 0)
                .chain(new_flows.iter().copied().filter(|k| k.pid == 0))
            {
                closed += 1;
                if flow_events.len() < MAX_FLOW_EVENTS_PER_POLL {
                    flow_events.push(build_flow_ev("connection_closed", k, last_poll_ms));
                }
            }
        }
        self.active_flows = current_active.clone();

        // Cumulative interface octet delta calculation with baseline, reset tracking & stale adapter cleanup
        let mut rx_delta = 0u64;
        let mut tx_delta = 0u64;
        let mut resets_count = 0u64;
        let mut any_baseline_used = false;
        let mut seen_if_keys: HashSet<(u32, u32)> = HashSet::new();
        if !if_counters.is_empty() {
            for &(idx, if_type, in_octets, out_octets) in if_counters {
                if if_type == IF_TYPE_SOFTWARE_LOOPBACK {
                    continue;
                }
                let key = (idx, if_type);
                seen_if_keys.insert(key);
                if let Some(&(prev_in, prev_out)) = self.if_baselines.get(&key) {
                    any_baseline_used = true;
                    match in_octets.checked_sub(prev_in) {
                        Some(d) => rx_delta = rx_delta.saturating_add(d),
                        None => resets_count += 1,
                    }
                    match out_octets.checked_sub(prev_out) {
                        Some(d) => tx_delta = tx_delta.saturating_add(d),
                        None => resets_count += 1,
                    }
                }
                self.if_baselines.insert(key, (in_octets, out_octets));
            }
            self.if_baselines.retain(|k, _| seen_if_keys.contains(k));
        }

        NetworkDiffOutcome {
            connections_opened: opened,
            connections_closed: closed,
            ending_active_connections: current_active.iter().filter(|k| k.pid != 0).count(),
            listening_sockets_count: listening_cnt,
            rx_bytes_delta: rx_delta,
            tx_bytes_delta: tx_delta,
            interface_counter_resets_count: resets_count,
            interface_baseline_initialized: any_baseline_used,
            flow_events,
        }
    }
}

pub struct TcpCombinedSnapshot {
    pub rows: Vec<TcpFlowRow>,
    pub ipv4_available: bool,
    pub ipv6_available: bool,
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
        let hub = crate::etw::EtwCollectorHub::global();
        let etw_net_active = hub.is_network_etw_active();
        let etw_net_events = if etw_net_active {
            hub.drain_network_events()
        } else {
            Vec::new()
        };
        let etw_net_count = etw_net_events.len();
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
                        let mut diff = tr.update(&snap.rows, &if_counters, &now, proc_ref);
                        if etw_net_active {
                            tr.add_kernel_events(&mut diff, &etw_net_events, &now, proc_ref);
                        }
                        diff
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
                    if snap.truncated {
                        "truncated"
                    } else {
                        "sampled"
                    }
                    .to_string(),
                );
                feature_quality.insert("ipv6_connections".to_string(), "sampled".to_string());
                let flow_lifecycle = if etw_net_active {
                    "etw_plus_poll_reconciled"
                } else {
                    "poll_diff"
                };
                feature_quality.insert("flow_lifecycle".to_string(), flow_lifecycle.to_string());
                feature_quality.insert(
                    "interface_bytes".to_string(),
                    if if_ok { "delta" } else { "unavailable" }.to_string(),
                );

                let (
                    external_connection_count,
                    unique_remote_ip_count,
                    remote_service_ports_count,
                    reverse_shell_indicator,
                    lateral_movement_indicator,
                    horizontal_scan_indicator,
                    vertical_scan_indicator,
                    beaconing_indicator,
                    unique_remote_port_count,
                    unique_local_port_count,
                    unique_network_process_count,
                    established_connections_count,
                    resolved_process_count,
                ) = {
                    let now_ts = chrono::Utc::now().timestamp();
                    let mut uniq_ips: HashSet<String> = HashSet::new();
                    let mut uniq_remote_ports: HashSet<u16> = HashSet::new();
                    let mut uniq_local_ports: HashSet<u16> = HashSet::new();
                    let mut uniq_pids: HashSet<u32> = HashSet::new();
                    let mut established_count = 0usize;
                    let mut resolved_proc_count = 0usize;
                    let mut seen_etw_dedup: HashSet<(u32, String, u16)> = HashSet::new();
                    let mut ext_count = 0usize;
                    let mut remote_svc_count = 0usize;
                    let mut rev_shell = false;
                    let mut lat_move = false;
                    let mut port_to_ips: HashMap<(u32, u16), HashSet<String>> = HashMap::new();
                    let mut ip_to_ports: HashMap<(u32, String), HashSet<u16>> = HashMap::new();
                    let mut beacon_detected = false;

                    // A beacon opens its connection again and again. One that merely stays open is listed in
                    // every poll, and the polls themselves are regular.
                    let opened: HashSet<(&str, &str)> = diff
                        .flow_events
                        .iter()
                        .filter(|e| e["action"] == "connection_opened")
                        .filter_map(|e| {
                            Some((e["local_addr"].as_str()?, e["remote_addr"].as_str()?))
                        })
                        .collect();
                    let proc_guard = crate::core::session::ProcessRegistry::global().lock().ok();
                    let mut bstate = behavior_state().lock().ok();
                    if let Some(ref mut st) = bstate {
                        st.last_seen
                            .retain(|_, &mut ts| now_ts - ts <= BEHAVIOR_STATE_TTL_SECS);
                        let active_keys: HashSet<_> = st.last_seen.keys().cloned().collect();
                        st.beacon_timestamps.retain(|k, _| active_keys.contains(k));
                    }

                    for r in &snap.rows {
                        if r.pid != 0 {
                            uniq_pids.insert(r.pid);
                        }
                        if proc_guard
                            .as_deref()
                            .and_then(|reg| reg.resolve_at(r.pid, now_ts * 1000))
                            .is_some()
                        {
                            resolved_proc_count += 1;
                        }
                        if r.state == 5 {
                            established_count += 1;
                        }
                        if let Some((_, lport_str)) = r.local_addr.rsplit_once(':') {
                            if let Ok(lport) = lport_str.parse::<u16>() {
                                uniq_local_ports.insert(lport);
                            }
                        }
                        let parsed_port = r
                            .remote_addr
                            .rsplit_once(':')
                            .and_then(|(_, p)| p.parse::<u16>().ok());
                        if let Some(port) = parsed_port {
                            uniq_remote_ports.insert(port);
                            if matches!(port, 445 | 3389 | 5985 | 5986) {
                                remote_svc_count += 1;
                            }
                        }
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
                                    if let Some(port) = parsed_port {
                                        if r.state == 5
                                            && !matches!(port, 53 | 80 | 443)
                                            && proc_guard
                                                .as_deref()
                                                .and_then(|reg| {
                                                    reg.resolve_at(r.pid, now_ts * 1000)
                                                })
                                                .map(|p| is_shell_process(&p.process_name))
                                                .unwrap_or(false)
                                        {
                                            rev_shell = true;
                                        }
                                        if let Some(ref mut st) = bstate {
                                            if opened.contains(&(
                                                r.local_addr.as_str(),
                                                r.remote_addr.as_str(),
                                            )) && st.beacon_timestamps.len()
                                                < BEHAVIOR_STATE_MAX_KEYS
                                            {
                                                let key = (r.pid, raw_ip.to_string(), port);
                                                st.last_seen.insert(key.clone(), now_ts);
                                                let vec =
                                                    st.beacon_timestamps.entry(key).or_default();
                                                if vec.last().copied() != Some(now_ts) {
                                                    vec.push(now_ts);
                                                    if vec.len() > 16 {
                                                        vec.remove(0);
                                                    }
                                                }
                                                if let Some(cv) = compute_beaconing_cv(vec) {
                                                    if cv < 0.2 {
                                                        beacon_detected = true;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                } else if let Some(port) = parsed_port {
                                    if !ip.is_loopback() && matches!(port, 445 | 3389 | 5985 | 5986)
                                    {
                                        lat_move = true;
                                    }
                                }
                                // PID 0 mixes the closed connections of all processes.
                                if let Some(port) = parsed_port.filter(|_| r.pid != 0) {
                                    seen_etw_dedup.insert((r.pid, raw_ip.to_string(), port));
                                    port_to_ips
                                        .entry((r.pid, port))
                                        .or_default()
                                        .insert(raw_ip.to_string());
                                    ip_to_ports
                                        .entry((r.pid, raw_ip.to_string()))
                                        .or_default()
                                        .insert(port);
                                }
                            }
                        }
                    }
                    // Reconcile sub-interval ETW network events (deduplicated against polled snapshot)
                    for ev in &etw_net_events {
                        // A connection counts when it opens, not once more when it closes.
                        if ev.event_type != "connection_opened" {
                            continue;
                        }
                        if seen_etw_dedup.contains(&(
                            ev.pid,
                            ev.remote_addr.clone(),
                            ev.remote_port,
                        )) {
                            continue;
                        }
                        if let Ok(ip) = ev.remote_addr.parse::<IpAddr>() {
                            if !ip.is_unspecified() {
                                uniq_ips.insert(ev.remote_addr.clone());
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
                                    if let Some(ref mut st) = bstate {
                                        if st.beacon_timestamps.len() < BEHAVIOR_STATE_MAX_KEYS {
                                            let ev_ts = ev.timestamp.timestamp();
                                            let key =
                                                (ev.pid, ev.remote_addr.clone(), ev.remote_port);
                                            st.last_seen.insert(key.clone(), ev_ts);
                                            let vec = st.beacon_timestamps.entry(key).or_default();
                                            if vec.last().copied() != Some(ev_ts) {
                                                vec.push(ev_ts);
                                                if vec.len() > 16 {
                                                    vec.remove(0);
                                                }
                                            }
                                            if let Some(cv) = compute_beaconing_cv(vec) {
                                                if cv < 0.2 {
                                                    beacon_detected = true;
                                                }
                                            }
                                        }
                                    }
                                }
                                port_to_ips
                                    .entry((ev.pid, ev.remote_port))
                                    .or_default()
                                    .insert(ev.remote_addr.clone());
                                ip_to_ports
                                    .entry((ev.pid, ev.remote_addr.clone()))
                                    .or_default()
                                    .insert(ev.remote_port);
                            }
                        }
                    }
                    let horiz_scan = port_to_ips.values().any(|ips| ips.len() >= 15);
                    let vert_scan = ip_to_ports.values().any(|ports| ports.len() >= 15);
                    (
                        ext_count,
                        uniq_ips.len(),
                        remote_svc_count,
                        rev_shell,
                        lat_move,
                        horiz_scan,
                        vert_scan,
                        beacon_detected,
                        uniq_remote_ports.len(),
                        uniq_local_ports.len(),
                        uniq_pids.len(),
                        established_count,
                        resolved_proc_count,
                    )
                };

                let process_attribution_ratio = if !snap.rows.is_empty() {
                    Some(resolved_process_count as f64 / snap.rows.len() as f64)
                } else {
                    None
                };
                let elapsed_if_secs = if if_ok {
                    behavior_state().lock().ok().and_then(|mut st| {
                        let now_inst = std::time::Instant::now();
                        let dt = st
                            .last_if_instant
                            .map(|prev| now_inst.duration_since(prev).as_secs_f64())
                            .filter(|&d| d > 0.0);
                        st.last_if_instant = Some(now_inst);
                        dt
                    })
                } else {
                    None
                };
                let bytes_sent_per_second = match (if_ok, elapsed_if_secs) {
                    (true, Some(dt)) => Some(diff.tx_bytes_delta as f64 / dt),
                    _ => None,
                };
                let bytes_received_per_second = match (if_ok, elapsed_if_secs) {
                    (true, Some(dt)) => Some(diff.rx_bytes_delta as f64 / dt),
                    _ => None,
                };
                let exfiltration_indicator =
                    if_ok && diff.tx_bytes_delta >= 10_485_760 && external_connection_count > 0;
                let flow_events_truncated = diff.flow_events.len() >= MAX_FLOW_EVENTS_PER_POLL;
                let connections_sample_truncated = snap.rows.len() > sample_json.len();
                let connections_sample_omitted_count =
                    snap.rows.len().saturating_sub(sample_json.len());
                let ipv4_covered = snap.ipv4_available;
                let ipv6_covered = snap.ipv6_available;
                let heuristic_used = reverse_shell_indicator
                    || lateral_movement_indicator
                    || horizontal_scan_indicator
                    || vertical_scan_indicator
                    || beaconing_indicator
                    || exfiltration_indicator;

                let mut metrics = json!({
                    "active_connections_count": snap.rows.len(),
                    "ending_active_connections": diff.ending_active_connections,
                    "listening_sockets_count": diff.listening_sockets_count,
                    "connections_opened": diff.connections_opened,
                    "connections_closed": diff.connections_closed,
                    "external_connection_count": external_connection_count,
                    "unique_remote_ip_count": unique_remote_ip_count,
                    "unique_remote_port_count": unique_remote_port_count,
                    "unique_local_port_count": unique_local_port_count,
                    "unique_network_process_count": unique_network_process_count,
                    "established_connections_count": established_connections_count,
                    "remote_service_ports_count": remote_service_ports_count,
                    "beaconing_indicator": beaconing_indicator,
                    "reverse_shell_indicator": reverse_shell_indicator,
                    "horizontal_scan_indicator": horizontal_scan_indicator,
                    "vertical_scan_indicator": vertical_scan_indicator,
                    "lateral_movement_indicator": lateral_movement_indicator,
                    "exfiltration_indicator": exfiltration_indicator,
                    "sampled_ipv4_tcp_count": snap.ipv4_sample_count,
                    "sampled_ipv6_tcp_count": snap.ipv6_sample_count,
                    "total_table_rows": snap.total_table_rows,
                    "rx_bytes_delta": if if_ok { Some(diff.rx_bytes_delta) } else { None },
                    "tx_bytes_delta": if if_ok { Some(diff.tx_bytes_delta) } else { None },
                    "bytes_received": if if_ok { Some(diff.rx_bytes_delta) } else { None },
                    "bytes_sent": if if_ok { Some(diff.tx_bytes_delta) } else { None },
                    "bytes_delta_total": if if_ok { Some(diff.rx_bytes_delta.saturating_add(diff.tx_bytes_delta)) } else { None },
                    "truncated": snap.truncated,
                    "flow_events_truncated": flow_events_truncated,
                    "connections_sample_truncated": connections_sample_truncated,
                    "connections_sample_omitted_count": connections_sample_omitted_count,
                    "measurement_scope": "sampled_ipv4_ipv6_flow_diff_and_if_deltas",
                    "ipv6_covered": ipv6_covered,
                    "etw_network_active": etw_net_active,
                    "etw_network_events_count": etw_net_count,
                    "flow_lifecycle_covered": flow_lifecycle,
                    "interface_bytes_covered": if_ok,
                    "flow_events": diff.flow_events,
                    "connections_sample": sample_json,
                });
                if let Some(obj) = metrics.as_object_mut() {
                    obj.insert(
                        "bytes_received_per_second".into(),
                        json!(bytes_received_per_second),
                    );
                    obj.insert("bytes_sent_per_second".into(), json!(bytes_sent_per_second));
                    obj.insert(
                        "resolved_process_count".into(),
                        json!(resolved_process_count),
                    );
                    obj.insert(
                        "process_attribution_ratio".into(),
                        json!(process_attribution_ratio),
                    );
                    obj.insert(
                        "interface_counter_resets_count".into(),
                        json!(if if_ok {
                            Some(diff.interface_counter_resets_count)
                        } else {
                            None
                        }),
                    );
                    obj.insert(
                        "interface_baseline_initialized".into(),
                        json!(if if_ok {
                            Some(diff.interface_baseline_initialized)
                        } else {
                            None
                        }),
                    );
                }

                CollectorResult::success(
                    self.name(),
                    now,
                    metrics,
                    QualityFlags {
                        exact: !snap.truncated && if_ok,
                        partial: !etw_net_active, // a poll alone misses connections that open and close in between
                        elevated: true,
                        heuristic: heuristic_used,
                    },
                )
                .with_feature_quality(feature_quality)
            }
            Err(err) => {
                let if_res = if_provider();
                let if_instant = std::time::Instant::now();
                let if_ok = if_res.is_ok();
                let if_counters = if_res.unwrap_or_default();
                if if_ok || etw_net_count > 0 {
                    let if_outcome = if if_ok {
                        tracker
                            .lock()
                            .ok()
                            .map(|mut t| t.update(&[], &if_counters, &now, None))
                    } else {
                        None
                    };
                    let rx_delta = if_outcome.as_ref().map(|d| d.rx_bytes_delta);
                    let tx_delta = if_outcome.as_ref().map(|d| d.tx_bytes_delta);
                    let resets = if_outcome
                        .as_ref()
                        .map(|d| d.interface_counter_resets_count);
                    let baseline_init = if_outcome
                        .as_ref()
                        .map(|d| d.interface_baseline_initialized);
                    let elapsed_if_secs = if if_ok {
                        behavior_state().lock().ok().and_then(|mut st| {
                            let dt = st
                                .last_if_instant
                                .map(|prev| if_instant.duration_since(prev).as_secs_f64())
                                .filter(|&d| d > 0.0);
                            st.last_if_instant = Some(if_instant);
                            dt
                        })
                    } else {
                        None
                    };
                    let mut metrics = json!({
                        "availability_status": "partial",
                        "tcp_available": false,
                        "tcp_error": err,
                        "etw_network_active": etw_net_active,
                        "etw_network_events_count": etw_net_count,
                        "interface_bytes_covered": if_ok,
                        "rx_bytes_delta": rx_delta,
                        "tx_bytes_delta": tx_delta,
                        "bytes_received": rx_delta,
                        "bytes_sent": tx_delta,
                        "interface_counter_resets_count": resets,
                        "interface_baseline_initialized": baseline_init,
                        "ipv6_covered": false,
                        "active_connections_count": null,
                    });
                    if let Some(obj) = metrics.as_object_mut() {
                        obj.insert(
                            "flow_lifecycle_covered".into(),
                            json!(if etw_net_active {
                                "etw_only"
                            } else {
                                "unavailable"
                            }),
                        );
                    }
                    CollectorResult::success(
                        self.name(),
                        now,
                        metrics,
                        QualityFlags {
                            exact: false,
                            partial: true,
                            elevated: true,
                            heuristic: false,
                        },
                    )
                } else {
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
                    res.feature_quality.insert(
                        "sampled_ipv4_tcp_count".to_string(),
                        "unavailable".to_string(),
                    );
                    res.feature_quality
                        .insert("interface_bytes".to_string(), "unavailable".to_string());
                    res.metrics["etw_network_events_count"] = json!(etw_net_count);
                    res
                }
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
                return Err(format!(
                    "GetExtendedTcpTable(af={af}) size probe failed ({probe})"
                ));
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
                return Err(format!(
                    "GetExtendedTcpTable(af={af}) failed with Win32 code {ret}"
                ));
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
        let v4_res = Self::query_tcp_family(2, &mut rows);
        let v6_res = Self::query_tcp_family(23, &mut rows);
        let ipv4_available = v4_res.is_ok();
        let ipv6_available = v6_res.is_ok();
        if !ipv4_available && !ipv6_available {
            return Err(format!(
                "IPv4 and IPv6 TCP queries failed: v4={:?}, v6={:?}",
                v4_res.err(),
                v6_res.err()
            ));
        }
        let (v4_cnt, v4_tot, v4_trunc) = v4_res.unwrap_or((0, 0, false));
        let (v6_cnt, v6_tot, v6_trunc) = v6_res.unwrap_or((0, 0, false));
        Ok(TcpCombinedSnapshot {
            rows,
            ipv4_available,
            ipv6_available,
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
                    ipv4_available: true,
                    ipv6_available: true,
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
                    ipv4_available: true,
                    ipv6_available: true,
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
        assert_eq!(
            r_if_denied.feature_quality["interface_bytes"],
            "unavailable"
        );

        // 3. Denied GetExtendedTcpTable returns explicit failed result (never synthetic zeros)
        let r_tcp_denied = collector.collect_with_providers(
            &tracker,
            || Err("GetExtendedTcpTable(af=2) failed with Win32 code 5".to_string()),
            || Ok(vec![]),
        );
        assert!(r_tcp_denied.success);
        assert_eq!(r_tcp_denied.metrics["tcp_available"], false);
        assert_eq!(r_tcp_denied.metrics["interface_bytes_covered"], true);
        assert_eq!(r_tcp_denied.status, "success");
        assert!(r_tcp_denied.error.is_none());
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
            &[
                (1, 6, 10_000, 2_000),
                (2, IF_TYPE_SOFTWARE_LOOPBACK, 999_999, 999_999),
            ],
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
            &[
                (1, 6, 15_000, 8_500),
                (2, IF_TYPE_SOFTWARE_LOOPBACK, 1_500_000, 1_500_000),
            ],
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

    #[test]
    fn closed_connections_listed_under_pid_zero_are_not_new_ones() {
        let row = |local: &str, pid, state| TcpFlowRow {
            family: "ipv4",
            local_addr: local.into(),
            remote_addr: "203.0.113.9:443".into(),
            pid,
            state,
        };
        let mut tracker = NetworkFlowTracker::default();
        let mut poll = |rows: &[TcpFlowRow]| {
            let diff = tracker.update(rows, &[], "t", None);
            let events: Vec<(String, serde_json::Value)> = diff
                .flow_events
                .iter()
                .map(|e| (e["action"].as_str().unwrap().into(), e["pid"].clone()))
                .collect();
            assert_eq!(
                diff.connections_opened + diff.connections_closed,
                events.len() as u64
            );
            events
        };
        poll(&[row("10.0.0.5:50001", 4200, 5)]);
        // Its owner closed the first; the second came and went between the polls.
        let waiting = [row("10.0.0.5:50001", 0, 11), row("10.0.0.5:50002", 0, 11)];
        assert_eq!(
            poll(&waiting),
            [
                ("connection_opened".to_string(), json!(null)),
                ("connection_closed".to_string(), json!(4200)),
                ("connection_closed".to_string(), json!(null)),
            ]
        );
        assert!(poll(&waiting).is_empty());
        assert!(poll(&[]).is_empty());
    }

    #[test]
    fn kernel_and_poll_report_each_connection_once() {
        let row = |local: &str, pid, state| TcpFlowRow {
            family: "ipv4",
            local_addr: local.into(),
            remote_addr: "203.0.113.9:443".into(),
            pid,
            state,
        };
        let kernel = |action: &str, local: &str| EtwNetworkEvent {
            pid: 4200,
            protocol: "ipv4".into(),
            local_addr: local.into(),
            remote_addr: "203.0.113.9".into(),
            remote_port: 443,
            event_type: action.into(),
            timestamp: chrono::Utc::now(),
        };
        let mut tracker = NetworkFlowTracker::default();
        let mut poll = |rows: &[TcpFlowRow], events: &[EtwNetworkEvent]| {
            let mut diff = tracker.update(rows, &[], "t", None);
            tracker.add_kernel_events(&mut diff, events, "t", None);
            let mut seen: Vec<String> = diff
                .flow_events
                .iter()
                .map(|e| {
                    let by = if e["event_time"].is_string() {
                        "kernel"
                    } else {
                        "poll"
                    };
                    let local = e["local_addr"].as_str().unwrap();
                    format!("{by} {} {}", e["action"].as_str().unwrap(), &local[9..])
                })
                .collect();
            seen.sort();
            let total = diff.connections_opened + diff.connections_closed;
            assert_eq!(total, seen.len() as u64);
            seen
        };
        poll(&[], &[]);
        // 1 stays open. 2 came and went, and is still listed without its owner. 3 left no trace in the
        // table. 4 was seen by the poll, but its kernel event is still on the way.
        let rows = [
            row("10.0.0.5:1", 4200, 5),
            row("10.0.0.5:2", 0, 11),
            row("10.0.0.5:4", 4200, 5),
        ];
        let events = [
            kernel("connection_opened", "10.0.0.5:1"),
            kernel("connection_opened", "10.0.0.5:2"),
            kernel("connection_closed", "10.0.0.5:2"),
            kernel("connection_opened", "10.0.0.5:3"),
            kernel("connection_closed", "10.0.0.5:3"),
        ];
        assert_eq!(
            poll(&rows, &events),
            [
                "kernel connection_closed 2",
                "kernel connection_closed 3",
                "kernel connection_opened 1",
                "kernel connection_opened 2",
                "kernel connection_opened 3",
                "poll connection_opened 4",
            ]
        );
        let late = [
            kernel("connection_opened", "10.0.0.5:4"),
            kernel("connection_closed", "10.0.0.5:1"),
        ];
        assert_eq!(
            poll(&rows[1..], &late),
            ["kernel connection_closed 1"],
            "the late event of 4 is no second connection"
        );
    }

    #[test]
    fn only_new_connections_count_as_beacons() {
        let tracker = Mutex::new(NetworkFlowTracker::default());
        let beacons = |local: &str| {
            let row = TcpFlowRow {
                family: "ipv4",
                local_addr: local.into(),
                remote_addr: "198.51.100.77:8443".into(),
                pid: 4242,
                state: 5,
            };
            NetworkCollector::new().collect_with_providers(
                &tracker,
                || {
                    Ok(TcpCombinedSnapshot {
                        rows: vec![row],
                        ipv4_available: true,
                        ipv6_available: true,
                        ipv4_sample_count: 1,
                        ipv6_sample_count: 0,
                        total_table_rows: 1,
                        truncated: false,
                    })
                },
                || Ok(vec![]),
            );
            let state = behavior_state().lock().unwrap();
            let key = (4242, "198.51.100.77".to_string(), 8443);
            state.beacon_timestamps.get(&key).map_or(0, Vec::len)
        };
        assert_eq!(beacons("10.0.0.5:50001"), 0);
        assert_eq!(beacons("10.0.0.5:50001"), 0); // still open
        assert_eq!(beacons("10.0.0.5:50002"), 1); // opened again
    }

    #[test]
    fn batch09_empty_ipv6_snapshot_reports_ipv6_covered_true() {
        let c = NetworkCollector::new();
        let tracker = Mutex::new(NetworkFlowTracker::default());
        let res = c.collect_with_providers(
            &tracker,
            || {
                Ok(TcpCombinedSnapshot {
                    rows: vec![],
                    ipv4_available: true,
                    ipv6_available: true,
                    ipv4_sample_count: 0,
                    ipv6_sample_count: 0,
                    total_table_rows: 0,
                    truncated: false,
                })
            },
            || Ok(vec![]),
        );
        assert!(res.success);
        assert_eq!(res.metrics["ipv6_covered"], true);
    }

    #[test]
    fn batch09_ipv6_failure_with_ipv4_success_reports_ipv6_covered_false() {
        let c = NetworkCollector::new();
        let tracker = Mutex::new(NetworkFlowTracker::default());
        let res = c.collect_with_providers(
            &tracker,
            || {
                Ok(TcpCombinedSnapshot {
                    rows: vec![],
                    ipv4_available: true,
                    ipv6_available: false,
                    ipv4_sample_count: 0,
                    ipv6_sample_count: 0,
                    total_table_rows: 0,
                    truncated: false,
                })
            },
            || Ok(vec![]),
        );
        assert!(res.success);
        assert_eq!(res.metrics["ipv6_covered"], false);
    }

    #[test]
    fn batch09_tcp_failure_preserves_interface_bytes() {
        let c = NetworkCollector::new();
        let tracker = Mutex::new(NetworkFlowTracker::default());
        let _ = c.collect_with_providers(
            &tracker,
            || Err("tcp denied".into()),
            || Ok(vec![(1, 6, 1000, 500)]),
        );
        let res = c.collect_with_providers(
            &tracker,
            || Err("tcp denied".into()),
            || Ok(vec![(1, 6, 2500, 1200)]),
        );
        assert!(res.success);
        assert_eq!(res.metrics["tcp_available"], false);
        assert_eq!(res.metrics["interface_bytes_covered"], true);
        assert_eq!(res.metrics["rx_bytes_delta"], 1500);
        assert_eq!(res.metrics["tx_bytes_delta"], 700);
        assert_eq!(res.metrics["bytes_received"], 1500);
        assert_eq!(res.metrics["bytes_sent"], 700);
    }

    #[test]
    fn batch10_interface_counter_reset_and_stale_adapter_removal() {
        let mut tracker = NetworkFlowTracker::default();
        let d1 = tracker.update(&[], &[(1, 6, 10_000, 5_000), (9, 6, 100, 50)], "t1", None);
        assert!(!d1.interface_baseline_initialized);
        assert_eq!(d1.interface_counter_resets_count, 0);

        // Counter reset on adapter 1, adapter 9 removed
        let d2 = tracker.update(&[], &[(1, 6, 2_000, 1_000)], "t2", None);
        assert!(d2.interface_baseline_initialized);
        assert_eq!(d2.interface_counter_resets_count, 2);
        assert_eq!(d2.rx_bytes_delta, 0);
        assert_eq!(d2.tx_bytes_delta, 0);
        assert!(!tracker.if_baselines.contains_key(&(9, 6)));
    }
}
