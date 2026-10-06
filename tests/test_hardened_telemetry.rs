use insiedr_core::collectors::dns::DnsCollector;
use insiedr_core::collectors::network::NetworkCollector;
use insiedr_core::collectors::process_watcher::ProcessWatcherCollector;
use insiedr_core::collectors::Collector;
use insiedr_core::core::config::{resolve_agent_id, AgentConfig};

#[test]
fn test_hardened_process_watcher_exports_full_process_list() {
    let collector = ProcessWatcherCollector::new();
    let res = collector.collect();
    assert!(res.success, "Process watcher collection should succeed");
    assert_eq!(res.name, "process-watcher");

    // Verify processes array exists and is populated
    let processes = res.metrics.get("processes").expect("processes field must be present in metrics");
    assert!(processes.is_array(), "processes must be an array");
    let proc_list = processes.as_array().unwrap();
    assert!(!proc_list.is_empty(), "processes list must not be empty on an active Windows host");

    // Verify each process entry has required fields
    let first = &proc_list[0];
    assert!(first.get("pid").is_some(), "process item must contain pid");
    assert!(first.get("name").is_some(), "process item must contain name");
    assert!(first.get("source").is_some(), "process item must contain source");

    // Verify process_count matches the assembled processes length
    let count = res.metrics.get("process_count").and_then(|v| v.as_u64()).unwrap_or(0);
    assert_eq!(count, proc_list.len() as u64, "process_count must equal processes array length");
}

#[test]
fn test_hardened_network_collector_tcp_capacity() {
    let collector = NetworkCollector::new();
    let res = collector.collect();
    assert!(res.success, "Network collection should succeed");
    assert_eq!(res.name, "network");

    let connections = res.metrics.get("connections_sample").expect("connections_sample field must be present");
    assert!(connections.is_array(), "connections must be an array");
    let conn_list = connections.as_array().unwrap();
    
    // On any active machine, there are active sockets
    if !conn_list.is_empty() {
        let first = &conn_list[0];
        assert!(first.get("local_addr").is_some(), "socket must have local_addr");
        assert!(first.get("remote_addr").is_some(), "socket must have remote_addr");
        assert!(first.get("pid").is_some(), "socket must have pid");
    }
}

#[test]
fn test_hardened_dns_collector_structure() {
    let collector = DnsCollector::new();
    let res = collector.collect();
    assert!(res.success, "DNS collection should succeed");
    assert_eq!(res.name, "dns-monitor");
    assert!(res.metrics.get("total_queries_captured").is_some());
    assert!(res.metrics.get("suspicious_queries_count").is_some());
}

#[test]
fn test_agent_id_auto_binding_and_stale_template_correction() {
    // 1. AUTO resolves dynamically
    let hostname = "DATASL-173";
    assert_eq!(resolve_agent_id(Some("AUTO"), hostname), "AGENT-DATASL-173");
    assert_eq!(resolve_agent_id(Some("auto"), hostname), "AGENT-DATASL-173");
    assert_eq!(resolve_agent_id(None, hostname), "AGENT-DATASL-173");

    // 2. Stale AGENT-SANDY template on DATASL-173 is auto-corrected
    assert_eq!(resolve_agent_id(Some("AGENT-SANDY"), "DATASL-173"), "AGENT-DATASL-173");
    assert_eq!(resolve_agent_id(Some("agent-sandy"), "DATASL-173"), "AGENT-DATASL-173");

    // 3. Stale AGENT-SANDY on actual SANDY is preserved
    assert_eq!(resolve_agent_id(Some("AGENT-SANDY"), "SANDY"), "AGENT-SANDY");

    // 4. Cadence intervals default to 60s
    let cfg = AgentConfig::test_default();
    assert_eq!(cfg.heartbeat_interval_secs, 60);
    assert_eq!(cfg.collection_interval_secs, 60);
}
