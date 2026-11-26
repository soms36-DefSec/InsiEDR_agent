use insiedr_core::collectors::dns::DnsCollector;
use insiedr_core::collectors::driver_monitor::DriverMonitorCollector;
use insiedr_core::collectors::file_integrity::FileIntegrityCollector;
use insiedr_core::collectors::logon::LogonCollector;
use insiedr_core::collectors::named_pipe::NamedPipeCollector;
use insiedr_core::collectors::network::NetworkCollector;
use insiedr_core::collectors::persistence::PersistenceCollector;
use insiedr_core::collectors::printer::PrintMonitorCollector;
use insiedr_core::collectors::process_watcher::ProcessWatcherCollector;
use insiedr_core::collectors::Collector;

/// Live Windows OS collector smoke test.
/// Requires an interactive Windows host with permission to enumerate live TCP tables, pipes, and processes.
/// Run explicitly via: `cargo test --test windows_smoke -- --ignored --nocapture`
#[test]
#[ignore = "Live Windows OS smoke test (requires permissive host Win32 API access)"]
fn live_windows_collectors_smoke_test() {
    let live: Vec<Box<dyn Collector>> = vec![
        Box::new(NetworkCollector::new()),
        Box::new(ProcessWatcherCollector::new()),
        Box::new(DnsCollector::new()),
        Box::new(LogonCollector::new()),
        Box::new(PrintMonitorCollector::new()),
        Box::new(PersistenceCollector::new()),
        Box::new(DriverMonitorCollector::new()),
        Box::new(NamedPipeCollector::new()),
        Box::new(FileIntegrityCollector::new()),
    ];

    for c in live {
        let res = c.collect();
        assert_eq!(res.name, c.name());
        assert!(
            res.success || res.status == "failed" || res.status == "unsupported",
            "Collector {} returned unexpected status {}",
            c.name(),
            res.status
        );
        if res.success {
            assert!(
                res.metrics.is_object(),
                "Collector {} metrics must be an object on success",
                c.name()
            );
        } else {
            assert!(
                res.error.is_some(),
                "Collector {} failed without explicit error metadata",
                c.name()
            );
        }
    }
}
