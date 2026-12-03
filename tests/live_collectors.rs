//! Performs harmless, controlled activity on a real Windows host and checks that each collector
//! reports it from the real source, once, with the right time.
//!
//! Needs an elevated prompt on a disposable machine (it signs in wrongly once and briefly adds a
//! Run entry): `cargo test --test live_collectors -- --ignored --nocapture`

use chrono::{DateTime, Utc};
use insiedr_core::collectors::event_view::event_results;
use insiedr_core::collectors::{
    dns::DnsCollector, file_integrity::FileIntegrityCollector, logon::LogonCollector,
    named_pipe::NamedPipeCollector, network::NetworkCollector, persistence::PersistenceCollector,
    process_watcher::ProcessWatcherCollector, Collector,
};
use insiedr_core::engine::evaluator::AutonomousEngine;
use serde_json::Value;
use std::process::{Command, Stdio};
use std::time::Duration;

const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

fn events(collector: &dyn Collector) -> Vec<Value> {
    event_results(collector.id(), &collector.collect())
        .iter()
        .flat_map(|r| r.metrics["events"].as_array().cloned().unwrap_or_default())
        .collect()
}

/// Exactly one matching event, no more than `tolerance_ms` away from when the activity ran.
fn check(
    failures: &mut Vec<String>,
    what: &str,
    events: &[Value],
    matches: impl Fn(&Value) -> bool,
    began: DateTime<Utc>,
    tolerance_ms: i64,
) {
    let found: Vec<&Value> = events.iter().filter(|e| matches(e)).collect();
    let outcome = match found.as_slice() {
        [event] => {
            let time = DateTime::parse_from_rfc3339(event["event_time"].as_str().unwrap_or("")).unwrap();
            let off_ms = (time.with_timezone(&Utc) - began).num_milliseconds();
            if off_ms.abs() <= tolerance_ms {
                report(true, &format!("{what}: {off_ms} ms from the activity"));
                return;
            }
            format!("{what}: event time is {off_ms} ms off")
        }
        other => {
            let sample: String = serde_json::to_string(other).unwrap().chars().take(700).collect();
            format!("{what}: expected 1 event, got {} of {}: {sample}", other.len(), events.len())
        }
    };
    report(false, &outcome);
    failures.push(outcome);
}

/// GitHub shows these lines as annotations on the run.
fn report(passed: bool, text: &str) {
    println!("::{} title=Live collectors::{text}", if passed { "notice" } else { "error" });
}

fn pause(secs: u64) {
    std::thread::sleep(Duration::from_secs(secs));
}

#[test]
#[ignore = "changes the host briefly; run on a disposable elevated Windows machine"]
fn controlled_activity_is_reported_once_with_its_real_time() {
    let mut failures = Vec::new();
    insiedr_core::core::privileges::enable_core_edr_privileges();
    let session = insiedr_core::etw::initialize_etw().expect("ETW session (needs elevation)");
    let mut etw_rx = session.subscribe();
    let (start_tx, start_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || loop {
        match etw_rx.blocking_recv() {
            Ok(insiedr_core::etw::EtwEvent::ProcessStart(start)) => {
                if start_tx.send(start).is_err() {
                    break;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            _ => {}
        }
    });
    pause(2);

    let logon = LogonCollector::new();
    let persistence = PersistenceCollector::new();
    let fim = FileIntegrityCollector::new();
    let network = NetworkCollector::new();
    let pipes = NamedPipeCollector::new();
    let process = ProcessWatcherCollector::new();
    let dns = DnsCollector::new();
    // First pass: baselines, and everything that happened before this test.
    for c in [&logon as &dyn Collector, &persistence, &fim, &network, &pipes, &process, &dns] {
        let _ = c.collect();
    }

    // Process start with an attack-like command line. `rem` makes it harmless.
    let marker = format!("insiedr-{}", uuid::Uuid::new_v4());
    let process_began = Utc::now();
    let mut child = Command::new("cmd.exe")
        .args(["/c", &format!("ping -n 4 127.0.0.1 >nul & rem {marker} invoke-mimikatz")])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let child_pid = u64::from(child.id());

    // DNS lookup through the Windows resolver.
    let host = format!("{marker}.example.com");
    let dns_began = Utc::now();
    let _ = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), 80)).map(|a| a.count());

    // Suspicious pipe name, Run entry, new document, failed sign-in.
    let pipe_name = r"\\.\pipe\msagent_insiedr_live_test";
    let pipe = insiedr_core::core::ipc::NamedPipeServer::create(pipe_name).unwrap();
    let pipe_began = Utc::now();

    let run_began = Utc::now();
    let added = Command::new("reg")
        .args(["add", RUN_KEY, "/v", "InsiEDRLiveTest", "/d", "notepad.exe", "/f"])
        .status()
        .unwrap();
    assert!(added.success());

    let docs = std::path::Path::new(&std::env::var("USERPROFILE").unwrap()).join("Documents");
    std::fs::create_dir_all(&docs).unwrap();
    let doc = docs.join(format!("{marker}.txt"));
    let doc_began = Utc::now();
    std::fs::write(&doc, b"live test").unwrap();

    let logon_began = Utc::now();
    let _ = Command::new("net")
        .args(["use", r"\\127.0.0.1\IPC$", "wrong-password", "/user:insiedr_live_test"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    // A connection to this PC's own address; the event view leaves 127.0.0.1 out.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let _client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();

    pause(3);
    let process_events = events(&process);
    let is_child = |e: &Value, action: &str| e["pid"].as_u64() == Some(child_pid) && e["event_action"] == action;
    check(&mut failures, "process start", &process_events, |e| is_child(e, "process_start"), process_began, 2_000);
    check(
        &mut failures,
        "process command line",
        &process_events,
        |e| is_child(e, "process_start") && e["cmd"].as_str().is_some_and(|c| c.contains(&marker)),
        process_began,
        2_000,
    );
    // Windows may ask for IPv4 and IPv6 separately, so look at the IPv4 question only.
    check(
        &mut failures,
        "DNS query",
        &events(&dns),
        |e| e["query_name"] == host.as_str() && e["query_type"] == 1,
        dns_began,
        15_000,
    );
    check(
        &mut failures,
        "named pipe",
        &events(&pipes),
        |e| e["pipe_name"] == "msagent_insiedr_live_test",
        pipe_began,
        15_000,
    );
    let persistence_events = events(&persistence);
    let is_run = |e: &Value| e["target"].as_str().is_some_and(|t| t.ends_with(r"\InsiEDRLiveTest"));
    check(&mut failures, "Run entry", &persistence_events, is_run, run_began, 2_000);
    let is_doc = |e: &Value| e["path"].as_str().is_some_and(|p| p.contains(&marker));
    check(&mut failures, "file created", &events(&fim), is_doc, doc_began, 2_000);
    check(
        &mut failures,
        "failed sign-in",
        &events(&logon),
        |e| e["event_action"] == "logon_failure" && e["user_name"] == "insiedr_live_test",
        logon_began,
        10_000,
    );

    let flows = network.collect();
    let opened = flows.metrics["flow_events"].as_array().unwrap().iter().any(|e| {
        e["action"] == "connection_opened"
            && e["remote_addr"] == format!("127.0.0.1:{port}")
            && e["pid"].as_u64() == Some(u64::from(std::process::id()))
    });
    report(opened, "network connection");
    if !opened {
        failures.push("network connection not reported".to_string());
    }

    // The built-in rule must see the real command line, not one supplied by a unit test.
    let engine = AutonomousEngine::with_dry_run("127.0.0.1".to_string(), true);
    for start in start_rx.try_iter().filter(|s| u64::from(s.pid) == child_pid) {
        engine.evaluate_process_start(&start);
    }
    let alerts = serde_json::to_value(engine.drain_alerts()).unwrap();
    let hit = alerts.as_array().unwrap().iter().any(|a| a["rule_id"] == "IOA-004");
    report(hit, "IOA-004 on a real process");
    if !hit {
        failures.push("IOA-004 did not fire on a real process".to_string());
    }

    let _ = child.wait();
    let stopped = Utc::now();
    pause(3);
    check(&mut failures, "process stop", &events(&process), |e| is_child(e, "process_stop"), stopped, 2_000);

    let _ = Command::new("reg").args(["delete", RUN_KEY, "/v", "InsiEDRLiveTest", "/f"]).status();
    let _ = std::fs::remove_file(&doc);
    drop(pipe);
    assert!(failures.is_empty(), "{failures:#?}");
}
