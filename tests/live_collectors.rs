//! Performs harmless, controlled activity on a real Windows host and checks that each collector
//! reports it from the real source, once, with the right time.
//!
//! Needs an elevated prompt on a disposable machine. It signs in wrongly once, changes audit
//! settings, and briefly adds a Run entry, a WMI subscription and a printer:
//! `cargo test --test live_collectors -- --ignored --nocapture --test-threads=1`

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
            let time =
                DateTime::parse_from_rfc3339(event["event_time"].as_str().unwrap_or("")).unwrap();
            let off_ms = (time.with_timezone(&Utc) - began).num_milliseconds();
            if off_ms.abs() <= tolerance_ms {
                report(true, &format!("{what}: {off_ms} ms from the activity"));
                return;
            }
            format!("{what}: event time is {off_ms} ms off")
        }
        other => {
            let sample: String = serde_json::to_string(other)
                .unwrap()
                .chars()
                .take(700)
                .collect();
            format!(
                "{what}: expected 1 event, got {} of {}: {sample}",
                other.len(),
                events.len()
            )
        }
    };
    report(false, &outcome);
    failures.push(outcome);
}

static PASSED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Rust prints `test name ... ` without a line end, so each line starts with one of its own.
/// GitHub shows `::` lines as annotations on the run, but at most ten of a kind per step, so
/// passes are collected into one.
fn report(passed: bool, text: &str) {
    if passed {
        PASSED.lock().unwrap().push(text.to_string());
    } else {
        println!("\n::error title=Live collectors::{text}");
    }
}

fn report_passed() {
    let passed = std::mem::take(&mut *PASSED.lock().unwrap());
    println!(
        "\n::notice title=Live collectors::PASSED {}: {}",
        passed.len(),
        passed.join(" | ")
    );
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
    for c in [
        &logon as &dyn Collector,
        &persistence,
        &fim,
        &network,
        &pipes,
        &process,
        &dns,
    ] {
        let _ = c.collect();
    }

    // Process start with an attack-like command line. `rem` makes it harmless.
    // `set /p` blocks on piped stdin until teardown so the child stays alive past `process_start`.
    let marker = format!("insiedr-{}", uuid::Uuid::new_v4());
    let process_began = Utc::now();
    let mut child = Command::new("cmd.exe")
        .args(["/c", &format!("set /p _=& rem {marker} invoke-mimikatz")])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let child_stdin = child.stdin.take().expect("piped stdin");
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
        .args([
            "add",
            RUN_KEY,
            "/v",
            "InsiEDRLiveTest",
            "/d",
            "notepad.exe",
            "/f",
        ])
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
        .args([
            "use",
            r"\\127.0.0.1\IPC$",
            "wrong-password",
            "/user:insiedr_live_test",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    // A connection to this PC's own address; the event view leaves 127.0.0.1 out.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let _client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();

    pause(3);
    assert!(
        matches!(child.try_wait(), Ok(None)),
        "child process {child_pid} exited before process_start drain"
    );
    let process_events = events(&process);
    let is_child = |e: &Value, action: &str| {
        e["pid"].as_u64() == Some(child_pid) && e["event_action"] == action
    };
    check(
        &mut failures,
        "process start",
        &process_events,
        |e| is_child(e, "process_start"),
        process_began,
        2_000,
    );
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
    let is_run = |e: &Value| {
        e["target"]
            .as_str()
            .is_some_and(|t| t.ends_with(r"\InsiEDRLiveTest"))
    };
    check(
        &mut failures,
        "Run entry",
        &persistence_events,
        is_run,
        run_began,
        2_000,
    );
    let is_doc = |e: &Value| e["path"].as_str().is_some_and(|p| p.contains(&marker));
    check(
        &mut failures,
        "file created",
        &events(&fim),
        is_doc,
        doc_began,
        2_000,
    );
    check(
        &mut failures,
        "failed sign-in",
        &events(&logon),
        |e| e["event_action"] == "logon_failure" && e["user_name"] == "insiedr_live_test",
        logon_began,
        10_000,
    );

    let flows = network.collect();
    let opened = flows.metrics["flow_events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| {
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
    for start in start_rx
        .try_iter()
        .filter(|s| u64::from(s.pid) == child_pid)
    {
        engine.evaluate_process_start(&start);
    }
    let alerts = serde_json::to_value(engine.drain_alerts()).unwrap();
    let hit = alerts
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["rule_id"] == "IOA-004");
    report(hit, "IOA-004 on a real process");
    if !hit {
        failures.push("IOA-004 did not fire on a real process".to_string());
    }

    let stopped = Utc::now();
    drop(child_stdin);
    let _ = child.wait();
    let mut stop_events = Vec::new();
    for _ in 0..12 {
        stop_events.extend(events(&process));
        if stop_events.iter().any(|e| is_child(e, "process_stop")) {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    check(
        &mut failures,
        "process stop",
        &stop_events,
        |e| is_child(e, "process_stop"),
        stopped,
        2_000,
    );

    let _ = Command::new("reg")
        .args(["delete", RUN_KEY, "/v", "InsiEDRLiveTest", "/f"])
        .status();
    let _ = std::fs::remove_file(&doc);
    drop(pipe);
    report_passed();
    assert!(failures.is_empty(), "{failures:#?}");
}

fn powershell(script: &str) -> std::process::Output {
    Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", script])
        .output()
        .unwrap()
}

/// Collectors that need more preparation. Parts this machine cannot run are reported as skipped.
#[test]
#[ignore = "changes the host briefly; run on a disposable elevated Windows machine"]
fn prepared_activity_is_reported_once_with_its_real_time() {
    use insiedr_core::collectors::{
        browser_history::BrowserHistoryCollector,
        clipboard::ClipboardCollector,
        data_movement::{DataMovementCollector, RemovableVolumeWatcherManager},
        decoy::DecoyCollector,
        driver_monitor::DriverMonitorCollector,
        email::EmailCollector,
        lsass::LsassCollector,
        memory_scanner::MemoryScannerCollector,
        printer::PrintMonitorCollector,
        usn::UsnCollector,
        wmi_activity::WmiActivityCollector,
    };
    let mut failures = Vec::new();
    let mut expect = |ok: bool, text: String| {
        report(ok, &text);
        if !ok {
            failures.push(text);
        }
    };
    insiedr_core::core::privileges::enable_core_edr_privileges();
    let marker = format!("insiedr-{}", uuid::Uuid::new_v4());
    let profile = std::path::PathBuf::from(std::env::var("USERPROFILE").unwrap());

    // Drivers: the Windows kernel itself must be in the list.
    let drivers = DriverMonitorCollector::new().collect().metrics;
    let kernel = drivers["drivers_sample"].as_array().is_some_and(|d| {
        d.iter().any(|n| {
            n.as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case("ntoskrnl.exe"))
        })
    });
    expect(
        kernel,
        format!(
            "driver list contains the kernel ({} drivers)",
            drivers["driver_count"]
        ),
    );

    // Deleted file in the USN journal.
    let spool = insiedr_core::spool::sqlite_spool::SqliteSpooler::new(":memory:", 100).unwrap();
    let usn = UsnCollector::new();
    let _ = usn.collect_with_spool(Some(&spool), "w");
    let doomed = std::env::temp_dir().join(&marker);
    std::fs::write(&doomed, b"x").unwrap();
    std::fs::remove_file(&doomed).unwrap();
    let usn_result = usn.collect_with_spool(Some(&spool), "w").metrics;
    let deletes: u64 = usn_result["daily_file_deletes_utc"]
        .as_object()
        .map(|days| days.values().filter_map(Value::as_u64).sum())
        .unwrap_or(0);
    expect(
        deletes >= 1,
        format!(
            "USN file deletion: {deletes} counted, errors {}",
            usn_result["errors"]
        ),
    );

    let mut live = Vec::new();

    // Decoy file changed.
    let decoy = DecoyCollector::new();
    let _ = decoy.collect();
    let decoy_path = r"C:\Users\Public\Admin_Passwords.xlsx";
    let began = Utc::now();
    std::fs::write(decoy_path, b"tampered").unwrap();
    pause(2);
    check(
        &mut live,
        "decoy changed",
        &events(&decoy),
        |_| true,
        began,
        1_000,
    );
    expect(
        events(&decoy).is_empty(),
        "decoy change is not reported twice".to_string(),
    );
    let _ = std::fs::remove_file(decoy_path);

    // Mail connector log, including a half-written line.
    let mail_log = r"C:\ProgramData\InsiEDR\mail_audit.jsonl";
    std::fs::create_dir_all(r"C:\ProgramData\InsiEDR").unwrap();
    let mail = EmailCollector::new();
    let began = Utc::now();
    let line = serde_json::json!({
        "event_time": began.to_rfc3339(), "recipient_domain": "gmail.com", "attachment_count": 1
    });
    std::fs::write(mail_log, format!("{line}\n{{\"event_ti")).unwrap();
    check(
        &mut live,
        "mail sent",
        &events(&mail),
        |e| e["recipient_domain"] == "gmail.com",
        began,
        1_000,
    );
    expect(
        events(&mail).is_empty(),
        "mail is not reported twice".to_string(),
    );
    let _ = std::fs::remove_file(mail_log);

    // Browser history in Chrome's own format.
    let chrome = profile.join(r"AppData\Local\Google\Chrome\User Data\InsiEDRLive");
    std::fs::create_dir_all(&chrome).unwrap();
    let began = Utc::now() - chrono::Duration::minutes(5);
    {
        let db = rusqlite::Connection::open(chrome.join("History")).unwrap();
        db.execute_batch("CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT); CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);").unwrap();
        db.execute(
            "INSERT INTO urls VALUES (1, 'https://wetransfer.com/x?token=secret')",
            [],
        )
        .unwrap();
        let chrome_time = began.timestamp_micros() + 11_644_473_600 * 1_000_000;
        db.execute("INSERT INTO visits VALUES (1, 1, ?1)", [chrome_time])
            .unwrap();
    }
    let visits = events(&BrowserHistoryCollector::new());
    check(
        &mut live,
        "browser visit",
        &visits,
        |e| e["destination_domain"] == "wetransfer.com",
        began,
        10,
    );
    expect(
        !serde_json::to_string(&visits).unwrap().contains("secret"),
        "browser visit leaves out the address after the domain".to_string(),
    );
    let _ = std::fs::remove_dir_all(&chrome);

    // New file in a cloud folder.
    let cloud = profile.join("OneDrive");
    let cloud_existed = cloud.exists();
    std::fs::create_dir_all(&cloud).unwrap();
    RemovableVolumeWatcherManager::global().sync_watchers(&[], "w");
    pause(1);
    let began = Utc::now();
    let upload = cloud.join(format!("{marker}.docx"));
    std::fs::write(&upload, b"cloud test").unwrap();
    pause(3);
    let moved = events(&DataMovementCollector::new());
    let in_cloud = moved.iter().find(|e| {
        e["destination_path"]
            .as_str()
            .is_some_and(|p| p.contains(&marker))
    });
    let off_ms = in_cloud
        .and_then(|e| DateTime::parse_from_rfc3339(e["event_time"].as_str()?).ok())
        .map(|t| (t.with_timezone(&Utc) - began).num_milliseconds());
    expect(
        off_ms.is_some_and(|ms| ms.abs() <= 5_000)
            && in_cloud.is_some_and(|e| e["destination_channel"] == "cloud_sync_staging"),
        format!(
            "file copied to a cloud folder: {off_ms:?} ms from the activity, {} event(s)",
            moved.len()
        ),
    );
    let _ = std::fs::remove_file(&upload);
    if !cloud_existed {
        let _ = std::fs::remove_dir(&cloud);
    }

    // New file on a network share (this machine's own), seen by the kernel stream.
    let session = insiedr_core::etw::initialize_etw().expect("ETW session (needs elevation)");
    let hub = insiedr_core::etw::EtwCollectorHub::global();
    pause(2);
    let _ = hub.drain_file_events();
    let began = Utc::now();
    let share_file = format!(r"\\127.0.0.1\C$\Windows\Temp\{marker}.txt");
    std::fs::write(&share_file, b"share test").unwrap();
    pause(3);
    let on_share: Vec<_> = hub
        .drain_file_events()
        .into_iter()
        .filter(|f| f.file_path.contains(&marker) && f.file_path.starts_with(r"\\"))
        .collect();
    let created = on_share
        .iter()
        .find(|f| f.op == insiedr_core::etw::EtwFileOp::Create);
    expect(
        created.is_some_and(|f| (f.timestamp - began).num_milliseconds().abs() <= 2_000),
        format!(
            "new file on a network share: {:?}",
            on_share
                .iter()
                .map(|f| (f.op, &f.file_path))
                .collect::<Vec<_>>()
        ),
    );
    let _ = std::fs::remove_file(&share_file);
    drop(session);

    // Clipboard needs a desktop session.
    if insiedr_core::core::session::is_session_zero() {
        println!("\n::notice title=Live collectors::clipboard: skipped, no desktop session here");
    } else {
        let clipboard = ClipboardCollector::new();
        let _ = clipboard.collect();
        let _ = powershell("Set-Clipboard -Value 'insiedr live test'");
        let seen = clipboard.collect().metrics;
        if seen["clipboard_sequence"] == 0 {
            println!(
                "\n::notice title=Live collectors::clipboard: skipped, no clipboard access here"
            );
        } else {
            expect(
                seen["clipboard_changes"].as_u64() >= Some(1),
                format!("clipboard: {seen}"),
            );
        }
    }

    // Memory: an ordinary PowerShell, and one holding executable memory that starts like a program.
    let memory = MemoryScannerCollector::new();
    let alloc = "$t = Add-Type -PassThru -Name M -Namespace L -MemberDefinition '[DllImport(\"kernel32.dll\")] public static extern IntPtr VirtualAlloc(IntPtr a, UIntPtr s, uint t, uint p);'; \
                 $m = $t::VirtualAlloc([IntPtr]::Zero, [UIntPtr]::new(4096), 0x3000, 0x40); \
                 [Runtime.InteropServices.Marshal]::WriteInt16($m, 0x5A4D); Start-Sleep 40";
    let mut plain = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", "Start-Sleep 40"])
        .spawn()
        .unwrap();
    let mut loaded = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", alloc])
        .spawn()
        .unwrap();
    pause(15);
    let scan = memory.collect();
    let threats = scan.metrics["sample_threats"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let of = |pid: u32| {
        threats
            .iter()
            .filter(|t| t["pid"].as_u64() == Some(u64::from(pid)))
            .collect::<Vec<_>>()
    };
    expect(
        of(loaded.id()).iter().any(|t| {
            t["threat_type"]
                .as_str()
                .is_some_and(|k| k.contains("Reflective PE"))
        }),
        format!(
            "program image in private memory: {} of {} sampled threats",
            of(loaded.id()).len(),
            threats.len()
        ),
    );
    expect(
        of(plain.id()).is_empty(),
        format!(
            "ordinary PowerShell is not a threat: {:?}",
            of(plain.id())
                .iter()
                .map(|t| &t["threat_type"])
                .collect::<Vec<_>>()
        ),
    );
    println!(
        "\n::notice title=Live collectors::memory scan totals: {}",
        {
            let mut totals = scan.metrics.clone();
            if let Some(map) = totals.as_object_mut() {
                map.retain(|_, v| v.is_number() || v.is_boolean());
            }
            totals
        }
    );
    for child in [&mut plain, &mut loaded] {
        let _ = child.kill();
        let _ = child.wait();
    }

    // WMI permanent subscription: a common way to survive a restart. The filter never matches.
    let wmi = WmiActivityCollector::new();
    let _ = wmi.collect();
    let began = Utc::now();
    let made = powershell(
        "$n='root\\subscription'; \
         $f=Set-WmiInstance -Namespace $n -Class __EventFilter -Arguments @{Name='InsiEDRLive';EventNamespace='root\\cimv2';QueryLanguage='WQL';Query=\"SELECT * FROM __InstanceModificationEvent WITHIN 3600 WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Year=1999\"}; \
         $c=Set-WmiInstance -Namespace $n -Class CommandLineEventConsumer -Arguments @{Name='InsiEDRLive';CommandLineTemplate='cmd.exe /c rem'}; \
         $b=Set-WmiInstance -Namespace $n -Class __FilterToConsumerBinding -Arguments @{Filter=$f;Consumer=$c}; \
         Start-Sleep 4; $b | Remove-WmiObject; $c | Remove-WmiObject; $f | Remove-WmiObject",
    );
    let wmi_events = events(&wmi);
    check(
        &mut live,
        "WMI permanent subscription",
        &wmi_events,
        |e| {
            e["win_event_id"] == 5861
                && e["suspicious_lateral"] == true
                && e["consumer"]
                    .as_str()
                    .is_some_and(|c| c.contains("InsiEDRLive"))
        },
        began,
        10_000,
    );
    if !made.status.success() || !made.stderr.is_empty() {
        println!(
            "\n::warning title=Live collectors::WMI setup: {}",
            String::from_utf8_lossy(&made.stderr).replace(['\r', '\n'], " ")
        );
    }

    // Printing on a text-only printer that throws the pages away.
    let setup = powershell(
        "$ErrorActionPreference='Stop'; wevtutil sl Microsoft-Windows-PrintService/Operational /e:true; \
         Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Ports' -Name 'nul:' -Value ''; \
         Restart-Service Spooler -Force; Add-PrinterDriver -Name 'Generic / Text Only'; \
         Add-Printer -Name 'InsiEDRLive' -DriverName 'Generic / Text Only' -PortName 'nul:'",
    );
    if setup.status.success() {
        let printer = PrintMonitorCollector::new();
        let _ = printer.collect();
        let began = Utc::now();
        let _ = powershell("'live test' | Out-Printer -Name 'InsiEDRLive'; Start-Sleep 8");
        let result = printer.collect();
        let printed = event_results(printer.id(), &result)
            .iter()
            .flat_map(|r| r.metrics["events"].as_array().cloned().unwrap_or_default())
            .collect::<Vec<_>>();
        check(
            &mut live,
            "document printed",
            &printed,
            |e| {
                e["outcome"] == "completed"
                    && e["printer_name"] == "InsiEDRLive"
                    && e["user_name"].is_string()
            },
            began,
            15_000,
        );
        expect(
            result.metrics["print_jobs_canceled"] == 0,
            format!(
                "a finished print is not counted as cancelled: {}",
                result.metrics["print_jobs_canceled"]
            ),
        );
        let _ = powershell("Remove-Printer -Name 'InsiEDRLive'");
    } else {
        println!(
            "\n::notice title=Live collectors::printing: skipped, no test printer here: {}",
            String::from_utf8_lossy(&setup.stderr)
                .replace(['\r', '\n'], " ")
                .chars()
                .take(200)
                .collect::<String>()
        );
    }

    // Opening LSASS with read access, as credential theft tools do. Nothing is read from it.
    let _ = Command::new("auditpol")
        .args([
            "/set",
            "/subcategory:Kernel Object",
            "/success:enable",
            "/failure:enable",
        ])
        .status();
    let _ = Command::new("auditpol")
        .args([
            "/set",
            "/subcategory:Handle Manipulation",
            "/success:enable",
            "/failure:enable",
        ])
        .status();
    let lsass_pid: u32 = String::from_utf8_lossy(&powershell("(Get-Process lsass).Id").stdout)
        .trim()
        .parse()
        .unwrap();
    let lsass = LsassCollector::new();
    let _ = lsass.collect();
    pause(1);
    let began = Utc::now();
    unsafe {
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
        };
        match OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            false,
            lsass_pid,
        ) {
            Ok(handle) => {
                let _ = windows::Win32::Foundation::CloseHandle(handle);
            }
            Err(e) => println!("\n::notice title=Live collectors::LSASS refused the open: {e}"),
        }
    }
    pause(3);
    let lsass_result = lsass.collect();
    let opened: Vec<Value> = event_results(lsass.id(), &lsass_result)
        .iter()
        .flat_map(|r| r.metrics["events"].as_array().cloned().unwrap_or_default())
        .collect();
    let ours: Vec<&Value> = opened
        .iter()
        .filter(|e| {
            e["process_name"]
                .as_str()
                .is_some_and(|p| p.contains("live_collectors"))
        })
        .collect();
    let timely = ours.iter().all(|e| {
        DateTime::parse_from_rfc3339(e["event_time"].as_str().unwrap_or(""))
            .is_ok_and(|t| (t.with_timezone(&Utc) - began).num_milliseconds().abs() <= 5_000)
    });
    expect(
        ours.iter().any(|e| e["suspicious"] == true) && timely,
        format!(
            "LSASS opened for reading: {} event(s) from this test of {}, status {}: {}",
            ours.len(),
            opened.len(),
            lsass_result.status,
            serde_json::to_string(&ours)
                .unwrap()
                .chars()
                .take(500)
                .collect::<String>()
        ),
    );

    failures.extend(live);
    report_passed();
    assert!(failures.is_empty(), "{failures:#?}");
}
