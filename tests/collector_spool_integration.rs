use insiedr_core::collectors::browser_history::BrowserHistoryCollector;
use insiedr_core::collectors::email::EmailCollector;
use insiedr_core::spool::sqlite_spool::SqliteSpooler;
use rusqlite::Connection;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use uuid::Uuid;

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("insiedr_it_{}_{}", Uuid::new_v4(), name))
}

fn create_chrome_history_db(path: &PathBuf, visits: &[(&str, i64)]) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT NOT NULL);
         CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER NOT NULL);",
    )
    .unwrap();
    for (idx, (url, ts)) in visits.iter().enumerate() {
        let id = (idx + 1) as i64;
        conn.execute("INSERT INTO urls (id, url) VALUES (?1, ?2)", (id, *url))
            .unwrap();
        conn.execute(
            "INSERT INTO visits (id, url, visit_time) VALUES (?1, ?2, ?3)",
            (id, id, *ts),
        )
        .unwrap();
    }
}

#[test]
fn email_collector_spool_atomic_restart_replay_and_integrity() {
    let spool_path = temp_path("email_spool.db");
    let audit_path = temp_path("mail_audit.jsonl");
    let audit_str = audit_path.to_str().unwrap();

    let ev1 = r#"{"event_id":"mail-ev-1","recipient_domain":"acme.com","attachment_count":2,"timestamp":"2026-12-19T10:00:00.000Z"}"#;
    fs::write(&audit_path, format!("{ev1}\n")).unwrap();

    // 1. Atomic transaction + data integrity
    {
        let spool = SqliteSpooler::new(&spool_path, 1000).unwrap();
        let collector = EmailCollector::with_corporate_domains(vec!["acme.com".into()]);
        let (committed, offset) = collector
            .collect_audit_file_with_spool(audit_str, &spool, "win-1")
            .unwrap();
        assert_eq!(committed, 1);
        assert_eq!(offset, (ev1.len() + 1) as u64);

        let cur = spool.load_cursor("mail-audit", audit_str).unwrap().unwrap();
        assert_eq!(cur.cursor_value, offset.to_string());
        assert_eq!(cur.last_event_time.as_deref(), Some("2026-12-19T10:00:00.000Z"));

        let obs = spool.list_observations_after(0, Some("win-1")).unwrap();
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].source_record_id, "mail-ev-1");
        assert_eq!(obs[0].occurred_at, "2026-12-19T10:00:00.000Z");
        assert_eq!(obs[0].payload_json["tenant_class"], "corporate");
        assert_eq!(obs[0].payload_json["attachment_count"], 2);
    }

    // 2. Agent restart + replay prevention (reopen spool from disk)
    {
        let spool = SqliteSpooler::new(&spool_path, 1000).unwrap();
        let collector = EmailCollector::with_corporate_domains(vec!["acme.com".into()]);
        let (committed_again, _) = collector
            .collect_audit_file_with_spool(audit_str, &spool, "win-1")
            .unwrap();
        assert_eq!(committed_again, 0);

        // Append new event and verify incremental resume
        let ev2 = r#"{"event_id":"mail-ev-2","recipient_domain":"gmail.com","attachment_count":1,"timestamp":"2026-12-19T10:05:00.000Z"}"#;
        fs::write(&audit_path, format!("{ev1}\n{ev2}\n")).unwrap();
        let (committed_new, _) = collector
            .collect_audit_file_with_spool(audit_str, &spool, "win-2")
            .unwrap();
        assert_eq!(committed_new, 1);

        // 3. Recovery: both pending observations remain readable
        let all = spool.list_observations_after(0, None).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].source_record_id, "mail-ev-2");
        assert_eq!(all[1].payload_json["tenant_class"], "personal");
    }

    let _ = fs::remove_file(&spool_path);
    let _ = fs::remove_file(&audit_path);
}

#[test]
fn email_collector_concurrent_collection_no_duplicates() {
    let spool_path = temp_path("email_conc.db");
    let audit_path = temp_path("mail_conc.jsonl");
    let ev = r#"{"event_id":"mail-conc-1","recipient_domain":"acme.com","attachment_count":1,"timestamp":"2026-12-19T11:00:00.000Z"}"#;
    fs::write(&audit_path, format!("{ev}\n")).unwrap();

    let spool = Arc::new(SqliteSpooler::new(&spool_path, 1000).unwrap());
    let audit_str = audit_path.to_str().unwrap().to_string();

    let handles: Vec<_> = (0..2)
        .map(|_| {
            let s = Arc::clone(&spool);
            let p = audit_str.clone();
            thread::spawn(move || {
                let c = EmailCollector::with_corporate_domains(vec!["acme.com".into()]);
                c.collect_audit_file_with_spool(&p, &s, "win-conc").unwrap()
            })
        })
        .collect();
    let total_committed: usize = handles.into_iter().map(|h| h.join().unwrap().0).sum();
    assert_eq!(total_committed, 1);
    assert_eq!(spool.list_observations_after(0, None).unwrap().len(), 1);

    let _ = fs::remove_file(&spool_path);
    let _ = fs::remove_file(&audit_path);
}

#[test]
fn browser_history_collector_spool_atomic_restart_and_integrity() {
    let spool_path = temp_path("bh_spool.db");
    let hist_dir = temp_path("Users").join("alice").join("AppData").join("Local");
    fs::create_dir_all(&hist_dir).unwrap();
    let hist_path = hist_dir.join("History");

    let chrome_offset_us: i64 = 11_644_473_600 * 1_000_000;
    let now_us = chrono::Utc::now().timestamp_micros();
    let visit_ts = now_us + chrome_offset_us - 60_000_000;
    create_chrome_history_db(&hist_path, &[("https://drive.google.com/file/123", visit_ts)]);

    // 1. Atomic transaction + data integrity
    {
        let spool = SqliteSpooler::new(&spool_path, 1000).unwrap();
        let (committed, max_ts) = BrowserHistoryCollector::collect_profile_db_with_spool(
            "chromium",
            &hist_path,
            &spool,
            "win-bh-1",
        )
        .unwrap();
        assert_eq!(committed, 1);
        assert_eq!(max_ts, Some(visit_ts));

        let obs = spool.list_observations_after(0, Some("win-bh-1")).unwrap();
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].payload_json["destination_domain"], "drive.google.com");
        let expected_owner = hist_path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .skip_while(|p| !p.eq_ignore_ascii_case("Users"))
            .nth(1)
            .unwrap();
        assert_eq!(obs[0].payload_json["user_name"], expected_owner);
        assert!(obs[0]
            .source_record_id
            .starts_with(&format!("visit:chromium:{expected_owner}:")));
    }

    // 2. Restart + replay prevention
    {
        let spool = SqliteSpooler::new(&spool_path, 1000).unwrap();
        let (committed_again, _) = BrowserHistoryCollector::collect_profile_db_with_spool(
            "chromium",
            &hist_path,
            &spool,
            "win-bh-1",
        )
        .unwrap();
        assert_eq!(committed_again, 0);
        assert_eq!(spool.list_observations_after(0, None).unwrap().len(), 1);
    }

    let _ = fs::remove_file(&spool_path);
    let _ = fs::remove_dir_all(hist_path.ancestors().nth(4).unwrap());
}
