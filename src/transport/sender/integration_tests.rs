//! The sender against a mock server: what happens to stored batches for each server answer,
//! re-enrollment after an expired token, task results across a restart, and a burst of events.
use super::*;
use std::collections::HashMap as Map;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex as StdMutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// One HTTP answer: status, extra headers, body.
type Answer = (u16, Vec<(&'static str, String)>, String);

/// Serves each request with `answer(path, request text)`. Reads the whole request first, so
/// the agent never sees a connection closed while it is still sending.
async fn spawn_server(
    answer: impl Fn(&str, &str) -> Answer + Send + Sync + 'static,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = hits.clone();
    let answer = Arc::new(answer);
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 16384];
                let head_end = loop {
                    let Ok(n) = sock.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let length = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                while buf.len() < head_end + length {
                    let Ok(n) = sock.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                let (status, headers, body) = answer(&path, &head);
                let mut resp = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in headers {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str("\r\n");
                resp.push_str(&body);
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (url, hits, handle)
}

fn ack(batch_id: &str, events: usize) -> Answer {
    (
        202,
        vec![],
        serde_json::json!({
            "ok": true, "batch_id": batch_id, "status": "durably_accepted",
            "accepted_events": events, "duplicate": false,
        })
        .to_string(),
    )
}

/// Stored batches by id with their event count, in sending order.
fn stored_batches(spooler: &SqliteSpooler) -> Vec<(String, usize)> {
    spooler
        .peek_batch(10_000)
        .unwrap()
        .into_iter()
        .map(|r| (r.payload_id, r.expected_event_count))
        .collect()
}

fn event(i: usize) -> CollectorResult {
    CollectorResult::success(
        "dns-monitor",
        "2026-12-05T10:00:00.000Z",
        serde_json::json!({"events": [{"event_time": "2026-12-05T10:00:00.000Z", "query_name": format!("host{i}.example")}]}),
        QualityFlags::default(),
    )
}

struct Fixture {
    dir: std::path::PathBuf,
    cfg: AgentConfig,
    spooler: SqliteSpooler,
    cache: AsyncMutex<TelemetryStateCache>,
}

impl Fixture {
    fn new(events: usize) -> Self {
        let dir = std::env::temp_dir().join(format!("insiedr-sender-it-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = AgentConfig::test_default();
        cfg.use_batch_ingest = true;
        cfg.serialization_format = SerializationFormat::Json;
        cfg.batch_max_events = 200;
        let spooler = SqliteSpooler::new(&dir.join("spool.db"), 100_000).unwrap();
        if events > 0 {
            freeze_event_batches(&cfg, &spooler, "alice", (0..events).map(event).collect())
                .unwrap();
        }
        Self {
            dir,
            cfg,
            spooler,
            cache: AsyncMutex::new(TelemetryStateCache::new(300)),
        }
    }

    async fn drain(&self, url: &str, runtime: &mut SenderRuntimeState) -> DrainStepOutcome {
        let transport = InsiTransportClient::new(url);
        drain_spool_slice(
            &self.cfg,
            &self.spooler,
            &transport,
            &self.cache,
            runtime,
            None,
        )
        .await
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn answer_by_id(batches: &[(String, usize)], head: &str) -> Answer {
    match batches.iter().find(|(id, _)| head.contains(id.as_str())) {
        Some((id, n)) => ack(id, *n),
        None => (400, vec![], r#"{"error":"unknown batch"}"#.into()),
    }
}

/// The server answers 503 with Retry-After when it cannot decrypt a batch (wrong or rotated key).
/// The agent must keep the batch, wait as told, and send it again once the server can read it.
#[tokio::test]
async fn undecryptable_batch_is_kept_and_retried_after_the_server_delay() {
    let fx = Fixture::new(1);
    let batches = stored_batches(&fx.spooler);
    let (url, hits, handle) = spawn_server(|_, _| {
        (
            503,
            vec![("Retry-After", "60".into())],
            r#"{"detail":"cannot decrypt this batch"}"#.into(),
        )
    })
    .await;
    let mut runtime = SenderRuntimeState::new();
    let outcome = fx.drain(&url, &mut runtime).await;
    assert_eq!(
        outcome,
        DrainStepOutcome::Throttled {
            retry_after_ms: 60_000
        }
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(fx.spooler.queue_depth(), 1, "the batch must stay stored");
    assert_eq!(fx.spooler.health_metrics().quarantined_count, 0);
    let wait = runtime.throttled_until.expect("delay recorded") - TokioInstant::now();
    assert!(
        wait > Duration::from_secs(55),
        "waits as the server asked: {wait:?}"
    );
    handle.abort();

    let known = batches.clone();
    let (url, _, handle) = spawn_server(move |_, head| answer_by_id(&known, head)).await;
    let outcome = fx.drain(&url, &mut runtime).await;
    assert_eq!(
        outcome,
        DrainStepOutcome::SentBatch {
            batch_id: batches[0].0.clone(),
            events: 1
        }
    );
    assert_eq!(fx.spooler.queue_depth(), 0);
    assert!(runtime.throttled_until.is_none());
    handle.abort();
}

/// A batch the server refuses for good (422) is set aside so it cannot block the ones behind it.
#[tokio::test]
async fn refused_batch_is_set_aside_and_the_next_one_still_arrives() {
    let fx = Fixture::new(0);
    for i in 0..2 {
        freeze_event_batches(&fx.cfg, &fx.spooler, "alice", vec![event(i)]).unwrap();
    }
    let batches = stored_batches(&fx.spooler);
    assert_eq!(batches.len(), 2);
    let refused = batches[0].0.clone();
    let known = batches.clone();
    let received = Arc::new(StdMutex::new(Vec::new()));
    let log = received.clone();
    let (url, _, handle) = spawn_server(move |_, head| {
        if head.contains(refused.as_str()) {
            return (
                422,
                vec![],
                r#"{"detail":"all events outside the replay window"}"#.into(),
            );
        }
        let answer = answer_by_id(&known, head);
        log.lock().unwrap().push(answer.2.clone());
        answer
    })
    .await;
    let mut runtime = SenderRuntimeState::new();
    let outcome = fx.drain(&url, &mut runtime).await;
    assert_eq!(
        outcome,
        DrainStepOutcome::SentBatch {
            batch_id: batches[1].0.clone(),
            events: 1
        }
    );
    assert_eq!(fx.spooler.queue_depth(), 0);
    assert_eq!(fx.spooler.health_metrics().quarantined_count, 1);
    assert_eq!(received.lock().unwrap().len(), 1);
    handle.abort();
}

/// After 401 the agent enrolls again with its enrollment token, stores the new token in the
/// configuration file and keeps the batch for the next attempt.
#[tokio::test]
async fn expired_token_enrolls_again_and_stores_the_new_token() {
    let mut fx = Fixture::new(1);
    let cfg_path = fx.dir.join("agent_config.json");
    std::fs::write(
        &cfg_path,
        r#"{"agent_id":"AGENT-IT","server_url":"http://127.0.0.1"}"#,
    )
    .unwrap();
    fx.cfg.loaded_config_path = Some(cfg_path.clone());
    fx.cfg.enrollment_token = Some("enroll-it".into());
    let registrations = Arc::new(AtomicUsize::new(0));
    let reg = registrations.clone();
    let (url, _, handle) = spawn_server(move |path, head| {
        if path.ends_with("/agent/register") {
            reg.fetch_add(1, Ordering::SeqCst);
            assert!(head.contains("enroll-it"), "enrollment token presented");
            return (
                200,
                vec![],
                r#"{"ok":true,"endpoint_id":"AGENT-IT","agent_token":"fresh-token-it","token_issued":true}"#.into(),
            );
        }
        (401, vec![], r#"{"detail":"token expired"}"#.into())
    })
    .await;
    let mut runtime = SenderRuntimeState::new();
    let outcome = fx.drain(&url, &mut runtime).await;
    assert_eq!(outcome, DrainStepOutcome::AuthExpired);
    assert_eq!(registrations.load(Ordering::SeqCst), 1);
    assert_eq!(
        fx.spooler.queue_depth(),
        1,
        "the batch waits for the new token"
    );
    assert!(!runtime.needs_token_refresh);
    let stored = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(
        stored.contains("fresh-token-it"),
        "new token stored: {stored}"
    );
    assert!(stored.contains("AGENT-IT"), "other settings kept: {stored}");

    // A second 401 right away must not enroll again: the server is not asked in a loop.
    fx.drain(&url, &mut runtime).await;
    assert_eq!(registrations.load(Ordering::SeqCst), 1);
    handle.abort();
}

/// Results of server tasks wait in the spool until delivered, also across a service restart.
#[test]
fn task_results_survive_a_restart() {
    let dir = std::env::temp_dir().join(format!("insiedr-tasks-it-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("spool.db");
    let results: Vec<TaskResultPayload> = ["scan-1", "isolate-2"]
        .map(|id| TaskResultPayload {
            agent_id: "AGENT-IT".into(),
            task_id: id.into(),
            status: "success".into(),
            exit_code: 0,
            message: format!("evidence for {id}"),
            timestamp: "2026-12-05T10:00:00Z".into(),
        })
        .to_vec();
    {
        let spooler = SqliteSpooler::new(&path, 500).unwrap();
        let mut runtime = SenderRuntimeState::new();
        runtime.pending_task_results = results.clone();
        let mut stored = Vec::new();
        store_task_results(&spooler, &runtime, &mut stored);
        assert_eq!(stored, vec!["scan-1".to_string(), "isolate-2".to_string()]);
    }
    // Recent writes may still be in the write-ahead log next to the database.
    for file in [path.clone(), dir.join("spool.db-wal")] {
        let raw = std::fs::read(&file).unwrap_or_default();
        assert!(
            !raw.windows(16).any(|w| w == b"evidence for sca"),
            "stored encrypted in {file:?}"
        );
    }
    {
        let spooler = SqliteSpooler::new(&path, 500).unwrap();
        let loaded = spooler.load_task_results();
        let ids: Vec<&str> = loaded.iter().map(|r| r.task_id.as_str()).collect();
        assert_eq!(ids, ["scan-1", "isolate-2"]);
        assert_eq!(loaded[0].message, "evidence for scan-1");
        // Delivered: the list is cleared and stays cleared after the next restart.
        let mut stored: Vec<String> = loaded.iter().map(|r| r.task_id.clone()).collect();
        store_task_results(&spooler, &SenderRuntimeState::new(), &mut stored);
        assert!(stored.is_empty());
    }
    let spooler = SqliteSpooler::new(&path, 500).unwrap();
    assert!(spooler.load_task_results().is_empty());
    drop(spooler);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A burst of 5,000 events against a server that is overloaded for every third request:
/// every event arrives exactly once, nothing is set aside, and storing and sending stay fast.
#[tokio::test]
async fn burst_of_events_arrives_exactly_once_through_an_overloaded_server() {
    const EVENTS: usize = 5_000;
    let started = std::time::Instant::now();
    let fx = Fixture::new(EVENTS);
    let stored_in = started.elapsed();
    let batches = stored_batches(&fx.spooler);
    assert_eq!(batches.iter().map(|b| b.1).sum::<usize>(), EVENTS);
    assert_eq!(batches.len(), EVENTS / 200, "split at batch_max_events");

    let known = batches.clone();
    let received = Arc::new(StdMutex::new(Map::<String, usize>::new()));
    let log = received.clone();
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    let (url, _, handle) = spawn_server(move |_, head| {
        if count.fetch_add(1, Ordering::SeqCst) % 3 == 2 {
            return (
                503,
                vec![("Retry-After", "1".into())],
                r#"{"detail":"busy"}"#.into(),
            );
        }
        let answer = answer_by_id(&known, head);
        if let Some((id, _)) = known.iter().find(|(id, _)| head.contains(id.as_str())) {
            *log.lock().unwrap().entry(id.clone()).or_default() += 1;
        }
        answer
    })
    .await;
    let mut runtime = SenderRuntimeState::new();
    let send_start = std::time::Instant::now();
    let mut steps = 0;
    while fx.spooler.queue_depth() > 0 && steps < batches.len() * 3 {
        fx.drain(&url, &mut runtime).await;
        steps += 1;
    }
    let sent_in = send_start.elapsed();
    handle.abort();

    assert_eq!(
        fx.spooler.queue_depth(),
        0,
        "all batches delivered within {steps} attempts"
    );
    assert_eq!(fx.spooler.health_metrics().quarantined_count, 0);
    let received = received.lock().unwrap();
    assert_eq!(received.len(), batches.len());
    assert!(
        received.values().all(|&n| n == 1),
        "no batch delivered twice"
    );
    println!(
        "::notice title=Sender burst::{EVENTS} events in {} batches: stored in {stored_in:?}, sent in {sent_in:?} with {} requests",
        batches.len(),
        requests.load(Ordering::SeqCst)
    );
    assert!(
        stored_in < Duration::from_secs(30),
        "storing took {stored_in:?}"
    );
    assert!(
        sent_in < Duration::from_secs(30),
        "sending took {sent_in:?}"
    );
}
