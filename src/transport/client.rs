use crate::protocol::heartbeat::{
    BatchControlDirective, HeartbeatRequest, HeartbeatResponse, TaskResultPayload,
};
use crate::protocol::payload::compress_zstd;
use crate::protocol::{
    HEADER_AGENT_ID, HEADER_AUTHORIZATION, HEADER_ENROLLMENT_TOKEN, HEADER_PAYLOAD_ID,
};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};
use reqwest::Client;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

#[derive(Debug)]
pub enum TransportError {
    HttpError(reqwest::Error),
    ServerRejected(u16, String),
    SerializationError(String),
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HttpError(e) => write!(f, "HTTP transport error: {}", e),
            Self::ServerRejected(code, msg) => write!(f, "Server rejected request ({code}): {msg}"),
            Self::SerializationError(e) => write!(f, "JSON serialization error: {e}"),
        }
    }
}

impl std::error::Error for TransportError {}

#[derive(Clone)]
pub struct InsiTransportClient {
    client: Client,
    server_base_url: String,
    agent_token: Arc<RwLock<Option<String>>>,
    http_attempts: Arc<AtomicUsize>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct BatchAck {
    #[serde(default)]
    pub ok: bool,
    pub batch_id: String,
    pub status: String,
    pub accepted_events: usize,
    #[serde(default)]
    pub duplicate: bool,
    #[serde(default)]
    pub retry_after_ms: u64,
    #[serde(default)]
    pub control: Option<BatchControlDirective>,
}

#[derive(Debug, Clone)]
pub enum BatchUploadOutcome {
    Accepted(BatchAck),
    Throttled { retry_after_ms: u64, reason: String },
    AuthExpired { status: u16, reason: String },
    PermanentRejected { status: u16, reason: String },
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct RegisterResponse {
    pub ok: bool,
    pub endpoint_id: String,
    pub agent_token: Option<String>,
    #[serde(default)]
    pub token_issued: bool,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct ThrottleHint {
    #[serde(default = "default_pressure_state")]
    pub pressure_state: String,
    #[serde(default = "default_true")]
    pub allow_background_replay: bool,
}

fn default_pressure_state() -> String {
    "normal".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct AgentPolicySnapshot {
    #[serde(default = "default_hb_secs")]
    pub heartbeat_interval_seconds: u64,
    pub throttle_hint: Option<ThrottleHint>,
    #[serde(default)]
    pub policy_matrix: Option<serde_json::Value>,
    #[serde(default)]
    pub signature_hmac: Option<String>,
}

fn default_hb_secs() -> u64 {
    30
}

#[derive(serde::Deserialize)]
struct TelemetryAcknowledgement {
    ok: bool,
    payload_id: String,
    status: String,
}

impl InsiTransportClient {
    pub fn new(server_base_url: &str) -> Self {
        let base = server_base_url.trim_end_matches('/').to_string();
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(5))
            .pool_max_idle_per_host(5);
        if base.starts_with("http://127.0.0.1")
            || base.starts_with("http://localhost")
            || base.starts_with("http://[::1]")
        {
            builder = builder.no_proxy();
        }
        let client = builder.build().unwrap_or_else(|_| Client::new());

        Self {
            client,
            server_base_url: base,
            agent_token: Arc::new(RwLock::new(None)),
            http_attempts: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn http_request_count(&self) -> usize {
        self.http_attempts.load(Ordering::SeqCst)
    }

    fn record_http_attempt(&self) {
        self.http_attempts.fetch_add(1, Ordering::SeqCst);
    }

    pub fn with_agent_token(self, token: Option<String>) -> Self {
        if let Ok(mut guard) = self.agent_token.write() {
            *guard = token;
        }
        self
    }

    pub fn set_agent_token(&self, token: Option<String>) {
        if let Ok(mut guard) = self.agent_token.write() {
            *guard = token;
        }
    }

    fn attach_bearer_if_configured(&self, headers: &mut HeaderMap) {
        if headers.contains_key(HEADER_AUTHORIZATION) {
            return;
        }
        if let Ok(guard) = self.agent_token.read() {
            if let Some(ref tok) = *guard {
                if let Ok(val) = HeaderValue::from_str(&format!("Bearer {tok}")) {
                    headers.insert(HEADER_AUTHORIZATION, val);
                }
            }
        }
    }

    /// Transmits an encrypted telemetry envelope to `POST /api/logs`.
    /// Only the explicit durable acceptance contract can release queued data.
    pub async fn send_telemetry(
        &self,
        envelope_json: &str,
        custom_headers: &HashMap<String, String>,
    ) -> Result<bool, TransportError> {
        let url = format!("{}/api/logs", self.server_base_url);

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        for (k, v) in custom_headers {
            let name = HeaderName::from_str(k).map_err(|_| {
                TransportError::SerializationError(format!("Invalid telemetry header name: {k}"))
            })?;
            let val = HeaderValue::from_str(v).map_err(|_| {
                TransportError::SerializationError(format!("Invalid telemetry header value: {k}"))
            })?;
            headers.insert(name, val);
        }
        self.attach_bearer_if_configured(&mut headers);
        let payload_id = headers
            .get(HEADER_PAYLOAD_ID)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                TransportError::SerializationError("Missing telemetry payload ID header".into())
            })?
            .to_owned();

        self.record_http_attempt();
        let resp = self
            .client
            .post(&url)
            .headers(headers)
            .body(envelope_json.to_string())
            .send()
            .await
            .map_err(TransportError::HttpError)?;

        let status = resp.status();
        let body = resp.text().await.map_err(TransportError::HttpError)?;
        if status != reqwest::StatusCode::ACCEPTED {
            return Err(TransportError::ServerRejected(status.as_u16(), body));
        }
        let acknowledgement: TelemetryAcknowledgement =
            serde_json::from_str(&body).map_err(|_| {
                TransportError::ServerRejected(
                    status.as_u16(),
                    "Invalid telemetry acknowledgement JSON".into(),
                )
            })?;
        if !acknowledgement.ok
            || acknowledgement.status != "accepted"
            || acknowledgement.payload_id != payload_id
        {
            return Err(TransportError::ServerRejected(
                status.as_u16(),
                "Telemetry acknowledgement does not match the submitted payload".into(),
            ));
        }
        Ok(true)
    }

    /// Sends periodic heartbeat to `POST /api/agent/heartbeat`.
    pub async fn send_heartbeat(
        &self,
        req: &HeartbeatRequest,
    ) -> Result<HeartbeatResponse, TransportError> {
        let url = format!("{}/api/agent/heartbeat", self.server_base_url);
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        self.attach_bearer_if_configured(&mut headers);

        self.record_http_attempt();
        let resp = self
            .client
            .post(&url)
            .headers(headers)
            .json(req)
            .send()
            .await
            .map_err(TransportError::HttpError)?;

        if resp.status().is_success() {
            let hb_resp = resp
                .json::<HeartbeatResponse>()
                .await
                .map_err(TransportError::HttpError)?;
            Ok(hb_resp)
        } else {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            Err(TransportError::ServerRejected(status, body))
        }
    }

    /// Sends command execution result back to `POST /api/agent/task_result`.
    pub async fn send_task_result(&self, result: &TaskResultPayload) -> Result<(), TransportError> {
        let url = format!("{}/api/agent/task_result", self.server_base_url);
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        self.attach_bearer_if_configured(&mut headers);

        self.record_http_attempt();
        let resp = self
            .client
            .post(&url)
            .headers(headers)
            .json(result)
            .send()
            .await
            .map_err(TransportError::HttpError)?;

        if resp.status().is_success() {
            Ok(())
        } else {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            Err(TransportError::ServerRejected(status, body))
        }
    }

    /// Uploads a TelemetryBatch or WireEnvelope-wrapped batch to `POST /api/v1/ingest/batch`.
    pub async fn send_batch(
        &self,
        body_json: &str,
        custom_headers: &HashMap<String, String>,
        expected_batch_id: &str,
        expected_event_count: Option<usize>,
        zstd_http_compress: bool,
        zstd_level: i32,
    ) -> Result<BatchUploadOutcome, TransportError> {
        let url = format!("{}/api/v1/ingest/batch", self.server_base_url);
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        for (k, v) in custom_headers {
            let name = HeaderName::from_str(k).map_err(|_| {
                TransportError::SerializationError(format!("Invalid batch header name: {k}"))
            })?;
            let val = HeaderValue::from_str(v).map_err(|_| {
                TransportError::SerializationError(format!("Invalid batch header value: {k}"))
            })?;
            headers.insert(name, val);
        }
        self.attach_bearer_if_configured(&mut headers);

        let wire_bytes = if zstd_http_compress {
            let compressed = compress_zstd(body_json.as_bytes(), zstd_level).map_err(|e| {
                TransportError::SerializationError(format!("zstd compression failed: {e}"))
            })?;
            headers.insert(
                HeaderName::from_static("content-encoding"),
                HeaderValue::from_static("zstd"),
            );
            compressed
        } else {
            body_json.as_bytes().to_vec()
        };

        self.record_http_attempt();
        let resp = self
            .client
            .post(&url)
            .headers(headers)
            .body(wire_bytes)
            .send()
            .await
            .map_err(TransportError::HttpError)?;

        let status = resp.status().as_u16();
        let retry_after_hdr_ms = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|secs| secs.saturating_mul(1000));
        let body = resp.text().await.map_err(TransportError::HttpError)?;

        if status == 202 {
            let ack: BatchAck = serde_json::from_str(&body).map_err(|_| {
                TransportError::ServerRejected(status, "Invalid batch acknowledgment JSON".into())
            })?;
            let count_matches = expected_event_count
                .map(|expected| ack.accepted_events == expected)
                .unwrap_or(true);
            if !ack.ok
                || ack.status != "durably_accepted"
                || ack.batch_id != expected_batch_id
                || !count_matches
            {
                return Err(TransportError::ServerRejected(
                    status,
                    "Batch acknowledgement identity, ok flag, status, or event count mismatch"
                        .into(),
                ));
            }
            return Ok(BatchUploadOutcome::Accepted(ack));
        }

        if status == 429 || status == 503 {
            let body_retry_ms = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("retry_after_ms").and_then(|x| x.as_u64()));
            let retry_after_ms = body_retry_ms
                .or(retry_after_hdr_ms)
                .unwrap_or(if status == 503 { 10_000 } else { 5_000 })
                .clamp(250, 120_000);
            return Ok(BatchUploadOutcome::Throttled {
                retry_after_ms,
                reason: body,
            });
        }

        if status == 401 || status == 403 {
            return Ok(BatchUploadOutcome::AuthExpired {
                status,
                reason: body,
            });
        }

        if status == 400 || status == 409 || status == 413 || status == 415 || status == 422 {
            return Ok(BatchUploadOutcome::PermanentRejected {
                status,
                reason: body,
            });
        }

        Err(TransportError::ServerRejected(status, body))
    }

    /// Enrolls this endpoint via `POST /api/v1/agent/register` and stores the issued token.
    pub async fn register_agent(
        &self,
        endpoint_id: &str,
        hostname: &str,
        agent_epoch: &str,
        enrollment_token: &str,
    ) -> Result<Option<String>, TransportError> {
        let url = format!("{}/api/v1/agent/register", self.server_base_url);
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if !enrollment_token.is_empty() {
            let hdr_name = HeaderName::from_str(HEADER_ENROLLMENT_TOKEN).map_err(|e| {
                TransportError::SerializationError(format!("Invalid enrollment header: {e}"))
            })?;
            let hdr_val = HeaderValue::from_str(enrollment_token).map_err(|e| {
                TransportError::SerializationError(format!("Invalid enrollment token: {e}"))
            })?;
            headers.insert(hdr_name, hdr_val);
        }
        let body = serde_json::json!({
            "endpoint_id": endpoint_id,
            "hostname": hostname,
            "agent_epoch": agent_epoch,
            "agent_version": "2.0.0",
            "os_system": "Windows",
        });
        self.record_http_attempt();
        let resp = self
            .client
            .post(&url)
            .headers(headers)
            .json(&body)
            .send()
            .await
            .map_err(TransportError::HttpError)?;
        let status = resp.status().as_u16();
        let text = resp.text().await.map_err(TransportError::HttpError)?;
        if !(200..300).contains(&status) {
            return Err(TransportError::ServerRejected(status, text));
        }
        let parsed: RegisterResponse = serde_json::from_str(&text)
            .map_err(|e| TransportError::SerializationError(e.to_string()))?;
        if parsed.token_issued {
            if let Some(ref tok) = parsed.agent_token {
                self.set_agent_token(Some(tok.clone()));
            }
        }
        Ok(parsed.agent_token)
    }

    /// Fetches adaptive ingestion & throttling policy from `GET /api/v1/agent/policy`.
    pub async fn fetch_policy(&self, endpoint_id: &str) -> Result<AgentPolicySnapshot, TransportError> {
        let url = format!("{}/api/v1/agent/policy", self.server_base_url);
        let mut headers = HeaderMap::new();
        if let Ok(val) = HeaderValue::from_str(endpoint_id) {
            if let Ok(name) = HeaderName::from_str(HEADER_AGENT_ID) {
                headers.insert(name, val);
            }
        }
        self.attach_bearer_if_configured(&mut headers);
        self.record_http_attempt();
        let resp = self
            .client
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(TransportError::HttpError)?;
        let status = resp.status().as_u16();
        let text = resp.text().await.map_err(TransportError::HttpError)?;
        if !(200..300).contains(&status) {
            return Err(TransportError::ServerRejected(status, text));
        }
        serde_json::from_str(&text).map_err(|e| TransportError::SerializationError(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn submit_to_stub(status: u16, body: &str) -> Result<bool, TransportError> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let response = format!(
            "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len(),
        );
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 1024];
            loop {
                let read = socket.read(&mut buffer).await.unwrap();
                assert_ne!(read, 0, "client closed before submitting the envelope");
                request.extend_from_slice(&buffer[..read]);
                if let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&request[..end])
                        .unwrap()
                        .to_ascii_lowercase();
                    let content_length = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .unwrap()
                        .trim()
                        .parse::<usize>()
                        .unwrap();
                    if request.len() >= end + 4 + content_length {
                        assert!(headers.starts_with("post /api/logs http/1.1"));
                        assert!(headers.contains("x-payload-id: test-payload"));
                        assert_eq!(&request[end + 4..], b"{\"payload_id\":\"test-payload\"}");
                        break;
                    }
                }
            }
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let mut client = InsiTransportClient::new(&format!("http://{address}"));
        // These tests use a loopback stub regardless of workstation proxy settings.
        client.client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let headers = HashMap::from([(HEADER_PAYLOAD_ID.to_string(), "test-payload".to_string())]);
        let result = client
            .send_telemetry("{\"payload_id\":\"test-payload\"}", &headers)
            .await;
        server.await.unwrap();
        result
    }

    #[test]
    fn test_client_url_formatting() {
        let client = InsiTransportClient::new("http://localhost:5000/");
        assert_eq!(client.server_base_url, "http://localhost:5000");

        let client2 = InsiTransportClient::new("https://edr.corp.net");
        assert_eq!(client2.server_base_url, "https://edr.corp.net");
    }

    #[test]
    fn test_transport_error_display() {
        let err = TransportError::ServerRejected(403, "Forbidden token".into());
        let msg = format!("{err}");
        assert!(msg.contains("403"));
        assert!(msg.contains("Forbidden token"));
    }

    #[tokio::test]
    async fn accepts_only_explicit_durable_acknowledgements() {
        let ack = r#"{"ok":true,"payload_id":"test-payload","status":"accepted"}"#;
        assert!(submit_to_stub(202, ack).await.unwrap());
        // An identical durable duplicate uses the same explicit ACK contract.
        assert!(submit_to_stub(202, ack).await.unwrap());
        for status in [200, 201, 204, 409, 500, 503] {
            assert!(matches!(submit_to_stub(status, ack).await,
                Err(TransportError::ServerRejected(code, _)) if code == status));
        }
    }

    #[tokio::test]
    async fn rejected_or_malformed_ack_cannot_release_pending_events() {
        for ack in [
            "",
            "not json",
            "{}",
            r#"{"ok":true,"payload_id":"different-payload","status":"accepted"}"#,
            r#"{"ok":false,"payload_id":"test-payload","status":"accepted"}"#,
            r#"{"ok":true,"payload_id":"test-payload","status":"queued"}"#,
            r#"{"ok":"true","payload_id":"test-payload","status":"accepted"}"#,
        ] {
            assert!(matches!(
                submit_to_stub(202, ack).await,
                Err(TransportError::ServerRejected(202, _))
            ));
        }
    }

    #[tokio::test]
    async fn missing_identity_is_rejected_before_network_submission() {
        let client = InsiTransportClient::new("http://127.0.0.1:1");
        assert!(matches!(
            client.send_telemetry("{}", &HashMap::new()).await,
            Err(TransportError::SerializationError(_))
        ));
    }

    #[tokio::test]
    async fn send_batch_handles_zstd_ack_429_throttling_and_409_rejection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Request 1: zstd-compressed batch -> 202
            for idx in 0..3 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 2048];
                let header_end = loop {
                    let n = socket.read(&mut buf).await.unwrap();
                    request.extend_from_slice(&buf[..n]);
                    if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                };
                let hdrs = std::str::from_utf8(&request[..header_end])
                    .unwrap()
                    .to_ascii_lowercase();
                let cl = hdrs
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .unwrap()
                    .trim()
                    .parse::<usize>()
                    .unwrap();
                while request.len() < header_end + 4 + cl {
                    let n = socket.read(&mut buf).await.unwrap();
                    request.extend_from_slice(&buf[..n]);
                }
                assert!(hdrs.starts_with("post /api/v1/ingest/batch"));
                assert!(hdrs.contains("authorization: bearer tok-123"));
                if idx == 0 {
                    assert!(hdrs.contains("content-encoding: zstd"));
                    let decompressed =
                        zstd::stream::decode_all(std::io::Cursor::new(&request[header_end + 4..]))
                            .unwrap();
                    assert_eq!(decompressed, b"{\"batch_id\":\"b-1\"}");
                    let body = r#"{"ok":true,"batch_id":"b-1","status":"durably_accepted","accepted_events":1,"duplicate":false}"#;
                    let resp = format!("HTTP/1.1 202 Accepted\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    socket.write_all(resp.as_bytes()).await.unwrap();
                } else if idx == 1 {
                    let body = r#"{"ok":false,"error":"rate_limited","retry_after_ms":2500}"#;
                    let resp = format!("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    socket.write_all(resp.as_bytes()).await.unwrap();
                } else {
                    let body = r#"{"ok":false,"error":"conflict"}"#;
                    let resp = format!("HTTP/1.1 409 Conflict\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    socket.write_all(resp.as_bytes()).await.unwrap();
                }
            }
        });

        let mut client = InsiTransportClient::new(&format!("http://{addr}"))
            .with_agent_token(Some("tok-123".to_string()));
        client.client = Client::builder().no_proxy().timeout(Duration::from_secs(5)).build().unwrap();

        let out1 = client
            .send_batch("{\"batch_id\":\"b-1\"}", &HashMap::new(), "b-1", Some(1), true, 3)
            .await
            .unwrap();
        assert!(matches!(out1, BatchUploadOutcome::Accepted(ack) if ack.batch_id == "b-1" && ack.ok));

        let out2 = client
            .send_batch("{\"batch_id\":\"b-2\"}", &HashMap::new(), "b-2", Some(1), false, 3)
            .await
            .unwrap();
        assert!(matches!(out2, BatchUploadOutcome::Throttled { retry_after_ms: 2500, .. }));

        let out3 = client
            .send_batch("{\"batch_id\":\"b-3\"}", &HashMap::new(), "b-3", Some(1), false, 3)
            .await
            .unwrap();
        assert!(matches!(out3, BatchUploadOutcome::PermanentRejected { status: 409, .. }));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn send_batch_rejects_mismatched_event_count_or_false_ok_ack() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for body in [
                r#"{"ok":false,"batch_id":"b-x","status":"durably_accepted","accepted_events":3,"duplicate":false}"#,
                r#"{"ok":true,"batch_id":"b-x","status":"durably_accepted","accepted_events":2,"duplicate":false}"#,
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await.unwrap();
                let resp = format!(
                    "HTTP/1.1 202 Accepted\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let mut client = InsiTransportClient::new(&format!("http://{addr}"));
        client.client = Client::builder().no_proxy().timeout(Duration::from_secs(5)).build().unwrap();

        assert!(matches!(
            client.send_batch("{}", &HashMap::new(), "b-x", Some(3), false, 3).await,
            Err(TransportError::ServerRejected(202, _))
        ));
        assert!(matches!(
            client.send_batch("{}", &HashMap::new(), "b-x", Some(3), false, 3).await,
            Err(TransportError::ServerRejected(202, _))
        ));
        server.await.unwrap();
    }
}
