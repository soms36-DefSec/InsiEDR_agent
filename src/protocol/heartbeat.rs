use serde::{Deserialize, Serialize};
use serde_json::Value;

fn default_available() -> String {
    "available".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostMetrics {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f32>,
    #[serde(default = "default_available")]
    pub cpu_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<f32>,
    #[serde(default = "default_available")]
    pub memory_status: String,
    pub spool_queue_depth: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    pub agent_id: String,
    pub hostname: String,
    pub ip_address: String,
    pub agent_version: String,
    pub status: String,
    pub metrics: HostMetrics,
    pub config_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PiggybackedHeartbeat {
    pub hostname: String,
    pub ip_address: String,
    pub agent_version: String,
    pub status: String,
    pub metrics: HostMetrics,
    pub config_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteTask {
    pub task_id: String,
    pub command: String,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BatchControlDirective {
    #[serde(default)]
    pub policy_version: Option<String>,
    #[serde(default)]
    pub pressure_state: Option<String>,
    #[serde(default)]
    pub allow_background_replay: Option<bool>,
    #[serde(default)]
    pub policy_matrix: Option<Value>,
    #[serde(default)]
    pub signature_hmac: Option<String>,
    #[serde(default)]
    pub pending_tasks: Vec<RemoteTask>,
    #[serde(default)]
    pub config_update: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    pub status: String,
    #[serde(default)]
    pub pending_tasks: Vec<RemoteTask>,
    #[serde(default)]
    pub config_update: Option<Value>,
    #[serde(default)]
    pub control: Option<BatchControlDirective>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskResultPayload {
    pub agent_id: String,
    pub task_id: String,
    pub status: String,
    pub exit_code: i32,
    pub message: String,
    pub timestamp: String,
}
