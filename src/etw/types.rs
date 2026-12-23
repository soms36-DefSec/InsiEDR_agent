use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwProcessStart {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_name: String,
    pub command_line: String,
    pub user_sid: Option<String>,
    pub session_id: Option<u32>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwProcessStop {
    pub pid: u32,
    pub exit_code: u32,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwImageLoad {
    pub pid: u32,
    pub file_name: String,
    pub image_base: u64,
    pub image_size: u64,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwDnsQuery {
    pub pid: u32,
    pub query_name: String,
    pub query_type: u32,
    pub query_results: String,
    pub status: u32,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EtwFileOp {
    Create,
    Read,
    Write,
    Rename,
    Delete,
    Close,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwFileIo {
    pub pid: u32,
    pub op: EtwFileOp,
    pub file_path: String,
    pub file_key: u64,
    pub file_object: u64,
    pub io_size: u64,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwLsassOpenProcess {
    pub source_pid: u32,
    pub target_pid: u32,
    pub desired_access: u32,
    pub return_code: u32,
    pub source_process: String,
    pub user_sid: Option<String>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwNetworkEvent {
    pub pid: u32,
    pub protocol: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub remote_port: u16,
    #[serde(rename = "net_event_type")]
    pub event_type: String,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event_type")]
pub enum EtwEvent {
    ProcessStart(EtwProcessStart),
    ProcessStop(EtwProcessStop),
    ImageLoad(EtwImageLoad),
    DnsQuery(EtwDnsQuery),
    FileIo(EtwFileIo),
    LsassOpenProcess(EtwLsassOpenProcess),
    NetworkEvent(EtwNetworkEvent),
}
