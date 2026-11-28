pub mod envelope;
pub mod payload;
pub mod heartbeat;
pub mod proto;

pub const PROTOCOL_VERSION: &str = "2.0";
pub const HEADER_CRYPTO_SCHEME: &str = "X-CRYPTO-SCHEME";
pub const HEADER_PROTOCOL_VERSION: &str = "X-PROTOCOL-VERSION";
pub const HEADER_AGENT_ID: &str = "X-AGENT-ID";
pub const HEADER_PAYLOAD_ID: &str = "X-PAYLOAD-ID";
pub const HEADER_KEY_ID: &str = "X-KEY-ID";
pub const HEADER_ENCAPPED_KEY: &str = "X-ENCAPPED-KEY";
pub const HEADER_PAYLOAD_COMPRESSION: &str = "X-PAYLOAD-COMPRESSION";
pub const HEADER_CONTENT_ENCODING: &str = "Content-Encoding";
pub const HEADER_CONTENT_FORMAT: &str = "X-CONTENT-FORMAT";
pub const HEADER_AUTHORIZATION: &str = "Authorization";
pub const HEADER_ENROLLMENT_TOKEN: &str = "X-Enrollment-Token";

pub const CONTENT_TYPE_PROTOBUF: &str = "application/x-protobuf";
pub const CONTENT_TYPE_JSON: &str = "application/json";
pub const CONTENT_FORMAT_PROTOBUF: &str = "protobuf";
pub const CONTENT_FORMAT_JSON: &str = "json";
