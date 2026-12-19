use base64::{engine::general_purpose::URL_SAFE, Engine as _};
use prost::Message;
use serde::{Deserialize, Serialize};

use crate::protocol::proto::WireEnvelopeProto;
use crate::protocol::CONTENT_FORMAT_PROTOBUF;

pub const PROTOCOL_VERSION: &str = "2.0";
pub const SCHEME_AESGCM: &str = "aes-256-gcm";
pub const SCHEME_HPKE: &str = "hpke";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireEnvelope {
    pub protocol_version: String,
    pub scheme: String,
    pub key_id: String,
    pub payload_id: String,
    pub created_at: String,
    pub nonce: String,
    pub ciphertext: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encapped_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<String>,
}

impl WireEnvelope {
    pub fn new_aesgcm(
        payload_id: String,
        key_id: String,
        nonce_b64: String,
        ciphertext_b64: String,
        created_at: String,
    ) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION.to_string(),
            scheme: SCHEME_AESGCM.to_string(),
            key_id,
            payload_id,
            created_at,
            nonce: nonce_b64,
            ciphertext: ciphertext_b64,
            encapped_key: None,
            compression: None,
        }
    }

    pub fn new_hpke(
        payload_id: String,
        key_id: String,
        encapped_key_b64: String,
        nonce_b64: String,
        ciphertext_b64: String,
        created_at: String,
    ) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION.to_string(),
            scheme: SCHEME_HPKE.to_string(),
            key_id,
            payload_id,
            created_at,
            nonce: nonce_b64,
            ciphertext: ciphertext_b64,
            encapped_key: Some(encapped_key_b64),
            compression: None,
        }
    }

    pub fn with_compression(mut self, algo: impl Into<String>) -> Self {
        self.compression = Some(algo.into());
        self
    }

    pub fn to_proto(&self, content_format: &str) -> Result<WireEnvelopeProto, String> {
        let nonce = URL_SAFE
            .decode(self.nonce.trim())
            .map_err(|e| format!("Invalid nonce base64: {e}"))?;
        let ciphertext = URL_SAFE
            .decode(self.ciphertext.trim())
            .map_err(|e| format!("Invalid ciphertext base64: {e}"))?;
        let encapped_key = match &self.encapped_key {
            Some(ek) if !ek.is_empty() => URL_SAFE
                .decode(ek.trim())
                .map_err(|e| format!("Invalid encapped_key base64: {e}"))?,
            _ => Vec::new(),
        };
        Ok(WireEnvelopeProto {
            protocol_version: self.protocol_version.clone(),
            scheme: self.scheme.clone(),
            key_id: self.key_id.clone(),
            payload_id: self.payload_id.clone(),
            created_at: self.created_at.clone(),
            nonce,
            ciphertext,
            encapped_key,
            compression: self.compression.clone().unwrap_or_default(),
            content_format: content_format.to_string(),
        })
    }

    pub fn to_protobuf_bytes(&self, content_format: &str) -> Result<Vec<u8>, String> {
        Ok(self.to_proto(content_format)?.encode_to_vec())
    }

    pub fn from_proto(proto: &WireEnvelopeProto) -> Result<(Self, String), String> {
        let encapped_key =
            (!proto.encapped_key.is_empty()).then(|| URL_SAFE.encode(&proto.encapped_key));
        let compression = (!proto.compression.is_empty()).then(|| proto.compression.clone());
        let env = Self {
            protocol_version: proto.protocol_version.clone(),
            scheme: proto.scheme.clone(),
            key_id: proto.key_id.clone(),
            payload_id: proto.payload_id.clone(),
            created_at: proto.created_at.clone(),
            nonce: URL_SAFE.encode(&proto.nonce),
            ciphertext: URL_SAFE.encode(&proto.ciphertext),
            encapped_key,
            compression,
        };
        let fmt = if proto.content_format.is_empty() {
            CONTENT_FORMAT_PROTOBUF.to_string()
        } else {
            proto.content_format.clone()
        };
        Ok((env, fmt))
    }

    pub fn from_protobuf_bytes(bytes: &[u8]) -> Result<(Self, String), String> {
        let proto = WireEnvelopeProto::decode(bytes)
            .map_err(|e| format!("Failed decoding WireEnvelopeProto: {e}"))?;
        Self::from_proto(&proto)
    }
}

impl WireEnvelopeProto {
    pub fn new_aesgcm_raw(
        payload_id: String,
        key_id: String,
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
        created_at: String,
        compression: String,
        content_format: String,
    ) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION.to_string(),
            scheme: SCHEME_AESGCM.to_string(),
            key_id,
            payload_id,
            created_at,
            nonce,
            ciphertext,
            encapped_key: Vec::new(),
            compression,
            content_format,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_hpke_raw(
        payload_id: String,
        key_id: String,
        encapped_key: Vec<u8>,
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
        created_at: String,
        compression: String,
        content_format: String,
    ) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION.to_string(),
            scheme: SCHEME_HPKE.to_string(),
            key_id,
            payload_id,
            created_at,
            nonce,
            ciphertext,
            encapped_key,
            compression,
            content_format,
        }
    }
}
