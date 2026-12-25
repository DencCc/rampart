//! Minimal JSON-RPC 2.0 / Model Context Protocol (stdio taşıması) tip tanımları.
//!
//! Harici bir MCP SDK'sına (ör. `rmcp`) bağımlı olmak yerine, stdio taşımasının
//! kendisi basit olduğu için (satır satır JSON-RPC mesajları, newline-delimited)
//! protokolü burada elle, bağımlılık yüzeyini küçük tutacak şekilde uyguluyoruz.
//! İleride resmi bir Rust SDK'sı stabilize olursa bu modül onunla değiştirilebilir.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const JSONRPC_VERSION: &str = "2.0";
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// İstemciden (AI ajanından) gelen bir JSON-RPC isteği veya bildirimi.
#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    #[allow(dead_code)]
    pub jsonrpc: Option<String>,
    /// `id` yoksa bu bir "notification"dır; yanıt beklenmez.
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// Sunucudan dönen başarılı yanıt.
#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

// Standart JSON-RPC hata kodları.
pub const ERR_PARSE: i64 = -32700;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INVALID_PARAMS: i64 = -32602;
pub const ERR_INTERNAL: i64 = -32603;

/// `tools/list` yanıtındaki tek bir araç tanımı.
#[derive(Debug, Serialize, Clone)]
pub struct ToolDefinition {
    pub name: &'static str,
    pub description: &'static str,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

/// `tools/call` içeriği: metin bloğu dönüşü (MCP içerik tiplerinin en yaygını).
#[derive(Debug, Serialize)]
pub struct ToolTextContent {
    #[serde(rename = "type")]
    pub kind: &'static str, // "text"
    pub text: String,
}

impl ToolTextContent {
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            kind: "text",
            text: text.into(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ToolCallResult {
    pub content: Vec<ToolTextContent>,
    #[serde(rename = "isError")]
    pub is_error: bool,
}

impl ToolCallResult {
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            content: vec![ToolTextContent::new(text)],
            is_error: false,
        }
    }

    pub fn error(text: impl Into<String>) -> Self {
        Self {
            content: vec![ToolTextContent::new(text)],
            is_error: true,
        }
    }
}
