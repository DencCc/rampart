//! Temel MCP sunucu döngüsü: stdin'den satır satır JSON-RPC mesajı okur,
//! stdout'a JSON-RPC yanıtı yazar. stdout SADECE protokol mesajları içindir;
//! tüm teşhis/log çıktısı `tracing` ile stderr'e gider.

use crate::mcp::protocol::*;
use crate::mcp::tools;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const SERVER_NAME: &str = "shield-cli";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

pub async fn run() -> anyhow::Result<()> {
    tracing::info!("shield-cli MCP sunucusu stdio üzerinde başlatılıyor");

    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin).lines();

    while let Some(line) = reader.next_line().await? {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<JsonRpcRequest>(line) {
            Ok(req) => handle_request(req).await,
            Err(e) => {
                tracing::warn!("JSON ayrıştırma hatası: {e}");
                Some(JsonRpcResponse::err(
                    Value::Null,
                    ERR_PARSE,
                    format!("JSON ayrıştırma hatası: {e}"),
                ))
            }
        };

        if let Some(resp) = response {
            let serialized = serde_json::to_string(&resp)?;
            stdout.write_all(serialized.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }

    tracing::info!("stdin kapandı, shield-cli MCP sunucusu kapanıyor");
    Ok(())
}

/// Tek bir JSON-RPC isteğini işler. `id` yoksa (notification) `None` döner,
/// hiçbir yanıt gönderilmez.
async fn handle_request(req: JsonRpcRequest) -> Option<JsonRpcResponse> {
    let id = req.id.clone();

    let result: Result<Value, (i64, String)> = match req.method.as_str() {
        "initialize" => Ok(handle_initialize()),

        // Bildirimler: yanıt gerekmez, sadece kabul et.
        "notifications/initialized" | "initialized" => return None,
        "shutdown" => Ok(Value::Null),
        "notifications/cancelled" => return None,

        "tools/list" => Ok(handle_tools_list()),
        "tools/call" => handle_tools_call(&req.params).await,

        // Henüz desteklenmeyen diğer MCP yüzeyleri (resources, prompts, ...).
        "resources/list" => Ok(json!({ "resources": [] })),
        "prompts/list" => Ok(json!({ "prompts": [] })),

        other => Err((ERR_METHOD_NOT_FOUND, format!("Bilinmeyen metod: '{other}'"))),
    };

    // Bu bir notification ise (id yok) yine de yanıt üretmiyoruz.
    let id = id?;

    Some(match result {
        Ok(value) => JsonRpcResponse::ok(id, value),
        Err((code, message)) => JsonRpcResponse::err(id, code, message),
    })
}

fn handle_initialize() -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "serverInfo": {
            "name": SERVER_NAME,
            "version": SERVER_VERSION,
        },
        "capabilities": {
            "tools": {}
        }
    })
}

fn handle_tools_list() -> Value {
    let tools = tools::all_tool_definitions();
    json!({ "tools": tools })
}

async fn handle_tools_call(params: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| (ERR_INVALID_PARAMS, "params.name zorunludur".to_string()))?;

    let empty_args = json!({});
    let arguments = params.get("arguments").unwrap_or(&empty_args);

    let result = tools::dispatch(name, arguments).await;
    serde_json::to_value(result).map_err(|e| (ERR_INTERNAL, e.to_string()))
}
