//! MCP araç tanımları ve dispatch (yönlendirme).
//!
//! `analyze_attack_surface` ve `audit_binary` Adım 2 itibarıyla gerçek
//! taramaları çalıştırır (bkz. `crate::analysis`). `inject_protection_markers`
//! ve `build_hardened` henüz stub'tur; mantıkları Adım 3'te eklenecek.
//! Dış arayüz (tool adları ve JSON şemaları) Adım 1'de sabitlendi ve
//! değişmedi — AI ajanları bu sürümden itibaren araçları keşfedip çağırabilir.

use crate::analysis::{attack_surface, binary_audit};
use crate::markers::inject;
use crate::pipeline::orchestrator;
use crate::mcp::protocol::{ToolCallResult, ToolDefinition};
use serde_json::{json, Value};

/// Sunucunun tanıttığı tüm araçların listesi (`tools/list` yanıtı için).
pub fn all_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "analyze_attack_surface",
            description: "Proje dizinini tarar; gömülü API anahtarlarını, lisans doğrulama \
                bloklarını, şifreleme anahtarlarını ve hassas iş mantığı fonksiyonlarını \
                AST/regex ile tespit edip JSON raporu döner.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Taranacak proje dizininin yolu."
                    }
                },
                "required": ["target"]
            }),
        },
        ToolDefinition {
            name: "inject_protection_markers",
            description: "AI ajanının seçtiği kritik fonksiyonlara, hedef dile uygun koruma \
                makroları/etiketleri ve anti-debug/anti-tamper kancaları enjekte eder.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Tek bir kaynak dosyasının yolu (yalnızca .rs için AST tabanlı gerçek enjeksiyon yapılır; başka uzantılarda dosya değiştirilmez, elle ekleme önerisi döner)."
                    },
                    "functions": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "İşaretlenecek fonksiyonların düz adları (ör. [\"check_license\", \"decrypt_payload\"]) — dosya:satır değil."
                    }
                },
                "required": ["target", "functions"]
            }),
        },
        ToolDefinition {
            name: "build_hardened",
            description: "Hedef dili algılar ve çok katmanlı derleme/karartma motorunu \
                (OLLVM/Hikari, IL2CPP/ConfuserEx, javascript-obfuscator, Nuitka vb.) çalıştırır.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Derlenecek proje dizininin yolu."
                    },
                    "level": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 3,
                        "description": "Koruma seviyesi: 1 hafif, 2 orta, 3 agresif."
                    },
                    "out": {
                        "type": "string",
                        "description": "Çıktının yazılacağı dizin (opsiyonel)."
                    }
                },
                "required": ["target", "level"]
            }),
        },
        ToolDefinition {
            name: "audit_binary",
            description: "Üretilen çıktı dosyasını strings, sembol tablosu ve entropi \
                analiziyle tarar; okunabilir kritik metin veya açık fonksiyon ismi kaldıysa \
                uyarı döner.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "artifact": {
                        "type": "string",
                        "description": "Denetlenecek binary/çıktı dosyasının yolu."
                    }
                },
                "required": ["artifact"]
            }),
        },
    ]
}

/// `tools/call` dispatch'i.
pub async fn dispatch(name: &str, arguments: &Value) -> ToolCallResult {
    match name {
        "analyze_attack_surface" => call_analyze_attack_surface(arguments).await,
        "audit_binary" => call_audit_binary(arguments).await,
        "build_hardened" => call_build_hardened(arguments).await,
        "inject_protection_markers" => call_inject_protection_markers(arguments).await,
        other => ToolCallResult::error(format!("Bilinmeyen araç: '{other}'")),
    }
}

fn required_str<'a>(arguments: &'a Value, field: &str) -> Result<&'a str, ToolCallResult> {
    arguments
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ToolCallResult::error(format!("'{field}' alanı zorunludur ve boş olamaz.")))
}

async fn call_analyze_attack_surface(arguments: &Value) -> ToolCallResult {
    let target = match required_str(arguments, "target") {
        Ok(t) => t.to_string(),
        Err(e) => return e,
    };

    let outcome = tokio::task::spawn_blocking(move || attack_surface::scan_path_str(&target)).await;

    match outcome {
        Ok(Ok(report)) => to_json_result(&report),
        Ok(Err(e)) => ToolCallResult::error(format!("analyze_attack_surface başarısız: {e:#}")),
        Err(join_err) => ToolCallResult::error(format!("iç görev hatası: {join_err}")),
    }
}

async fn call_audit_binary(arguments: &Value) -> ToolCallResult {
    let artifact = match required_str(arguments, "artifact") {
        Ok(t) => t.to_string(),
        Err(e) => return e,
    };

    let outcome = tokio::task::spawn_blocking(move || binary_audit::audit_path_str(&artifact)).await;

    match outcome {
        Ok(Ok(report)) => to_json_result(&report),
        Ok(Err(e)) => ToolCallResult::error(format!("audit_binary başarısız: {e:#}")),
        Err(join_err) => ToolCallResult::error(format!("iç görev hatası: {join_err}")),
    }
}

async fn call_build_hardened(arguments: &Value) -> ToolCallResult {
    let target = match required_str(arguments, "target") {
        Ok(t) => t.to_string(),
        Err(e) => return e,
    };
    let level = arguments.get("level").and_then(Value::as_u64).unwrap_or(1).clamp(1, 3) as u8;
    let out = arguments.get("out").and_then(Value::as_str).map(|s| s.to_string());

    let outcome = tokio::task::spawn_blocking(move || {
        orchestrator::run_path_str(&target, level, out.as_deref())
    })
    .await;

    match outcome {
        Ok(Ok(report)) => to_json_result(&report),
        Ok(Err(e)) => ToolCallResult::error(format!("build_hardened başarısız: {e:#}")),
        Err(join_err) => ToolCallResult::error(format!("iç görev hatası: {join_err}")),
    }
}

async fn call_inject_protection_markers(arguments: &Value) -> ToolCallResult {
    let target = match required_str(arguments, "target") {
        Ok(t) => t.to_string(),
        Err(e) => return e,
    };
    let functions: Vec<String> = match arguments.get("functions").and_then(Value::as_array) {
        Some(arr) => arr.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        None => return ToolCallResult::error("'functions' alanı zorunludur ve bir dizi olmalıdır.".to_string()),
    };
    if functions.is_empty() {
        return ToolCallResult::error("'functions' boş olamaz.".to_string());
    }

    let outcome = tokio::task::spawn_blocking(move || inject::inject_path_str(&target, &functions)).await;

    match outcome {
        Ok(Ok(report)) => to_json_result(&report),
        Ok(Err(e)) => ToolCallResult::error(format!("inject_protection_markers başarısız: {e:#}")),
        Err(join_err) => ToolCallResult::error(format!("iç görev hatası: {join_err}")),
    }
}

fn to_json_result<T: serde::Serialize>(value: &T) -> ToolCallResult {
    match serde_json::to_string_pretty(value) {
        Ok(text) => ToolCallResult::text(text),
        Err(e) => ToolCallResult::error(format!("sonuç serileştirilemedi: {e}")),
    }
}
