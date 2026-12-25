//! `init-skill` komutu: mevcut bir proje dizinine Claude Code / Codex CLI'ın
//! otomatik keşfedip kullanabileceği `SKILL.md` ve `.mcp.json` dosyalarını
//! yazar. Saf metin üretimidir — dış süreç çalıştırmaz, kod enjekte etmez.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

const SKILL_MD: &str = r#"---
name: shield-cli
description: Proje derlenmeden önce saldırı yüzeyini taramak (gömülü anahtar/lisans/kripto tespiti), üretilen binary'yi strings/sembol/entropi ile denetlemek veya projeyi koruma katmanlarıyla (strip, dil-özgü sertleştirme) derlemek istendiğinde kullan. "kod koruma", "binary denetimi", "saldırı yüzeyi", "gömülü anahtar var mı", "shield-cli" gibi isteklerde devreye gir.
---

# shield-cli

Tek binary olarak çalışan, AI ajanlarının stdio üzerinden MCP ile çağırabileceği
kod koruma / statik analiz / binary denetim aracı.

## Ne zaman kullanılır

- Bir proje commit/paylaşım/dağıtım öncesinde gözden geçirilirken ("gömülü API
  anahtarı var mı", "lisans kontrolü sızdırıyor mu" gibi sorularda).
- Derlenmiş bir çıktının (exe/dll/so) hâlâ okunabilir kritik metin veya
  temizlenmemiş sembol tablosu taşıyıp taşımadığını doğrularken.
- Bir projeyi sertleştirilmiş şekilde derlemek gerektiğinde (mevcut araçlarla:
  bkz. "Bilinen sınırlamalar").

## Nasıl çağrılır

Bu proje bir MCP sunucusu sağlar: `shield-cli mcp` (stdio taşıması). Dört araç
tanıtır:

| Araç | Girdi | Ne yapar |
|---|---|---|
| `analyze_attack_surface` | `target` (dizin yolu) | Regex tabanlı tarama: API anahtarı, lisans kontrolü, kripto anahtarı, hassas fonksiyon bulguları (JSON) |
| `audit_binary` | `artifact` (dosya yolu) | Entropi (genel+blok), ASCII/UTF-16LE şüpheli string, ELF/PE/Mach-O sembol tablosu; `verdict: pass/warn` |
| `build_hardened` | `target`, `level` (1-3), `out`? | Dili algılar (Rust/C-C++/Python/JS-TS/.NET/Unity), o dil için mevcut araçları (cargo/cmake/nuitka/npx/dotnet/strip) çalıştırır |
| `inject_protection_markers` | `target`, `functions` | *(henüz uygulanmadı — stub yanıt döner)* |

Doğrudan CLI'dan da kullanılabilir:

```
shield-cli build --target <path> --level <1-3>
```

## Önerilen akış

1. Bir proje üzerinde çalışmaya başlamadan/paylaşmadan önce `analyze_attack_surface`
   çağır, bulguları (özellikle `high` severity) kullanıcıya göster.
2. Derleme sonrası üretilen çıktı üzerinde `audit_binary` çağır; `verdict: warn`
   dönerse `warnings[]` listesindeki önerilere göre (ör. strip uygula, çıktıyı
   yeniden derle) düzelt ve tekrar denetle.
3. `build_hardened`'ı çağırırken `steps[].available: false` dönen adımlar için
   kullanıcıya ilgili aracın kurulum talimatını (`steps[].detail` içinde) ilet;
   sahte bir "başarılı" sonuç üretmez, eksik aracı kurup tekrar çağırman gerekir.

## Bilinen sınırlamalar

- `analyze_attack_surface` bir AST analizörü değil, regex tabanlı bir
  heuristiktir: yanlış pozitif/negatif üretebilir, bulguları gözden geçir.
- `build_hardened`, OLLVM/Hikari, IL2CPP/ConfuserEx, Bytenode/QuickJS,
  VMProtect/Themida gibi ağır/lisanslı araçları *kurmaz*; yalnızca zaten
  kuruluysa devreye sokar. Eksikse adım "atlandı" olarak raporlanır.
- `inject_protection_markers` henüz uygulanmadı.
"#;

/// `.mcp.json`'da sunucu komutunun nasıl çözüleceği: çalışan binary'nin tam
/// yolu biliniyorsa onu kullan (en güvenilir), bilinmiyorsa PATH üzerinden
/// `shield-cli` adını varsay.
fn mcp_server_command() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(str::to_string))
        .unwrap_or_else(|| "shield-cli".to_string())
}

fn mcp_json() -> Result<String> {
    let command = mcp_server_command();
    let value = serde_json::json!({
        "mcpServers": {
            "shield-cli": {
                "command": command,
                "args": ["mcp"]
            }
        }
    });
    serde_json::to_string_pretty(&value).context("'.mcp.json' serileştirilemedi")
}

/// Hedef dizine `SKILL.md` ve `.mcp.json` yazar; yazılan iki yolu döner.
/// Dizin yoksa oluşturulur. Mevcut dosyaların üzerine yazılır (bu komutun
/// amacı zaten bu iki dosyayı güncel tutmaktır).
pub fn write_skill_files(dir: &Path) -> Result<(PathBuf, PathBuf)> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("dizin oluşturulamadı: {}", dir.display()))?;

    let skill_path = dir.join("SKILL.md");
    std::fs::write(&skill_path, SKILL_MD)
        .with_context(|| format!("yazılamadı: {}", skill_path.display()))?;

    let mcp_path = dir.join(".mcp.json");
    std::fs::write(&mcp_path, mcp_json()?)
        .with_context(|| format!("yazılamadı: {}", mcp_path.display()))?;

    Ok((skill_path, mcp_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_json_is_valid_json_with_expected_shape() {
        let text = mcp_json().unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(value["mcpServers"]["shield-cli"]["args"]
            .as_array()
            .unwrap()
            .contains(&serde_json::Value::String("mcp".to_string())));
    }

    #[test]
    fn write_skill_files_creates_both_files() {
        let dir = std::env::temp_dir().join(format!("shield-cli-skill-test-{}", std::process::id()));
        let (skill_path, mcp_path) = write_skill_files(&dir).unwrap();
        assert!(skill_path.exists());
        assert!(mcp_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
