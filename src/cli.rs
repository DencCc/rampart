//! CLI argüman şeması.
//!
//! shield-cli üç modda çalışır:
//!   1. `shield-cli build --target <path> --level <1-3>`  -> Doğrudan CLI kullanımı
//!   2. `shield-cli mcp`                                   -> stdio üzerinden MCP sunucusu
//!   3. `shield-cli init-skill`                             -> SKILL.md / .mcp.json üretimi

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "shield-cli",
    version,
    about = "AI-dirençli kod koruma, şifreleme ve tersine mühendislik önleme aracı",
    long_about = None
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Hedef projeyi tarar, dili algılar ve çok katmanlı koruma/derleme hattını çalıştırır.
    Build {
        /// Hedef proje dizini veya dosyası.
        #[arg(long, value_name = "PATH")]
        target: PathBuf,

        /// Koruma seviyesi (1: hafif, 2: orta, 3: agresif - VM/anti-tamper dahil).
        #[arg(long, value_enum, default_value_t = ProtectionLevel::Level1)]
        level: ProtectionLevel,

        /// Üretilecek çıktının yazılacağı dizin. Verilmezse `<target>/shield-out` kullanılır.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },

    /// AI ajanlarının stdio üzerinden konuşacağı MCP sunucusunu başlatır.
    Mcp,

    /// Mevcut proje dizinine Claude Code / Codex uyumlu SKILL.md ve .mcp.json dosyalarını yazar.
    InitSkill {
        /// Dosyaların oluşturulacağı proje dizini (varsayılan: çalışma dizini).
        #[arg(long, value_name = "PATH")]
        path: Option<PathBuf>,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionLevel {
    #[value(name = "1")]
    Level1,
    #[value(name = "2")]
    Level2,
    #[value(name = "3")]
    Level3,
}

impl ProtectionLevel {
    pub fn as_u8(self) -> u8 {
        match self {
            ProtectionLevel::Level1 => 1,
            ProtectionLevel::Level2 => 2,
            ProtectionLevel::Level3 => 3,
        }
    }
}
