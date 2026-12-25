//! shield-cli — AI-dirençli kod koruma, şifreleme ve tersine mühendislik
//! önleme aracı. Tek binary; hem doğrudan CLI hem de MCP (stdio) sunucusu
//! olarak çalışır.
//!
//! Adım 1: proje iskeleti + temel MCP sunucu döngüsü.
//! `build` ve `init-skill` komutları burada stub olarak durur; gerçek
//! mantıkları sırasıyla Adım 3 ve Adım 4'te eklenecek.

mod analysis;
mod cli;
mod markers;
mod mcp;
mod pipeline;
mod skill;

use clap::Parser;
use cli::{Cli, Command};

fn main() -> anyhow::Result<()> {
    // stdout'u JSON-RPC mesajları için temiz tutmak amacıyla tüm loglar stderr'e gider.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    // Tek runtime: `mcp` modu kalıcı bir stdio döngüsü olduğu için
    // multi-thread runtime'ı burada elle kuruyoruz.
    let runtime = tokio::runtime::Runtime::new()?;

    runtime.block_on(async move {
        match cli.command {
            Command::Mcp => mcp::server::run().await,
            Command::Build { target, level, out } => run_build(&target, level.as_u8(), out.as_deref()),
            Command::InitSkill { path } => run_init_skill(path.as_deref()),
        }
    })
}

fn run_build(target: &std::path::Path, level: u8, out: Option<&std::path::Path>) -> anyhow::Result<()> {
    let report = pipeline::orchestrator::run(target, level, out)?;
    let json = serde_json::to_string_pretty(&report)?;
    println!("{json}");
    Ok(())
}

fn run_init_skill(path: Option<&std::path::Path>) -> anyhow::Result<()> {
    let dir = path.unwrap_or_else(|| std::path::Path::new("."));
    let (skill_path, mcp_path) = skill::write_skill_files(dir)?;
    println!("Yazıldı: {}", skill_path.display());
    println!("Yazıldı: {}", mcp_path.display());
    Ok(())
}
