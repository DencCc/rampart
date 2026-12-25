//! Hedef proje dizininden dil/çatı algılama.
//!
//! Derin bir build-sistemi analizi değildir: kök dizindeki belirgin işaret
//! dosyalarına (manifest'lere) bakan hızlı bir heuristiktir. `build_hardened`
//! orkestratörü hangi dış araç zincirinin devreye gireceğine bununla karar verir.

use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    Rust,
    CCpp,
    CSharpDotnet,
    UnityCSharp,
    JavaScriptTypeScript,
    Python,
    Unknown,
}

impl Language {
    pub fn as_str(self) -> &'static str {
        match self {
            Language::Rust => "rust",
            Language::CCpp => "c_cpp",
            Language::CSharpDotnet => "csharp_dotnet",
            Language::UnityCSharp => "unity_csharp",
            Language::JavaScriptTypeScript => "javascript_typescript",
            Language::Python => "python",
            Language::Unknown => "unknown",
        }
    }
}

fn top_level_has_extension(dir: &Path, extensions: &[&str]) -> bool {
    let Ok(read) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in read.flatten() {
        let path = entry.path();
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if extensions.iter().any(|e| e.eq_ignore_ascii_case(ext)) {
                return true;
            }
        }
    }
    false
}

/// Hedef dizinin (veya tek dosyanın ebeveyninin) dilini algılar.
/// Birden fazla imza eşleşirse en spesifik olan (ör. Unity, düz C#'tan önce) kazanır.
pub fn detect(target: &Path) -> Language {
    let dir = if target.is_dir() {
        target
    } else {
        target.parent().unwrap_or(target)
    };

    // Unity: Assets/ + ProjectSettings/ birlikte, düz .csproj'dan daha spesifik.
    if dir.join("Assets").is_dir() && dir.join("ProjectSettings").is_dir() {
        return Language::UnityCSharp;
    }

    if dir.join("Cargo.toml").is_file() {
        return Language::Rust;
    }

    if top_level_has_extension(dir, &["csproj", "sln", "fsproj", "vbproj"]) {
        return Language::CSharpDotnet;
    }

    if dir.join("package.json").is_file() {
        return Language::JavaScriptTypeScript;
    }

    if dir.join("pyproject.toml").is_file()
        || dir.join("setup.py").is_file()
        || dir.join("requirements.txt").is_file()
    {
        return Language::Python;
    }

    if dir.join("CMakeLists.txt").is_file() || dir.join("Makefile").is_file() {
        return Language::CCpp;
    }

    if top_level_has_extension(dir, &["c", "cpp", "cc", "cxx"]) {
        return Language::CCpp;
    }
    if top_level_has_extension(dir, &["py", "pyw"]) {
        return Language::Python;
    }
    if top_level_has_extension(dir, &["ts", "tsx", "js", "jsx", "mjs", "cjs"]) {
        return Language::JavaScriptTypeScript;
    }

    Language::Unknown
}
