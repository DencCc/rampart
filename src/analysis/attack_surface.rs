//! `analyze_attack_surface` aracının gerçek tarama mantığı.
//!
//! Hedef dizini gezer, metin tabanlı kaynak/konfigürasyon dosyalarını okur ve
//! düzenli ifadelerle (regex) dört kategoride olası hassas nokta arar:
//! API anahtarları, lisans doğrulama blokları, şifreleme anahtarları ve
//! hassas iş mantığı fonksiyonları. Bu bir AST analizi değil, bilinçli
//! olarak hızlı ve dile-bağımsız çalışan bir heuristik regex taramasıdır;
//! yanlış pozitif/negatif üretebilir ve bulguların AI ajanı tarafından
//! gözden geçirilmesi beklenir.

use crate::analysis::common::shannon_entropy;
use anyhow::{Context, Result};
use once_cell::sync::Lazy;
use regex::Regex;
use serde::Serialize;
use std::path::Path;
use walkdir::WalkDir;

const MAX_FILE_SIZE: u64 = 2 * 1024 * 1024; // 2 MiB üzeri dosyalar atlanır (muhtemelen üretilmiş/minified/binary).
const MAX_FINDINGS: usize = 500; // Aşırı büyük raporları önlemek için üst sınır.

const IGNORED_DIRS: &[&str] = &[
    "target", "node_modules", ".git", "dist", "build", "venv", ".venv",
    "__pycache__", "bin", "obj", ".idea", ".vscode", "vendor", "Pods",
    ".next", "coverage", ".cargo",
];

const SCANNED_EXTENSIONS: &[&str] = &[
    "rs", "c", "cc", "cpp", "cxx", "h", "hpp", "hxx", "cs", "py", "pyw",
    "js", "mjs", "cjs", "jsx", "ts", "tsx", "go", "java", "kt", "kts",
    "rb", "php", "lua", "swift", "m", "mm", "scala", "groovy", "json",
    "yaml", "yml", "toml", "env", "ini", "cfg", "conf", "xml", "properties",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    ApiKey,
    LicenseCheck,
    CryptoKey,
    SensitiveFunction,
}

impl Category {
    fn as_str(self) -> &'static str {
        match self {
            Category::ApiKey => "api_key",
            Category::LicenseCheck => "license_check",
            Category::CryptoKey => "crypto_key",
            Category::SensitiveFunction => "sensitive_function",
        }
    }

    fn severity(self) -> &'static str {
        match self {
            Category::ApiKey => "high",
            Category::CryptoKey => "high",
            Category::LicenseCheck => "medium",
            Category::SensitiveFunction => "medium",
        }
    }
}

struct Pattern {
    category: Category,
    regex: &'static Lazy<Regex>,
}

macro_rules! lazy_regex {
    ($name:ident, $pat:expr) => {
        static $name: Lazy<Regex> = Lazy::new(|| Regex::new($pat).expect("geçerli regex"));
    };
}

// --- API anahtarı / token / credential kalıpları ---
//
// `(?:\s*:\s*[A-Za-z_&][\w:&<>'\[\],]{0,40})?` isteğe bağlı bir TİP BELİRTECİ
// grubudur: `const API_KEY: &str = "..."` (Rust), `api_key: str = "..."`
// (Python) veya `apiKey: string = "..."` (TS) gibi isim ile `=` arasına tip
// giren söz dizimlerini yakalamak için. Bu olmadan kırmızı takım testinde
// (red-team) bu üç dildeki tüm tipli sabit tanımları KAÇIRILDIĞI görüldü —
// `[:=]` doğrudan ismin ardından geldiğini varsayıyordu.
lazy_regex!(
    RE_GENERIC_SECRET_ASSIGN,
    r#"(?i)(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)(?:\s*:\s*[A-Za-z_&][\w:&<>'\[\],]{0,40})?\s*[:=]\s*["']([A-Za-z0-9_\-/+=]{16,})["']"#
);
lazy_regex!(RE_AWS_KEY, r"AKIA[0-9A-Z]{16}");
lazy_regex!(RE_BEARER, r#"(?i)bearer\s+[A-Za-z0-9\-_.]{20,}"#);
lazy_regex!(RE_SLACK_TOKEN, r"xox[baprs]-[0-9A-Za-z-]{10,}");
lazy_regex!(
    RE_PRIVATE_KEY_HEADER,
    r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
);

// --- Lisans doğrulama kalıpları ---
lazy_regex!(
    RE_LICENSE_FN,
    r#"(?i)\b(fn|def|function|func|void|bool|int|public|private|static)\b[^\n;{]{0,40}\b(check|verify|validate|is)_?license\w*\s*\("#
);
lazy_regex!(RE_LICENSE_IDENT, r#"(?i)\blicense_?key\b|\bactivation_?code\b|\btrial_?expired\b"#);

// --- Şifreleme anahtarı kalıpları ---
lazy_regex!(
    RE_HEX_KEY_ASSIGN,
    r#"(?i)\b(secret|private|encryption)_?key(?:\s*:\s*[A-Za-z_&][\w:&<>'\[\],]{0,40})?\s*[:=]\s*["'][0-9a-fA-F]{32,}["']"#
);
lazy_regex!(
    RE_IV_ASSIGN,
    r#"(?i)\biv(?:\s*:\s*[A-Za-z_&][\w:&<>'\[\],]{0,40})?\s*[:=]\s*["'][0-9a-fA-F]{16,}["']"#
);
lazy_regex!(
    RE_CRYPTO_ALGO,
    r#"(?i)\b(aes|rsa|chacha20|des3?|blowfish)[_-]?(key|encrypt|decrypt|cipher)\b"#
);

// --- Hassas iş mantığı fonksiyonları (DRM, ödeme, auth, decrypt, serial...) ---
lazy_regex!(
    RE_SENSITIVE_FN,
    r#"(?i)\b(fn|def|function|func|void|bool|int|public|private|protected|static)\b[^\n;{]{0,40}\b(drm|auth|payment|decrypt|verify|serial|keygen|unlock|premium|paywall)\w*\s*\("#
);

static PATTERNS: Lazy<Vec<Pattern>> = Lazy::new(|| {
    vec![
        Pattern { category: Category::ApiKey, regex: &RE_GENERIC_SECRET_ASSIGN },
        Pattern { category: Category::ApiKey, regex: &RE_AWS_KEY },
        Pattern { category: Category::ApiKey, regex: &RE_BEARER },
        Pattern { category: Category::ApiKey, regex: &RE_SLACK_TOKEN },
        Pattern { category: Category::ApiKey, regex: &RE_PRIVATE_KEY_HEADER },
        Pattern { category: Category::LicenseCheck, regex: &RE_LICENSE_FN },
        Pattern { category: Category::LicenseCheck, regex: &RE_LICENSE_IDENT },
        Pattern { category: Category::CryptoKey, regex: &RE_HEX_KEY_ASSIGN },
        Pattern { category: Category::CryptoKey, regex: &RE_IV_ASSIGN },
        Pattern { category: Category::CryptoKey, regex: &RE_CRYPTO_ALGO },
        Pattern { category: Category::SensitiveFunction, regex: &RE_SENSITIVE_FN },
    ]
});

#[derive(Debug, Serialize)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub category: &'static str,
    pub severity: &'static str,
    /// Eşleşen satırın kırpılmış, boşlukları sadeleştirilmiş hâli. Ham gizli
    /// değer mümkün olduğunca gizlenir (bkz. `redact`), ama bu tam bir
    /// garanti değildir: rapor paylaşılmadan önce gözden geçirilmelidir.
    pub snippet: String,
    /// Eşleşen değerin (varsa) Shannon entropisi; yüksek entropi (>3.5)
    /// genelde gerçek bir rastgele anahtar/token'a işaret eder, düşük
    /// entropi ise placeholder ("YOUR_API_KEY_HERE" gibi) olabileceğini düşündürür.
    pub entropy: Option<f64>,
}

#[derive(Debug, Serialize, Default)]
pub struct SummaryCounts {
    pub api_key: usize,
    pub license_check: usize,
    pub crypto_key: usize,
    pub sensitive_function: usize,
}

impl SummaryCounts {
    fn bump(&mut self, category: Category) {
        match category {
            Category::ApiKey => self.api_key += 1,
            Category::LicenseCheck => self.license_check += 1,
            Category::CryptoKey => self.crypto_key += 1,
            Category::SensitiveFunction => self.sensitive_function += 1,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct AttackSurfaceReport {
    pub target: String,
    pub files_scanned: usize,
    pub files_skipped_too_large: usize,
    pub files_skipped_binary: usize,
    pub truncated: bool,
    pub summary: SummaryCounts,
    pub findings: Vec<Finding>,
}

/// Bir regex eşleşmesi içindeki en uzun yakalama grubunu (varsa) döner,
/// yoksa tüm eşleşmeyi. Entropi hesaplamasını mümkün olduğunca gerçek
/// gizli değere odaklamak içindir (ör. değişken adını değil, değeri ölçmek).
fn best_capture(caps: &regex::Captures) -> String {
    caps.iter()
        .skip(1)
        .flatten()
        .max_by_key(|m| m.as_str().len())
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| caps.get(0).unwrap().as_str().to_string())
}

/// Bir satırdaki olası gizli değeri kısmen maskeler (ilk/son birkaç karakter
/// hariç) — rapor başka bir yere kopyalanırsa tam sır sızmasın diye.
///
/// Karakter (byte değil) sınırlarıyla çalışır: kaynak dosyalar `\w` gibi
/// Unicode-farkında regex sınıflarıyla eşleştiği için yakalanan değer
/// çok baytlı UTF-8 karakterler (ör. Türkçe harfler) içerebilir; byte
/// indeksiyle dilimlemek karakter sınırını bölüp panic'e yol açabilirdi.
fn redact_line(line: &str, secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() < 8 {
        return line.trim().chars().take(200).collect();
    }
    let visible = 3;
    let head: String = chars[..visible].iter().collect();
    let tail: String = chars[chars.len() - visible..].iter().collect();
    let masked = format!("{head}{}{tail}", "*".repeat(chars.len().saturating_sub(visible * 2)));
    line.replace(secret, &masked).trim().chars().take(200).collect()
}

fn is_ignored_dir(name: &str) -> bool {
    IGNORED_DIRS.contains(&name)
}

fn has_scanned_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| SCANNED_EXTENSIONS.iter().any(|allowed| allowed.eq_ignore_ascii_case(ext)))
        .unwrap_or(false)
}

/// Hedef dizini (veya tek dosyayı) tarar ve saldırı yüzeyi raporu üretir.
/// Senkron ve potansiyel olarak IO-yoğun olduğu için çağıran taraf bunu
/// `tokio::task::spawn_blocking` içinde çalıştırmalıdır.
pub fn scan(target: &Path) -> Result<AttackSurfaceReport> {
    let target_display = target.display().to_string();
    if !target.exists() {
        anyhow::bail!("Hedef yol bulunamadı: {target_display}");
    }

    let mut report = AttackSurfaceReport {
        target: target_display,
        files_scanned: 0,
        files_skipped_too_large: 0,
        files_skipped_binary: 0,
        truncated: false,
        summary: SummaryCounts::default(),
        findings: Vec::new(),
    };

    // Kök dizini her zaman dahil et; alt dizinlerde bilinen build/vendor/gizli
    // dizinlere hiç inme (performans + anlamsız gürültüyü önlemek için).
    let walker = WalkDir::new(target).into_iter().filter_entry(|e| {
        if e.depth() == 0 || !e.file_type().is_dir() {
            return true;
        }
        let name = e.file_name().to_string_lossy();
        !is_ignored_dir(&name) && !name.starts_with('.')
    });

    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!("Dizin gezinme hatası: {err}");
                continue;
            }
        };

        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();

        if !has_scanned_extension(path) {
            continue;
        }

        let metadata = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if metadata.len() > MAX_FILE_SIZE {
            report.files_skipped_too_large += 1;
            continue;
        }

        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(err) => {
                tracing::warn!("Okunamadı {}: {err}", path.display());
                continue;
            }
        };
        if bytes.contains(&0u8) {
            // NUL bayt içeriyor: büyük ihtimalle binary/encoding dışı dosya.
            report.files_skipped_binary += 1;
            continue;
        }
        let content = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => {
                report.files_skipped_binary += 1;
                continue;
            }
        };

        report.files_scanned += 1;
        let rel_display = path
            .strip_prefix(target)
            .unwrap_or(path)
            .display()
            .to_string();

        'lines: for (line_no, line) in content.lines().enumerate() {
            for pattern in PATTERNS.iter() {
                if let Some(caps) = pattern.regex.captures(line) {
                    if report.findings.len() >= MAX_FINDINGS {
                        report.truncated = true;
                        break 'lines;
                    }
                    let secret = best_capture(&caps);
                    let entropy = if secret.chars().count() >= 8 {
                        Some(shannon_entropy(secret.as_bytes()))
                    } else {
                        None
                    };
                    report.summary.bump(pattern.category);
                    report.findings.push(Finding {
                        file: rel_display.clone(),
                        line: line_no + 1,
                        category: pattern.category.as_str(),
                        severity: pattern.category.severity(),
                        snippet: redact_line(line, &secret),
                        entropy,
                    });
                }
            }
        }
        if report.truncated {
            break;
        }
    }

    Ok(report)
}

/// `tools::dispatch` için giriş noktası: `target` yol string'inden rapor üretir.
pub fn scan_path_str(target: &str) -> Result<AttackSurfaceReport> {
    let path = Path::new(target);
    scan(path).with_context(|| format!("saldırı yüzeyi taraması başarısız: {target}"))
}
