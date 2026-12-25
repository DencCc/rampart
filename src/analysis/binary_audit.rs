//! `audit_binary` aracının gerçek denetim mantığı.
//!
//! Üretilen çıktı dosyasını üç açıdan inceler:
//! 1. **Entropi** — genel ve blok bazlı Shannon entropisi; şifrelenmemiş/
//!    paketlenmemiş bölgeleri (düşük entropili bloklar) tespit eder.
//! 2. **String taraması** — ASCII ve UTF-16LE yazdırılabilir dizileri kendi
//!    içimizde çıkarır (harici `strings` aracına bağımlı değiliz) ve bunları
//!    lisans/anahtar/debug göstergesi olabilecek anahtar kelimelerle süzer.
//! 3. **Sembol tablosu** — ELF/PE/Mach-O formatlarını `goblin` ile ayrıştırıp
//!    kalan okunabilir sembol adlarını sayar; format tanınmazsa (ör. tek
//!    parça/packed binary) bu adım atlanır, hata sayılmaz.
//!
//! Sonuç, AI ajanının "düzelt ve tekrar derle" döngüsü kurabilmesi için
//! yapılandırılmış bir `verdict` (`pass` | `warn`) ve `warnings` listesiyle döner.

use crate::analysis::common::{block_entropies, extract_ascii_strings, extract_utf16le_strings, shannon_entropy};
use anyhow::{Context, Result};
use goblin::Object;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::Serialize;
use std::path::Path;

const MAX_ARTIFACT_SIZE: u64 = 300 * 1024 * 1024; // 300 MiB üst sınır.
const BLOCK_SIZE: usize = 4096;
const LOW_ENTROPY_THRESHOLD: f64 = 5.0; // bit/bayt; altı "düşük entropi" sayılır.
const MAX_LOW_ENTROPY_BLOCKS_REPORTED: usize = 25;
const MIN_STRING_LEN: usize = 6;
const MAX_SUSPICIOUS_STRINGS_REPORTED: usize = 200;

/// Binary içinde kalmış olabilecek, hâlâ okunabilir kritik metinlere işaret
/// eden anahtar kelimeler. `analyze_attack_surface`'teki kategorilerle
/// kasıtlı olarak örtüşür: kaynakta bulunan bir sır, derlemeden sağ çıkıp
/// burada da görünebilir.
const SUSPICIOUS_KEYWORDS: &[&str] = &[
    "license", "licence", "serial", "activation", "trial", "keygen",
    "api_key", "apikey", "secret", "password", "passwd", "private_key",
    "token", "unlock", "drm", "crack", "debug_assert", "TODO", "FIXME",
    "BEGIN RSA", "BEGIN PRIVATE KEY", "decrypt", "aes_key",
];

/// Anahtar-kelime taraması, değerin KENDİSİ tanıdık bir servis-anahtarı
/// biçimine uysa bile metninde "secret"/"api_key" gibi bir sözcük geçmiyorsa
/// onu kaçırır — ki gerçek API anahtarları tam olarak böyledir (ör.
/// `sk_live_51H8pQ...`). Red-team testinde tam da bu kaçırıldı: şifrelenmemiş
/// bir Stripe anahtarı binary'de düz metin kaldı ama hiçbir anahtar kelimeyle
/// eşleşmediği için raporlanmadı. Bu yüzden bilinen servis-anahtarı
/// biçimlerini KENDİ DEĞERİNE bakarak da arıyoruz (`analyze_attack_surface`'in
/// API_KEY kalıplarıyla kasıtlı olarak örtüşen, ayrı bir ikinci katman).
static KNOWN_SECRET_PATTERNS: Lazy<Vec<(&'static str, Regex)>> = Lazy::new(|| {
    vec![
        ("aws_access_key", Regex::new(r"^AKIA[0-9A-Z]{16}$").unwrap()),
        ("stripe_key", Regex::new(r"^(sk|pk|rk)_(live|test)_[A-Za-z0-9]{10,}$").unwrap()),
        ("slack_token", Regex::new(r"^xox[baprs]-[0-9A-Za-z-]{10,}$").unwrap()),
        ("bearer_token", Regex::new(r"(?i)^bearer\s+[A-Za-z0-9\-_.]{20,}$").unwrap()),
        ("private_key_header", Regex::new(r"^-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----").unwrap()),
    ]
});

/// Yukarıdaki bilinen kalıplara uymayan ama yine de "rastgele bir anahtar/
/// token gibi görünen" (yüksek entropili, yeterince uzun, çoğunlukla
/// alfasayısal+sembol) metinleri yakalamak için genel bir ikinci tarama.
/// Eşiği kasıtlı temkinli tuttuk (uzunluk ≥ 20, entropi ≥ 3.5 bit/karakter):
/// amaç her rastgele metni değil, "muhtemelen rastgele üretilmiş bir sır gibi
/// görünen" dizileri az gürültüyle yakalamak.
const HIGH_ENTROPY_MIN_LEN: usize = 20;
const HIGH_ENTROPY_MIN_BITS_PER_CHAR: f64 = 3.5;

fn looks_like_opaque_secret(text: &str) -> bool {
    if text.chars().count() < HIGH_ENTROPY_MIN_LEN {
        return false;
    }
    // Boşluk/noktalama ağırlıklı normal cümleleri (log mesajları, yardım
    // metinleri vb.) eleriz: bir sırda neredeyse hiç boşluk olmaz.
    if text.contains(' ') {
        return false;
    }
    let alnum_ratio = text.chars().filter(|c| c.is_ascii_alphanumeric()).count() as f64 / text.len() as f64;
    if alnum_ratio < 0.6 {
        return false;
    }
    // ASCII metinde 1 karakter = 1 bayt, bu yüzden bit/bayt = bit/karakter.
    shannon_entropy(text.as_bytes()) >= HIGH_ENTROPY_MIN_BITS_PER_CHAR
}

fn pattern_match(text: &str) -> Option<&'static str> {
    KNOWN_SECRET_PATTERNS
        .iter()
        .find(|(_, re)| re.is_match(text))
        .map(|(name, _)| *name)
        .or_else(|| looks_like_opaque_secret(text).then_some("high_entropy_opaque_value"))
}

#[derive(Debug, Serialize)]
pub struct LowEntropyBlock {
    pub offset: usize,
    pub size: usize,
    pub entropy: f64,
}

#[derive(Debug, Serialize)]
pub struct EntropyReport {
    pub overall: f64,
    pub block_size: usize,
    pub low_entropy_block_count: usize,
    pub low_entropy_blocks: Vec<LowEntropyBlock>,
}

#[derive(Debug, Serialize)]
pub struct SuspiciousString {
    pub offset: usize,
    pub encoding: &'static str, // "ascii" | "utf16le"
    pub text: String,
    pub matched_keyword: &'static str,
}

#[derive(Debug, Serialize)]
pub struct SymbolInfo {
    pub format: &'static str,
    pub symbol_count: usize,
    pub sample_symbols: Vec<String>,
    /// Sembol sayısı düşük/sıfırsa ve bilinen runtime sembolleri dışında bir
    /// şey kalmamışsa muhtemelen `strip` uygulanmıştır. Kesin bir garanti değildir.
    pub likely_stripped: bool,
}

#[derive(Debug, Serialize)]
pub struct BinaryAuditReport {
    pub artifact: String,
    pub size_bytes: u64,
    pub entropy: EntropyReport,
    pub suspicious_string_count: usize,
    pub suspicious_strings: Vec<SuspiciousString>,
    pub symbols: Option<SymbolInfo>,
    pub verdict: &'static str, // "pass" | "warn"
    pub warnings: Vec<String>,
}

fn keyword_match(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    SUSPICIOUS_KEYWORDS
        .iter()
        .find(|kw| lower.contains(&kw.to_ascii_lowercase()))
        .copied()
}

fn collect_suspicious_strings(bytes: &[u8]) -> (usize, Vec<SuspiciousString>) {
    // Önce bilinen anahtar kelime/servis-anahtarı eşleşmeleri, sonra genel
    // yüksek-entropi tahminleri: büyük bir binary'de yüksek-entropi sezgisi
    // onlarca/yüzlerce rastgele-görünen sembol/hash üretebilir ve bunlar
    // MAX_SUSPICIOUS_STRINGS_REPORTED sınırında gerçek bulguları (ör. bir
    // API anahtarını) dışarı itebilir — red-team testinde tam da bu risk
    // gözlemlendi (174 bulgunun 167'si high_entropy_opaque_value). Kesin
    // kanıtlı bulgular asla gürültü yüzünden kesilmesin diye önce onlar.
    let mut confident = Vec::new();
    let mut heuristic = Vec::new();

    for (offset, text) in extract_ascii_strings(bytes, MIN_STRING_LEN) {
        if let Some(kw) = keyword_match(&text) {
            confident.push(SuspiciousString { offset, encoding: "ascii", text, matched_keyword: kw });
        } else if let Some(kw) = pattern_match(&text) {
            let bucket = if kw == "high_entropy_opaque_value" { &mut heuristic } else { &mut confident };
            bucket.push(SuspiciousString { offset, encoding: "ascii", text, matched_keyword: kw });
        }
    }
    for (offset, text) in extract_utf16le_strings(bytes, MIN_STRING_LEN) {
        if let Some(kw) = keyword_match(&text) {
            confident.push(SuspiciousString { offset, encoding: "utf16le", text, matched_keyword: kw });
        } else if let Some(kw) = pattern_match(&text) {
            let bucket = if kw == "high_entropy_opaque_value" { &mut heuristic } else { &mut confident };
            bucket.push(SuspiciousString { offset, encoding: "utf16le", text, matched_keyword: kw });
        }
    }

    let total = confident.len() + heuristic.len();
    confident.extend(heuristic);
    confident.truncate(MAX_SUSPICIOUS_STRINGS_REPORTED);
    (total, confident)
}

fn compute_entropy_report(bytes: &[u8]) -> EntropyReport {
    let overall = shannon_entropy(bytes);
    let blocks = block_entropies(bytes, BLOCK_SIZE);

    let mut low: Vec<LowEntropyBlock> = blocks
        .iter()
        .filter(|(_, e)| *e < LOW_ENTROPY_THRESHOLD)
        .map(|(offset, entropy)| LowEntropyBlock {
            offset: *offset,
            size: BLOCK_SIZE.min(bytes.len().saturating_sub(*offset)),
            entropy: *entropy,
        })
        .collect();

    let low_entropy_block_count = low.len();
    low.truncate(MAX_LOW_ENTROPY_BLOCKS_REPORTED);

    EntropyReport {
        overall,
        block_size: BLOCK_SIZE,
        low_entropy_block_count,
        low_entropy_blocks: low,
    }
}

/// `goblin` ile format algılama ve (desteklenen formatlar için) sembol
/// tablosu çıkarımı. Format tanınmazsa veya ayrıştırma başarısız olursa
/// `None` döner — bu bir hata değildir (ör. tek parça/packed binary'ler
/// veya `.pyc`/script çıktıları için beklenen bir durumdur).
fn try_parse_symbols(bytes: &[u8]) -> Option<SymbolInfo> {
    let object = Object::parse(bytes).ok()?;

    match object {
        Object::Elf(elf) => {
            let mut names: Vec<String> = Vec::new();
            for sym in elf.syms.iter() {
                if let Some(name) = elf.strtab.get_at(sym.st_name) {
                    if !name.is_empty() {
                        names.push(name.to_string());
                    }
                }
            }
            for sym in elf.dynsyms.iter() {
                if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                    if !name.is_empty() {
                        names.push(name.to_string());
                    }
                }
            }
            names.sort();
            names.dedup();
            let likely_stripped = names.len() < 5;
            Some(SymbolInfo {
                format: "elf",
                symbol_count: names.len(),
                sample_symbols: names.into_iter().take(25).collect(),
                likely_stripped,
            })
        }
        Object::PE(pe) => {
            let mut names: Vec<String> = Vec::new();
            for export in &pe.exports {
                if let Some(name) = export.name {
                    if !name.is_empty() {
                        names.push(name.to_string());
                    }
                }
            }
            for import in &pe.imports {
                let name = import.name.to_string();
                if !name.is_empty() {
                    names.push(name);
                }
            }
            names.sort();
            names.dedup();
            // PE'de import adları normaldir (sistem DLL çağrıları); asıl sinyal
            // export tablosunda kalan okunabilir uygulama fonksiyon adlarıdır
            // ve hata ayıklama bilgisinin (debug_data) hâlâ gömülü olup olmadığıdır.
            let has_debug_info = pe.debug_data.is_some();
            let likely_stripped = pe.exports.is_empty() && !has_debug_info;
            Some(SymbolInfo {
                format: "pe",
                symbol_count: names.len(),
                sample_symbols: names.into_iter().take(25).collect(),
                likely_stripped,
            })
        }
        Object::Mach(goblin::mach::Mach::Binary(macho)) => {
            let mut names: Vec<String> = Vec::new();
            for sym in macho.symbols().flatten() {
                let (name, _nlist) = sym;
                if !name.is_empty() {
                    names.push(name.to_string());
                }
            }
            names.sort();
            names.dedup();
            let likely_stripped = names.len() < 5;
            Some(SymbolInfo {
                format: "mach-o",
                symbol_count: names.len(),
                sample_symbols: names.into_iter().take(25).collect(),
                likely_stripped,
            })
        }
        Object::Mach(goblin::mach::Mach::Fat(_)) => Some(SymbolInfo {
            format: "mach-o-fat",
            symbol_count: 0,
            sample_symbols: Vec::new(),
            likely_stripped: false,
        }),
        Object::Archive(_) => Some(SymbolInfo {
            format: "archive",
            symbol_count: 0,
            sample_symbols: Vec::new(),
            likely_stripped: false,
        }),
        _ => None,
    }
}

/// Hedef binary/çıktı dosyasını denetler. Senkron ve IO-yoğun olduğu için
/// çağıran taraf `tokio::task::spawn_blocking` içinde çalıştırmalıdır.
pub fn audit(artifact: &Path) -> Result<BinaryAuditReport> {
    let display = artifact.display().to_string();
    let metadata = std::fs::metadata(artifact)
        .with_context(|| format!("çıktı dosyasına erişilemedi: {display}"))?;
    if !metadata.is_file() {
        anyhow::bail!("'{display}' bir dosya değil");
    }
    if metadata.len() > MAX_ARTIFACT_SIZE {
        anyhow::bail!(
            "'{display}' izin verilen üst sınırdan ({MAX_ARTIFACT_SIZE} bayt) büyük"
        );
    }

    let bytes = std::fs::read(artifact).with_context(|| format!("okunamadı: {display}"))?;

    let entropy = compute_entropy_report(&bytes);
    let (suspicious_string_count, suspicious_strings) = collect_suspicious_strings(&bytes);
    let symbols = try_parse_symbols(&bytes);

    let mut warnings = Vec::new();

    if entropy.overall < 6.0 {
        warnings.push(format!(
            "Genel entropi düşük ({:.2} bit/bayt). Dosya muhtemelen şifrelenmemiş/paketlenmemiş; \
             karartma/şifreleme katmanı beklenen seviyede uygulanmamış olabilir.",
            entropy.overall
        ));
    }
    if entropy.low_entropy_block_count > 0 {
        warnings.push(format!(
            "{} adet düşük entropili (< {LOW_ENTROPY_THRESHOLD} bit/bayt) {}-baytlık blok bulundu; \
             bu bölgelerde düz metin veya sıkıştırılmamış veri kalmış olabilir.",
            entropy.low_entropy_block_count, BLOCK_SIZE
        ));
    }
    if suspicious_string_count > 0 {
        warnings.push(format!(
            "{suspicious_string_count} adet olası hassas/okunabilir metin bulundu \
             (lisans, anahtar, token veya debug göstergesi anahtar kelimeleriyle eşleşen)."
        ));
    }
    if let Some(sym) = &symbols {
        if !sym.likely_stripped && sym.symbol_count > 0 {
            warnings.push(format!(
                "Sembol tablosu ({}) temizlenmemiş görünüyor: {} okunabilir sembol/export adı kaldı. \
                 `strip` veya eşdeğeri uygulanmalı.",
                sym.format, sym.symbol_count
            ));
        }
    }

    let verdict = if warnings.is_empty() { "pass" } else { "warn" };

    Ok(BinaryAuditReport {
        artifact: display,
        size_bytes: metadata.len(),
        entropy,
        suspicious_string_count,
        suspicious_strings,
        symbols,
        verdict,
        warnings,
    })
}

/// `tools::dispatch` için giriş noktası.
pub fn audit_path_str(artifact: &str) -> Result<BinaryAuditReport> {
    audit(Path::new(artifact)).with_context(|| format!("binary denetimi başarısız: {artifact}"))
}
