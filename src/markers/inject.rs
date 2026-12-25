//! `inject_protection_markers` aracının gerçek mantığı.
//!
//! Yalnızca `.rs` dosyaları için AST düzeyinde (syn) çalışır: metin/regex ile
//! kaynak kodu düzenlemek, parantez/blok dengesini bozma riski taşır; `syn`
//! ile ayrıştırıp yeniden üretmek (prettyplease) bunu önler. Başka dillerde
//! dosyayı OTOMATİK değiştirmiyoruz — bunun yerine geliştiricinin elle
//! ekleyebileceği bir örnek satır döndürüyoruz.

use crate::markers::runtime_template::{RUNTIME_MODULE_FILENAME, RUNTIME_MODULE_SOURCE};
use anyhow::{Context, Result};
use serde::Serialize;
use std::path::Path;
use syn::visit_mut::{self, VisitMut};

#[derive(Debug, Serialize)]
pub struct FunctionOutcome {
    pub function: String,
    pub status: &'static str, // "injected" | "already_present" | "not_found" | "manual_placement_required"
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct InjectionReport {
    pub target: String,
    pub language: &'static str,
    pub runtime_module_path: Option<String>,
    pub functions: Vec<FunctionOutcome>,
}

const CHECKPOINT_CALL: &str = "shield_runtime :: checkpoint ( ) ;";

/// `syn::Block` içinde ilk ifadenin zaten bizim checkpoint çağrımız olup
/// olmadığını kontrol eder (iki kez enjekte etmemek için).
fn already_injected(block: &syn::Block) -> bool {
    block
        .stmts
        .first()
        .map(|stmt| {
            let printed = quote::quote!(#stmt).to_string();
            printed.replace(' ', "") == CHECKPOINT_CALL.replace(' ', "")
        })
        .unwrap_or(false)
}

fn checkpoint_stmt() -> syn::Stmt {
    syn::parse_quote! { shield_runtime::checkpoint(); }
}

/// Belirli isimdeki fonksiyonları bulup işaretleyen `syn::visit_mut::VisitMut`.
struct Injector<'a> {
    wanted: &'a [String],
    outcomes: Vec<FunctionOutcome>,
}

impl<'a> Injector<'a> {
    fn mark(&mut self, name: &str, block: &mut syn::Block) {
        if !self.wanted.iter().any(|w| w == name) {
            return;
        }
        if already_injected(block) {
            self.outcomes.push(FunctionOutcome {
                function: name.to_string(),
                status: "already_present",
                detail: "checkpoint çağrısı zaten fonksiyonun başında.".to_string(),
            });
            return;
        }
        block.stmts.insert(0, checkpoint_stmt());
        self.outcomes.push(FunctionOutcome {
            function: name.to_string(),
            status: "injected",
            detail: "shield_runtime::checkpoint(); fonksiyon başına eklendi.".to_string(),
        });
    }
}

impl<'a> VisitMut for Injector<'a> {
    fn visit_item_fn_mut(&mut self, node: &mut syn::ItemFn) {
        let name = node.sig.ident.to_string();
        self.mark(&name, &mut node.block);
        visit_mut::visit_item_fn_mut(self, node);
    }

    fn visit_impl_item_fn_mut(&mut self, node: &mut syn::ImplItemFn) {
        let name = node.sig.ident.to_string();
        self.mark(&name, &mut node.block);
        visit_mut::visit_impl_item_fn_mut(self, node);
    }
}

/// Aynı kaynak kök dizinine (hedef dosyanın yanına) `shield_runtime.rs`'i
/// yoksa yazar; crate kökündeki `main.rs`/`lib.rs`'e `mod shield_runtime;`
/// bildirimini (yoksa) ekler. Her ikisi de en iyi çaba (best-effort) —
/// bulunamazsa sessizce atlanır, enjeksiyonun kendisi yine de raporlanır.
/// Yazma kapsamı kasıtlı olarak dardır: yalnızca `file`'ın (çağıranın
/// doğrudan verdiği tek dosya yolunun) BULUNDUĞU DİZİN içinde, sabit iki
/// dosya adına (`shield_runtime.rs`, `main.rs`/`lib.rs`) dokunur — `target`'ın
/// kendisinin ötesine giden, keşfedilmiş/genişletilmiş bir yazma yoktur.
fn ensure_runtime_module(file: &Path) -> Option<String> {
    let dir = file.parent()?;
    let runtime_path = dir.join(RUNTIME_MODULE_FILENAME);
    if !runtime_path.exists() {
        std::fs::write(&runtime_path, RUNTIME_MODULE_SOURCE).ok()?;
    }

    for root_name in ["main.rs", "lib.rs"] {
        let root = dir.join(root_name);
        if root.is_file() {
            if let Ok(contents) = std::fs::read_to_string(&root) {
                if !contents.contains("mod shield_runtime") {
                    let updated = format!("mod shield_runtime;\n{contents}");
                    let _ = std::fs::write(&root, updated);
                }
            }
        }
    }

    Some(runtime_path.display().to_string())
}

/// `target` (bir `.rs` dosyası) içindeki `functions` listesindeki fonksiyonların
/// başına `shield_runtime::checkpoint();` çağrısı enjekte eder.
pub fn inject_rust(target: &Path, functions: &[String]) -> Result<InjectionReport> {
    let source = std::fs::read_to_string(target)
        .with_context(|| format!("okunamadı: {}", target.display()))?;
    let mut file: syn::File =
        syn::parse_str(&source).with_context(|| format!("Rust olarak ayrıştırılamadı: {}", target.display()))?;

    let mut injector = Injector { wanted: functions, outcomes: Vec::new() };
    injector.visit_file_mut(&mut file);

    for name in functions {
        if !injector.outcomes.iter().any(|o| &o.function == name) {
            injector.outcomes.push(FunctionOutcome {
                function: name.clone(),
                status: "not_found",
                detail: "Bu isimde bir fonksiyon dosyada bulunamadı.".to_string(),
            });
        }
    }

    let any_injected = injector.outcomes.iter().any(|o| o.status == "injected");
    if any_injected {
        let formatted = prettyplease::unparse(&file);
        std::fs::write(target, formatted)
            .with_context(|| format!("yazılamadı: {}", target.display()))?;
    }

    let runtime_module_path = if any_injected { ensure_runtime_module(target) } else { None };

    Ok(InjectionReport {
        target: target.display().to_string(),
        language: "rust",
        runtime_module_path,
        functions: injector.outcomes,
    })
}

/// `.rs` dışındaki dosyalar için: dosyayı değiştirmeden, elle eklenecek örnek
/// satırı ve kısa bir gerekçeyi döner.
pub fn manual_placement_hint(target: &Path, functions: &[String]) -> InjectionReport {
    let ext = target.extension().and_then(|e| e.to_str()).unwrap_or("");
    let snippet = match ext {
        "c" | "cpp" | "cc" | "h" | "hpp" => "shield_guard_checkpoint(); // fonksiyon gövdesinin ilk satırı",
        "py" => "shield_guard.checkpoint()  # fonksiyon gövdesinin ilk satırı",
        "js" | "ts" | "jsx" | "tsx" => "shieldGuard.checkpoint(); // fonksiyon gövdesinin ilk satırı",
        "cs" => "ShieldGuard.Checkpoint(); // fonksiyon gövdesinin ilk satırı",
        _ => "// shield-cli: bu dil için otomatik enjeksiyon desteklenmiyor",
    };

    let functions = functions
        .iter()
        .map(|f| FunctionOutcome {
            function: f.clone(),
            status: "manual_placement_required",
            detail: format!(
                "Otomatik AST tabanlı enjeksiyon şu an yalnızca .rs için var. \
                 Bu fonksiyonun başına elle ekleyin: `{snippet}` \
                 (karşılığı: shield_runtime.rs'teki checkpoint() çağrısı; önce o modülün \
                 bu dildeki eşdeğerini kendiniz yazmanız/bağlamanız gerekir)."
            ),
        })
        .collect();

    InjectionReport {
        target: target.display().to_string(),
        language: "unsupported_for_auto_injection",
        runtime_module_path: None,
        functions,
    }
}

pub fn inject_path_str(target: &str, functions: &[String]) -> Result<InjectionReport> {
    let path = Path::new(target);
    if !path.is_file() {
        anyhow::bail!("Hedef bir dosya değil veya bulunamadı: {target}");
    }
    match path.extension().and_then(|e| e.to_str()) {
        Some("rs") => inject_rust(path, functions),
        _ => Ok(manual_placement_hint(path, functions)),
    }
}
