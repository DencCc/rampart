//! `build_hardened` aracının orkestrasyon motoru.
//!
//! Hedef dili algılar ve o dil için tanımlı koruma/derleme adımlarını sırayla
//! değerlendirir: her adımın gerektirdiği dış araç (`cargo`, `nuitka`, `npx`,
//! `dotnet`, `gcc`, `strip`...) bu makinede var mı diye `which` ile bakar.
//! Araç mevcutsa adım **gerçekten çalıştırılır**; değilse adım "skipped"
//! olarak işaretlenir ve kurulum ipucu verilir — AI ajanı raporu okuyup
//! eksik aracı kurduktan sonra aynı komutu tekrar çağırabilir.
//!
//! Bu motorun bu depoda gerçekten uçtan uca doğrulanmış tek hattı Rust/C/C++
//! tarafıdır (bu makinede `cargo`, `gcc`, `strip` kurulu); OLLVM/Hikari,
//! Nuitka, javascript-obfuscator/Bytenode, IL2CPP/ConfuserEx, VMProtect gibi
//! ağır/özel araçlar kurulu değilse ilgili adımlar yalnızca "atlandı" olarak
//! raporlanır — sahte bir "başarılı" çıktısı üretilmez.

use crate::pipeline::language::{self, Language};
use anyhow::Result;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;

const OUTPUT_TAIL_LINES: usize = 25;

#[derive(Debug, Serialize)]
pub struct StepResult {
    pub name: String,
    pub tool: String,
    pub available: bool,
    pub executed: bool,
    pub success: Option<bool>,
    pub detail: String,
}

impl StepResult {
    fn missing(name: &str, tool: &str, hint: &str) -> Self {
        Self {
            name: name.to_string(),
            tool: tool.to_string(),
            available: false,
            executed: false,
            success: None,
            detail: format!("'{tool}' PATH üzerinde bulunamadı. Kurulum: {hint}"),
        }
    }

    fn note(name: &str, tool: &str, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_string(),
            tool: tool.to_string(),
            available: tool_available(tool),
            executed: false,
            success: None,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct BuildReport {
    pub target: String,
    pub language: &'static str,
    pub level: u8,
    pub steps: Vec<StepResult>,
    pub output_artifact: Option<String>,
    pub warnings: Vec<String>,
}

fn tool_available(name: &str) -> bool {
    which::which(name).is_ok()
}

/// Bir komutu hedef dizinde çalıştırır ve stdout+stderr'in son birkaç
/// satırını `StepResult.detail`'e koyar (tüm çıktıyı tutmak raporu şişirir).
fn run_step(name: &str, tool: &str, target: &Path, program: &str, args: &[&str]) -> StepResult {
    let available = tool_available(program);
    if !available {
        return StepResult {
            name: name.to_string(),
            tool: tool.to_string(),
            available,
            executed: false,
            success: None,
            detail: format!("'{program}' PATH üzerinde bulunamadı, adım atlandı."),
        };
    }

    match Command::new(program).args(args).current_dir(target).output() {
        Ok(output) => {
            let success = output.status.success();
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let tail: Vec<&str> = combined.lines().collect();
            let start = tail.len().saturating_sub(OUTPUT_TAIL_LINES);
            StepResult {
                name: name.to_string(),
                tool: tool.to_string(),
                available,
                executed: true,
                success: Some(success),
                detail: tail[start..].join("\n"),
            }
        }
        Err(e) => StepResult {
            name: name.to_string(),
            tool: tool.to_string(),
            available,
            executed: false,
            success: None,
            detail: format!("çalıştırılamadı: {e}"),
        },
    }
}

fn find_newest_file(dir: &Path, extensions: &[&str]) -> Option<PathBuf> {
    let read = std::fs::read_dir(dir).ok()?;
    read.flatten()
        .filter(|e| e.path().is_file())
        .filter(|e| match e.path().extension().and_then(|x| x.to_str()) {
            Some(ext) => extensions.is_empty() || extensions.iter().any(|a| !a.is_empty() && a.eq_ignore_ascii_case(ext)),
            None => extensions.is_empty() || extensions.contains(&""),
        })
        .filter_map(|e| e.metadata().ok().and_then(|m| m.modified().ok()).map(|t| (t, e.path())))
        .max_by_key(|(t, _)| *t)
        .map(|(_, p)| p)
}

fn build_rust(target: &Path, level: u8, steps: &mut Vec<StepResult>, warnings: &mut Vec<String>) -> Option<String> {
    let compile_step = run_step("release derlemesi", "cargo", target, "cargo", &["build", "--release"]);
    let compile_succeeded = compile_step.success == Some(true);
    steps.push(compile_step);

    if !compile_succeeded {
        // Derleme başarısız olduysa `target/release` altında ÖNCEKİ bir
        // başarılı derlemeden kalma eski bir binary olabilir. Onu bulup
        // "strip" uygulayıp sanki yeni üretilmiş gibi `output_artifact`
        // olarak döndürmek yanıltıcıdır (red-team testinde tam da bu
        // bulunmuştu) — bu yüzden burada açıkça duruyoruz.
        steps.push(StepResult::note(
            "sembol temizleme (strip)",
            "strip",
            "Derleme başarısız olduğu için atlandı (target/release'teki herhangi bir \
             binary ÖNCEKİ bir derlemeden kalma olabilir ve güncel değildir).",
        ));
        return None;
    }

    if level >= 2 {
        warnings.push(
            "Seviye 2-3: control-flow flattening / opaque predicate / string şifreleme için \
             OLLVM veya Hikari gerekir; bu makinede kurulu değil, bu yüzden yalnızca standart \
             rustc optimizasyonları + strip uygulanıyor."
                .to_string(),
        );
    }

    if tool_available("strip") {
        if let Some(artifact) = find_newest_file(&target.join("target").join("release"), &["exe", ""]) {
            let display = artifact.display().to_string();
            let step = run_step(
                "sembol temizleme (strip)",
                "strip",
                target,
                "strip",
                &[artifact.to_str().unwrap_or_default()],
            );
            steps.push(step);
            return Some(display);
        }
        steps.push(StepResult::note(
            "sembol temizleme (strip)",
            "strip",
            "target/release altında binary bulunamadı (derleme başarısız olmuş olabilir).",
        ));
    } else {
        steps.push(StepResult::missing(
            "sembol temizleme (strip)",
            "strip",
            "MinGW-w64/binutils (Windows) veya build-essential (Linux) kurulumuyla gelir.",
        ));
    }
    None
}

fn build_c_cpp(target: &Path, level: u8, steps: &mut Vec<StepResult>, warnings: &mut Vec<String>) -> Option<String> {
    let mut compile_succeeded = false;
    if target.join("CMakeLists.txt").is_file() {
        let configure_step = run_step(
            "CMake yapılandırma",
            "cmake",
            target,
            "cmake",
            &["-S", ".", "-B", "build", "-DCMAKE_BUILD_TYPE=Release"],
        );
        let configure_ok = configure_step.success == Some(true);
        steps.push(configure_step);

        if configure_ok {
            let build_step = run_step("CMake derleme", "cmake", target, "cmake", &["--build", "build", "--config", "Release"]);
            compile_succeeded = build_step.success == Some(true);
            steps.push(build_step);
        } else {
            steps.push(StepResult::note("CMake derleme", "cmake", "Yapılandırma başarısız olduğu için atlandı."));
        }
    } else {
        steps.push(StepResult::note(
            "derleme",
            "gcc/clang",
            "CMakeLists.txt yok; proje-özel bir Makefile/derleme komutu AI ajanı tarafından belirtilmeli.",
        ));
    }

    if !compile_succeeded {
        // bkz. build_rust'taki aynı yorum: başarısız derlemeden sonra
        // `build/` altında eski bir binary varsa onu "güncel çıktı" gibi
        // döndürmemek için burada duruyoruz.
        steps.push(StepResult::note(
            "sembol temizleme (strip)",
            "strip",
            "Derleme başarılı olmadığı için atlandı (build/ altındaki herhangi bir \
             binary ÖNCEKİ bir derlemeden kalma olabilir).",
        ));
        return None;
    }

    if level >= 2 {
        warnings.push(
            "Seviye 2-3: OLLVM/Hikari geçişleri (control-flow flattening, opaque predicates, \
             compile-time string encryption) için LLVM tabanlı özel bir derleyici fork'u gerekir; \
             bu makinede kurulu değil."
                .to_string(),
        );
    }

    if tool_available("strip") {
        if let Some(artifact) = find_newest_file(&target.join("build"), &["exe", ""]) {
            let display = artifact.display().to_string();
            steps.push(run_step("sembol temizleme (strip)", "strip", target, "strip", &[artifact.to_str().unwrap_or_default()]));
            return Some(display);
        }
    } else {
        steps.push(StepResult::missing("sembol temizleme (strip)", "strip", "binutils kurulumuyla gelir."));
    }
    None
}

/// Giriş noktası dosyasını belirler: önce yaygın adları (`main.py`, `app.py`,
/// `__main__.py`) dener, yoksa kök dizindeki tek bir `.py` dosyasını kullanır.
/// Birden fazla aday varsa (ve belirgin bir giriş yoksa) `None` döner —
/// yanlış dosyayı tahmin edip derlemeye çalışmak yerine açıkça bildirmek için.
fn find_python_entry(target: &Path) -> Option<PathBuf> {
    for candidate in ["main.py", "app.py", "__main__.py"] {
        let p = target.join(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    let py_files: Vec<PathBuf> = std::fs::read_dir(target)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("py"))
        .collect();
    if py_files.len() == 1 {
        py_files.into_iter().next()
    } else {
        None
    }
}

fn build_python(target: &Path, steps: &mut Vec<StepResult>, warnings: &mut Vec<String>) -> Option<String> {
    let Some(entry) = find_python_entry(target) else {
        steps.push(StepResult::note(
            "Nuitka native derleme",
            "nuitka",
            "Giriş noktası dosyası belirlenemedi (main.py/app.py/__main__.py yok ve kökte \
             birden fazla .py dosyası var). AI ajanının hangi dosyanın giriş noktası \
             olduğunu belirtmesi gerekir.",
        ));
        return None;
    };
    let entry_name = entry.file_name().and_then(|n| n.to_str()).unwrap_or("main.py").to_string();

    let nuitka_ok = tool_available("nuitka") || Command::new("python").args(["-m", "nuitka", "--version"]).current_dir(target).output().map(|o| o.status.success()).unwrap_or(false);
    if nuitka_ok {
        let step = run_step(
            "Nuitka native derleme (.pyc bırakmadan)",
            "nuitka",
            target,
            "python",
            &["-m", "nuitka", "--standalone", "--assume-yes-for-downloads", "--remove-output", entry_name.as_str()],
        );
        let success = step.success;
        steps.push(step);
        if success == Some(true) {
            let dist_dir_name = format!("{}.dist", entry_name.trim_end_matches(".py"));
            return find_newest_file(&target.join(dist_dir_name), &["exe", ""]).map(|p| p.display().to_string());
        }
    } else {
        steps.push(StepResult::missing(
            "Nuitka native derleme",
            "nuitka",
            "`pip install nuitka` (C derleyicisi de gerekir: MSVC veya MinGW gcc).",
        ));
        warnings.push("Nuitka olmadan Python betiği yalnızca .pyc/zipapp seviyesinde korunabilir, native binary üretilemez.".to_string());
    }
    None
}

/// `package.json`'ın `main` alanını veya yaygın `index.*` adlarını dener.
fn find_js_entry(target: &Path) -> Option<PathBuf> {
    if let Ok(contents) = std::fs::read_to_string(target.join("package.json")) {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&contents) {
            if let Some(main) = json.get("main").and_then(|v| v.as_str()) {
                let p = target.join(main);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    for candidate in ["index.js", "index.ts", "index.mjs", "index.cjs"] {
        let p = target.join(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn build_js_ts(target: &Path, steps: &mut Vec<StepResult>, warnings: &mut Vec<String>) -> Option<String> {
    let Some(entry) = find_js_entry(target) else {
        steps.push(StepResult::note(
            "javascript-obfuscator",
            "npx",
            "Giriş dosyası belirlenemedi (package.json 'main' alanı yok ve index.js/ts/mjs/cjs da yok).",
        ));
        return None;
    };

    // Önce zaten kurulu olan `javascript-obfuscator` binary'sini doğrudan
    // kullan (ağ erişimi yok, tedarik zinciri riski yok). Yalnızca o yoksa,
    // `npx --yes` ile npm registry'sinden anlık indirip çalıştırmaya düşer
    // — bu durumu `warnings`'e açıkça yazıyoruz, çünkü bu üçüncü taraf bir
    // paketi onay almadan indirip çalıştırmak demektir (red-team/güvenlik
    // incelemesinde işaretlenen "fetch-and-execute" riski).
    let direct_available = tool_available("javascript-obfuscator");
    let npx_program = if tool_available("npx.cmd") { Some("npx.cmd") } else if tool_available("npx") { Some("npx") } else { None };

    let (program, uses_npx) = if direct_available {
        ("javascript-obfuscator", false)
    } else if let Some(npx) = npx_program {
        warnings.push(
            "javascript-obfuscator yerelde kurulu değil; `npx --yes` ile npm \
             registry'sinden ANLIK İNDİRİLİP ÇALIŞTIRILACAK. Tedarik zinciri \
             riskini kabul etmiyorsanız önce `npm install -g javascript-obfuscator` \
             ile kendiniz kurup tekrar deneyin."
                .to_string(),
        );
        (npx, true)
    } else {
        steps.push(StepResult::missing(
            "javascript-obfuscator",
            "npx",
            "Node.js (npm ile birlikte gelir) kurulumu gerekir: https://nodejs.org",
        ));
        return None;
    };

    let entry_str = entry.to_str().unwrap_or_default().to_string();
    let out_name = format!(
        "{}.obf.js",
        entry.file_stem().and_then(|s| s.to_str()).unwrap_or("out")
    );

    let mut args: Vec<&str> = Vec::new();
    if uses_npx {
        args.push("--yes");
        args.push("javascript-obfuscator");
    }
    args.extend_from_slice(&[
        &entry_str,
        "--output",
        &out_name,
        "--control-flow-flattening",
        "true",
        "--string-array",
        "true",
        "--dead-code-injection",
        "true",
    ]);

    let step = run_step(
        "javascript-obfuscator (control-flow flattening + dead code + string array)",
        "javascript-obfuscator",
        target,
        program,
        &args,
    );
    let success = step.success;
    steps.push(step);

    warnings.push(
        "Bytenode (V8 bytecode) veya QuickJS'e gömme ve Electron ASAR şifreleme/DevTools kilidi \
         adımları bu sürümde otomatik çalıştırılmıyor."
            .to_string(),
    );

    let out_path = target.join(&out_name);
    if success == Some(true) && out_path.is_file() {
        Some(out_path.display().to_string())
    } else {
        None
    }
}

/// `bin/Release/<tfm>/publish/` altındaki en yeni `.exe`'yi (yoksa `.dll`'yi) bulur.
/// `<tfm>` (ör. `net8.0`) sabit kodlanmadı; `bin/Release` altındaki ilk alt dizin kullanılır.
fn find_dotnet_publish_output(target: &Path) -> Option<PathBuf> {
    let release_dir = target.join("bin").join("Release");
    let tfm_dir = std::fs::read_dir(&release_dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())?;
    let publish_dir = tfm_dir.join("publish");
    find_newest_file(&publish_dir, &["exe"]).or_else(|| find_newest_file(&publish_dir, &["dll"]))
}

fn build_dotnet(target: &Path, steps: &mut Vec<StepResult>, warnings: &mut Vec<String>) -> Option<String> {
    if tool_available("dotnet") {
        let step = run_step("dotnet publish (Release)", "dotnet", target, "dotnet", &["publish", "-c", "Release"]);
        let success = step.success;
        steps.push(step);
        if success == Some(true) {
            warnings.push(
                "Native AOT (`dotnet publish -p:PublishAot=true`) veya ConfuserEx/Obfuscar \
                 proje-özel ayar (.csproj/ConfuserEx config) gerektirdiği için otomatik eklenmedi; \
                 AI ajanı projeye uygun bayrakları ekleyip bu adımı tekrar tetikleyebilir."
                    .to_string(),
            );
            return find_dotnet_publish_output(target).map(|p| p.display().to_string());
        }
    } else {
        steps.push(StepResult::missing("dotnet publish", "dotnet", ".NET SDK: https://dotnet.microsoft.com/download"));
    }
    None
}

fn build_unity(steps: &mut Vec<StepResult>, warnings: &mut Vec<String>) {
    steps.push(StepResult {
        name: "IL2CPP dönüşümü".to_string(),
        tool: "Unity Editor (batchmode)".to_string(),
        available: false,
        executed: false,
        success: None,
        detail: "Unity projeleri yalnızca kurulu Unity Editor'ün `-batchmode -executeMethod` \
                 ile tetiklenmesiyle derlenebilir; bu bir CLI aracı değil, GUI/lisanslı bir \
                 editör kurulumu gerektirir ve bu ortamda otomatikleştirilemez."
            .to_string(),
    });
    warnings.push(
        "Unity/IL2CPP ve ardından gelen OLLVM hattı için Unity Editor'ün o proje sürümüyle \
         kurulu olması ve `Build Settings`'in IL2CPP'ye ayarlı olması gerekir."
            .to_string(),
    );
}

/// `target` dizinini koruma seviyesine göre derler. Senkron/IO+CPU yoğun
/// olduğundan çağıran taraf `tokio::task::spawn_blocking` kullanmalıdır.
pub fn run(target: &Path, level: u8, _out: Option<&Path>) -> Result<BuildReport> {
    if !target.exists() {
        anyhow::bail!("Hedef yol bulunamadı: {}", target.display());
    }
    let lang = language::detect(target);
    let mut steps = Vec::new();
    let mut warnings = Vec::new();

    let output_artifact = match lang {
        Language::Rust => build_rust(target, level, &mut steps, &mut warnings),
        Language::CCpp => build_c_cpp(target, level, &mut steps, &mut warnings),
        Language::Python => build_python(target, &mut steps, &mut warnings),
        Language::JavaScriptTypeScript => build_js_ts(target, &mut steps, &mut warnings),
        Language::CSharpDotnet => build_dotnet(target, &mut steps, &mut warnings),
        Language::UnityCSharp => {
            build_unity(&mut steps, &mut warnings);
            None
        }
        Language::Unknown => {
            warnings.push(
                "Dil algılanamadı (Cargo.toml / package.json / *.csproj / pyproject.toml / \
                 CMakeLists.txt gibi bilinen bir işaret dosyası bulunamadı)."
                    .to_string(),
            );
            None
        }
    };

    Ok(BuildReport {
        target: target.display().to_string(),
        language: lang.as_str(),
        level,
        steps,
        output_artifact,
        warnings,
    })
}

pub fn run_path_str(target: &str, level: u8, out: Option<&str>) -> Result<BuildReport> {
    run(Path::new(target), level, out.map(Path::new))
}
