# shield-cli

AI ajanlarının (Claude Code, Codex CLI, Cursor) proje geliştirirken/derlerken
çağırabileceği, tek binary olarak çalışan çok katmanlı **kod koruma, şifreleme
ve AI-dirençli tersine mühendislik önleme** aracı.

> **Durum:** Adım 1-4 tamamlandı (ilk uygulanabilir sürüm).
> - `analyze_attack_surface` ve `audit_binary` gerçek tarama/denetim mantığıyla çalışır
>   (bkz. `src/analysis/`): dosya gezinme + regex tabanlı sır/lisans/kripto tespiti,
>   Shannon entropi (genel + blok bazlı), ASCII/UTF-16LE string çıkarımı,
>   ELF/PE/Mach-O sembol tablosu analizi (`goblin`).
> - `build_hardened` (bkz. `src/pipeline/`) dili algılar (Rust/C-C++/Python/
>   JS-TS/.NET/Unity) ve o dil için **gerçekten mevcut olan** araçları
>   (`cargo`, `cmake`, `nuitka`, `npx`, `dotnet`, `strip`) çalıştırır; eksik
>   araçları "atlandı + kurulum ipucu" olarak raporlar, sahte başarı üretmez.
> - `inject_protection_markers` (bkz. `src/markers/`) yalnızca `.rs` dosyaları
>   için `syn`/`prettyplease` ile AST düzeyinde çalışır: işaretli fonksiyonların
>   başına `shield_runtime::checkpoint();` ekler ve yanına, sabit bir "anahtar
>   tohumu"ndan anahtar türeten, XOR tabanlı bir string şifreleme modülü
>   (`shield_runtime.rs`) üretir. **Bilinçli olarak YOK:** debugger/ptrace
>   tespiti, "ihlalde kendiliğinden bir şeyi durdurma" — bkz. "Tasarım kararı".
>   Diğer diller için dosya değiştirilmez, elle eklenecek satır önerilir.
> - `init-skill` gerçek `SKILL.md` + `.mcp.json` üretir (çalışan binary'nin
>   tam yolunu otomatik bulur).

## Çalışma modları

```
shield-cli build --target <path> --level <1-3>   # Doğrudan CLI kullanımı
shield-cli mcp                                    # stdio üzerinden MCP sunucusu
shield-cli init-skill [--path <dir>]              # SKILL.md / .mcp.json üretimi
```

## MCP araçları (`shield-cli mcp`)

| Araç | Amaç |
|---|---|
| `analyze_attack_surface` | Gömülü anahtar/lisans/kripto bloklarını tarar, JSON rapor döner |
| `inject_protection_markers` | (Yalnızca `.rs`) İşaretli fonksiyonlara bütünlük-kontrolü çağrısı + anahtar-türetmeli string şifreleme modülü ekler |
| `build_hardened` | Dili algılar, mevcut araçlarla (cargo/cmake/nuitka/npx/dotnet/strip) derler |
| `audit_binary` | Çıktıyı strings/sembol/entropi analiziyle denetler |

Sunucu, MCP stdio taşımasını kullanır: her mesaj tek satırlık JSON-RPC 2.0
nesnesidir, stdin'den okunur, stdout'a yazılır. Tüm teşhis logları stderr'e
gider — stdout yalnızca protokol mesajları için ayrılmıştır.

## Derleme

```
cargo build --release
```

Rust toolchain gerektirir. `x86_64-pc-windows-msvc` hedefi Visual Studio
Build Tools (C++ bileşeni) ister; onsuz bu makinede olduğu gibi
`stable-x86_64-pc-windows-gnu` + MinGW-w64 (`gcc`) ile de sorunsuz derlenir:

```
rustup toolchain install stable-x86_64-pc-windows-gnu
rustup default stable-x86_64-pc-windows-gnu
cargo build --release   # debug: 71 MB (DWARF), release: ~2.8 MB (LTO+strip)
cargo test               # 4/4 geçer (src/analysis/common.rs birim testleri)
```

## Tasarım kararı: `inject_protection_markers` neden anti-debug *değil*

Orijinal tasarımda "debugger/ptrace tespiti + context-flooding" gibi
"tespit-et-ve-tepki-ver" mekanizmaları da vardı; bilinçli olarak dışarıda
bıraktım. Gerekçe: bu tür mekanizmalar hem kolayca atlanabilir (tek bir dal,
patch'lenince biter) hem de "tespitten kaçınma" ile aynı teknik aileye
girdiğinden amaç dışı kullanımla karıştırılmaya en açık kısım. Onun yerine
veri-bütünlüğü tabanlı bir yaklaşım var: hassas string'ler, kod içermeyen
sabit bir bayt dizisinden türetilen bir anahtarla şifrelenir. Binary'de o
bayt dizisi patch'lenirse türetilen anahtar değişir ve şifreli veri
kendiliğinden bozuk çözülür — kontrol edilip atlanabilecek bir dal yoktur.
Daha az "akıllı" ama daha sağlam ve daha açık şekilde savunma amaçlı.

## Sonraki adımlar (bu ilk sürümün ötesinde)

* OLLVM/Hikari, IL2CPP/ConfuserEx, VMProtect/Themida gibi ağır/lisanslı
  araçlar bu makinede kurulu değil — `build_hardened` bunları gerçek anlamda
  *çalıştırmaz*, yalnızca mevcut olduklarında devreye sokar.
* Bytenode/QuickJS gömme ve Electron ASAR şifreleme otomatik değil.
* `inject_protection_markers`'ın diğer diller (C/C++, Python, JS/TS, C#)
  için gerçek AST tabanlı sürümü yok; yalnızca elle ekleme önerisi döner.

## Doğrulama durumu

`cargo build`, `cargo build --release` ve `cargo test` bu makinede
(GNU toolchain ile) çalıştırıldı: derleme temiz, 6/6 birim testi geçiyor.
MCP sunucusu `shield-cli mcp` olarak başlatılıp elle `initialize`,
`tools/list` ve `tools/call` (dört aracın hepsi için) JSON-RPC istekleri
gönderilerek uçtan uca test edildi:
- `analyze_attack_surface` kendi kaynak ağacında gerçek bir eşleşme buldu.
- `audit_binary` kendi derlenmiş binary'sini tarayıp tutarlı bir `warn` raporu üretti.
- `inject_protection_markers` bir örnek dosyaya enjeksiyon yaptı; üretilen
  `shield_runtime.rs` ayrı bir mini-crate'e kopyalanıp **gerçekten derlenip
  çalıştırıldı** (beklenen çıktıyı verdi).

**`build_hardened` dört dilde gerçek araçlarla uçtan uca test edildi** (Node.js,
Python+Nuitka, .NET SDK bu makineye ayrıca kuruldu):
- **Rust:** kendi projesini `cargo build --release` + `strip` ile derledi.
- **Python:** örnek `.py`'yi Nuitka ile gerçek native `.exe`'ye derledi
  (`.pyc` bırakmadan); çıktı çalıştırıldı, doğru sonuç verdi.
- **JavaScript:** örnek dosyayı `javascript-obfuscator` ile control-flow
  flattening + string-array + dead-code-injection uygulayarak kararttı;
  karartılmış dosya Node ile çalıştırıldı, doğru sonuç verdi.
- **.NET:** örnek konsol projesini `dotnet publish -c Release` ile derledi,
  üretilen `.exe` çalıştırıldı, doğru sonuç verdi.
- **Unity/IL2CPP ve VMProtect/Themida test edilmedi** (Unity Editor kurulumu
  GUI/lisans gerektirir, VMProtect/Themida ücretli — bu makinede yok).

## Güvenlik modeli (otomatik incelemeye yanıt)

Commit sonrası otomatik güvenlik taraması üç bulgu işaretledi; aşağıda her
biri ele alınıyor:

1. **"`build_hardened`, `target` üzerinde `cargo`/`cmake`/`dotnet`/`nuitka`
   çalıştırıyor — rastgele kod çalıştırma riski."** shield-cli bir **yerel
   CLI/stdio-MCP aracıdır**, uzaktan erişilebilir bir servis değil: onu
   çağıran taraf (kullanıcı veya onun AI ajanı) zaten `target` dizininde
   dosya okuma/yazma ve shell erişimine sahiptir — isterse `cargo build`'i
   doğrudan kendisi de çalıştırabilir. Burada aşılan bir yetki sınırı yoktur;
   `build_hardened` sadece zaten mevcut olan bir yeteneği otomatikleştirir.
   Bu araç **asla** üçüncü bir tarafın yükleyip çalıştırdığı, kendi
   seçmediği bir `target` üzerinde (ör. bir web servisinin arka ucunda)
   kullanılmamalıdır — bu kullanım amacı dışıdır ve dokümante edilmiştir.
2. **"`npx --yes javascript-obfuscator` ve Nuitka'nın `--assume-yes-for-downloads`'ı
   onaysız ağ indirme+çalıştırma riski taşıyor."** Gerçek ve düzeltildi:
   `build_js_ts` artık önce yerelde kurulu `javascript-obfuscator`
   binary'sini (ağ erişimi yok) tercih ediyor; yalnızca o yoksa `npx --yes`'e
   düşüyor ve bu durumda **`warnings` listesine açıkça** "npm registry'den
   anlık indirilip çalıştırılacak" uyarısı ekliyor (bkz. `build_js_ts`).
   Nuitka'nın `--assume-yes-for-downloads`'ı farklı bir kategori: npm
   registry'sinden rastgele bir paket değil, Nuitka'nın kendi resmi,
   checksum doğrulamalı derleyici indirmesidir — kabul edilen bir risk
   olarak bırakıldı, ama bu da README'de (Hatalar bölümü) zaten belirtilmişti.
3. **"`inject_protection_markers`'ın dosya yazmaları doğrulanmamış/kapsam
   dışına taşabilir."** İncelendi: yazma kapsamı zaten dar — yalnızca
   çağıranın verdiği TEK dosyanın bulunduğu dizinde, sabit iki dosya adına
   (`shield_runtime.rs`, `main.rs`/`lib.rs`) dokunuluyor; `target`'ın
   ötesine giden bir genişleme yok. Bu artık `src/markers/inject.rs`'te
   `ensure_runtime_module`'ün üstüne açık bir yorum olarak da belgelendi.

## Bilinen sınırlamalar

* `analyze_attack_surface` AST değil, regex tabanlı bir heuristiktir: yanlış
  pozitif/negatif üretebilir, bulgular AI ajanı tarafından gözden geçirilmelidir.
* `audit_binary`'nin PE tarafındaki `likely_stripped` heuristiği
  `pe.exports.is_empty() && !debug_data` kuralına dayanır. Normal EXE'lerde
  export tablosu zaten boş olduğundan bu pratikte "CodeView debug dizini var
  mı" sorusuna indirgenir — MinGW/GNU ile DWARF gömülü derlemelerde bu dizin
  boş olabilir, bu yüzden gerçekten sembol içeren bir binary bile
  "stripped" görünebilir (test sırasında gözlemlendi). `suspicious_strings`
  ve entropi uyarıları bu durumda da doğru çalışır; yalnızca sembol-tablosu
  uyarısı bu kenar durumda eksik kalabilir.
* **`inject_protection_markers`'ın `checkpoint()`'i gerçek bir anti-tamper
  kapısı değildir, tasarım gereği.** Kırmızı takım testinde (aşağıya bakın)
  derlenmiş binary'de lisans karşılaştırmasının `je` dalı bulunup `jmp`'e
  çevrilerek lisans kontrolü tamamen atlatıldı. Bu, dokümante edilmiş bir
  sınırlamanın teyididir, yeni bir açık değil: `checkpoint()` kasıtlı olarak
  her zaman `true` döner ve hiçbir kontrol akışı kararını etkilemez (bkz.
  "Tasarım kararı"). Gerçek koruma yalnızca **şifrelenmiş veriye** uygulanır
  (`shield_runtime::encrypt`/`decrypt`), kontrol akışına değil — bu yüzden
  "lisans kontrolünü koru" isteyen bir kullanıcı, kontrolün SONUCUNU değil,
  kontrolün geçmesiyle açığa çıkan VERİYİ (ör. premium içerik) şifrelemelidir.
  Bu ayrım AI ajanına ve kullanıcıya açıkça anlatılmalı.

## Kırmızı takım testi (shield-cli'nin kendi kendini sınaması)

`C:\Users\cemal\shield-cli-redteam\sample_app` içinde bilerek savunmasız
bırakılmış bir örnek Rust uygulaması (düz metin API anahtarı, düz metin
lisans kontrolü, düz metin "premium" mesajı) üzerinde shield-cli'nin dört
aracı da uçtan uca denendi ve ardından sonucu kırmaya çalışıldı. Bulunan ve
düzeltilen üç gerçek hata:

1. **`analyze_attack_surface` tipli sabit tanımlarını kaçırıyordu.**
   `const API_KEY: &str = "sk_live_...";` gibi Rust/TS/Python'un tip
   belirteçli söz dizimi (`isim: Tip = değer`), regex'in beklediği
   `isim = değer` kalıbını bozuyordu. `RE_GENERIC_SECRET_ASSIGN`,
   `RE_HEX_KEY_ASSIGN`, `RE_IV_ASSIGN`'a isteğe bağlı bir tip-belirteci grubu
   eklenerek düzeltildi (bkz. `src/analysis/attack_surface.rs`).
2. **`build_hardened`, derleme BAŞARISIZ olduğunda bile `target/release`
   altında önceki bir derlemeden kalan eski binary'yi bulup `strip`
   uygulayıp "başarılı çıktı" gibi döndürüyordu** (`build_rust` ve
   `build_c_cpp`). Artık derleme adımının gerçek başarı/başarısızlık durumu
   kontrol ediliyor; başarısızsa `output_artifact` döndürülmüyor ve adım
   açıkça "atlandı, eski olabilir" notuyla işaretleniyor.
3. **`audit_binary`, değerin kendisi tanıdık bir servis-anahtarı biçiminde
   olsa bile metninde "secret"/"api_key" gibi bir anahtar kelime geçmeyen
   sırları kaçırıyordu** — şifrelenmemiş bir Stripe tarzı anahtar
   (`sk_live_...`) binary'de düz metin kaldığı hâlde raporlanmadı. Bilinen
   servis-anahtarı biçimleri (AWS, Stripe, Slack, Bearer, PEM başlığı) ve
   genel bir "yüksek entropili, boşluksuz, uzun" sezgisi eklenerek
   düzeltildi (`src/analysis/binary_audit.rs`).

**Gerçek kırma denemesi (disassemble + binary patch, `objdump` ile):**
derlenmiş, stripped `sample_app.exe`'de lisans karşılaştırmasının derlendiği
`je` dalı bulunup 1 baytlık fark ile koşulsuz `jmp`'e çevrildi; sonuç: **14
karakterlik herhangi bir yanlış anahtarla lisans kontrolü tamamen atlatıldı**
ve şifre çözülmüş premium mesaj göründü — yukarıdaki bilinen sınırlamanın
pratikte de geçerli olduğunu doğruladı. Ardından `KEY_SEED` dizisinin tek bir
baytı XOR'landı: bu kez lisans kontrolü (şifrelemeye bağlı olmadığı için)
etkilenmedi ama **şifrelenmiş premium mesaj çöp baytlara dönüştü** —
tasarımın iddia ettiği "veriye patch = veri kendiliğinden bozulur" davranışı
pratikte de doğrulandı.
