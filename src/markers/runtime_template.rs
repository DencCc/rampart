//! `shield_runtime` modülü için hedef projeye yazılacak şablon metni.
//!
//! Bilinçli olarak NE YAPMADIĞINI belirtmek önemli: bu modül debugger/ptrace
//! tespiti yapmaz, bir ihlal durumunda kendiliğinden hiçbir şeyi sonlandırmaz
//! veya bozmaz. Yaptığı tek şey: sabit, anlamsız bir "anahtar tohumu"ndan bir
//! anahtar akışı türetip bununla veri şifrelemek/çözmek. Binary'de bu tohum
//! baytları patch'lenirse türetilen anahtar değişir ve o anahtarla şifrelenmiş
//! her değer kendiliğinden bozuk çözülür — kontrol edilip atlanabilecek bir
//! "if debugger then skip" dalı yoktur. Entegre eden geliştirici, `checkpoint()`
//! sonucunu (veya `decrypt()`'in ürettiği çöp veriyi) ne yapacağına kendisi karar verir.

pub const RUNTIME_MODULE_FILENAME: &str = "shield_runtime.rs";

pub const RUNTIME_MODULE_SOURCE: &str = r#"//! shield-cli `inject_protection_markers` tarafından üretildi.
//! Bu dosyayı elle düzenleyebilirsiniz; yeniden üretim üzerine yazar.
//!
//! Sağladığı şey: sabit bir "anahtar tohumu" baytından türetilen bir anahtar
//! akışıyla simetrik (XOR) şifreleme/çözme. Debugger tespiti YOKTUR, bir ihlalde
//! kendiliğinden hiçbir şeyi durdurmaz/bozmaz — `checkpoint()`'in true/false
//! sonucuna göre ne yapılacağına çağıran kod karar verir.
//!
//! Neden işe yarar: `KEY_SEED` kod değil, salt veridir. Biri derlenmiş
//! binary'de bu baytları (ör. bir lisans kontrolünü atlatmak için) patch'lerse,
//! aşağıdan türetilen anahtar da değişir; bu anahtarla `encrypt()` edilmiş her
//! değer artık yanlış çözülür. Yani saldırgan "hangi dalı patch'lemeliyim"
//! sorusuna tek bir cevap bulamaz: koruma kod akışında değil, veri bütünlüğünde.

#![allow(dead_code)]

/// Anlamsız, sabit anahtar tohumu — kod değil, veri. Build başına farklı
/// üretmek isterseniz bu diziyi değiştirin (ve `encrypt()` ile şifrelenmiş
/// tüm değerleri yeniden üretin).
static KEY_SEED: [u8; 32] = [
    0x4b, 0x9e, 0x11, 0x7c, 0xa3, 0x5d, 0x88, 0x02, 0xf1, 0x6a, 0x3e, 0x90, 0xc7, 0x24, 0xb5, 0x1f,
    0x7d, 0xaa, 0x03, 0xe8, 0x56, 0x19, 0xcc, 0x44, 0x9b, 0x2e, 0x81, 0x37, 0x60, 0xd4, 0xf2, 0x0b,
];

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// `KEY_SEED`'den `len` baytlık bir anahtar akışı türetir.
fn derive_key(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter: u64 = 0;
    while out.len() < len {
        let mut buf = KEY_SEED.to_vec();
        buf.extend_from_slice(&counter.to_le_bytes());
        out.extend_from_slice(&fnv1a_64(&buf).to_le_bytes());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// Simetrik şifreleme/çözme (XOR akış şifresi). `encrypt` ve `decrypt` aynı
/// işlemdir; isim okunabilirlik içindir.
pub fn encrypt(plaintext: &[u8]) -> Vec<u8> {
    let key = derive_key(plaintext.len());
    plaintext.iter().zip(key.iter()).map(|(p, k)| p ^ k).collect()
}

pub fn decrypt(ciphertext: &[u8]) -> Vec<u8> {
    encrypt(ciphertext) // XOR kendi tersidir.
}

/// `inject_protection_markers`'ın işaretlediği fonksiyonların başına enjekte
/// edilen çağrı. Varsayılan olarak her zaman `true` döner (debugger tespiti
/// YOK); yalnızca bir "bu fonksiyon korumalı" işareti ve ileride gerçek bir
/// bütünlük kontrolü eklemek isteyenler için tek bir entegrasyon noktasıdır.
pub fn checkpoint() -> bool {
    true
}
"#;
