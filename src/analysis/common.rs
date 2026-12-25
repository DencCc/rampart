//! Statik dosya taraması ve binary denetimi arasında paylaşılan yardımcılar:
//! Shannon entropi hesaplama ve yazdırılabilir (ASCII / UTF-16LE) string
//! çıkarımı. Harici `strings`/`file` araçlarına bağımlı olmamak için (AI
//! ajanı sandbox'larında bu araçlar bulunmayabilir) tamamen kendi içimizde
//! uyguluyoruz.

/// Bayt dizisinin Shannon entropisini (bit/bayt, 0.0-8.0 aralığında) hesaplar.
/// Boş girdi için 0.0 döner.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Veriyi `block_size` boyutlu bloklara ayırıp her blok için (ofset, entropi) döner.
/// Son blok eksik olsa bile dahil edilir.
pub fn block_entropies(data: &[u8], block_size: usize) -> Vec<(usize, f64)> {
    if block_size == 0 || data.is_empty() {
        return Vec::new();
    }
    data.chunks(block_size)
        .enumerate()
        .map(|(i, chunk)| (i * block_size, shannon_entropy(chunk)))
        .collect()
}

/// Ardışık yazdırılabilir ASCII (0x20-0x7e) baytlardan oluşan, en az
/// `min_len` uzunluğundaki dizileri (ofset, metin) olarak döner.
pub fn extract_ascii_strings(data: &[u8], min_len: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;

    let flush = |out: &mut Vec<(usize, String)>, start: Option<usize>, end: usize| {
        if let Some(s) = start {
            if end - s >= min_len {
                // Bu aralık zaten yalnızca 0x20..=0x7e baytlarından oluştuğu için UTF-8 olarak geçerlidir.
                let text = String::from_utf8_lossy(&data[s..end]).into_owned();
                out.push((s, text));
            }
        }
    };

    for (i, &b) in data.iter().enumerate() {
        let printable = (0x20..=0x7e).contains(&b);
        if printable {
            if start.is_none() {
                start = Some(i);
            }
        } else {
            flush(&mut out, start, i);
            start = None;
        }
    }
    flush(&mut out, start, data.len());
    out
}

/// Ardışık yazdırılabilir UTF-16LE karakterlerinden (yüksek bayt 0x00,
/// düşük bayt yazdırılabilir ASCII) oluşan, en az `min_len` karakter
/// uzunluğundaki dizileri (ofset, metin) olarak döner. Windows PE
/// binary'lerinde (ör. Native AOT çıktıları) sıkça görülen kodlamadır.
pub fn extract_utf16le_strings(data: &[u8], min_len: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    if data.len() < 2 {
        return out;
    }

    let mut start: Option<usize> = None;
    let mut chars: Vec<char> = Vec::new();
    let mut i = 0usize;

    let flush = |out: &mut Vec<(usize, String)>, start: &mut Option<usize>, chars: &mut Vec<char>| {
        if let Some(s) = *start {
            if chars.len() >= min_len {
                out.push((s, chars.iter().collect()));
            }
        }
        *start = None;
        chars.clear();
    };

    while i + 1 < data.len() {
        let lo = data[i];
        let hi = data[i + 1];
        if hi == 0x00 && (0x20..=0x7e).contains(&lo) {
            if start.is_none() {
                start = Some(i);
            }
            chars.push(lo as char);
            i += 2;
        } else {
            flush(&mut out, &mut start, &mut chars);
            i += 1;
        }
    }
    flush(&mut out, &mut start, &mut chars);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_of_uniform_bytes_is_zero() {
        assert_eq!(shannon_entropy(&[0x41; 100]), 0.0);
    }

    #[test]
    fn entropy_of_empty_is_zero() {
        assert_eq!(shannon_entropy(&[]), 0.0);
    }

    #[test]
    fn ascii_strings_respect_min_len() {
        let data = b"\x00\x00hello\x00world!!\x00\x01";
        let found = extract_ascii_strings(data, 5);
        let texts: Vec<_> = found.iter().map(|(_, s)| s.as_str()).collect();
        assert!(texts.contains(&"hello"));
        assert!(texts.contains(&"world!!"));
    }

    #[test]
    fn utf16le_strings_are_decoded() {
        // "hi" kelimesi UTF-16LE: 'h'=0x68, 'i'=0x69, her biri 0x00 ile.
        let data = [0x68u8, 0x00, 0x69, 0x00, 0x21, 0x00];
        let found = extract_utf16le_strings(&data, 2);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1, "hi!");
    }
}
