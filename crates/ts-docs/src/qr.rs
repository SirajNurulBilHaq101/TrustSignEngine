//! QR slot tanda tangan.
//!
//! Isi QR selalu `<base>/s/<SlotId>`, mis. `https://verify.trustsign.id/s/0K4…`.
//! QR yang mengarah ke domain lain TIDAK dianggap QR TrustSign (proteksi
//! terhadap QR palsu / phishing, matriks keabsahan skenario 5).

use crate::DocsError;
use image::{ImageBuffer, Luma};
use qrcode::{Color, EcLevel, QrCode};
use ts_types::SlotId;
use ts_types::id::ID_TEXT_LEN;

/// Tingkat koreksi kesalahan Q (≈25%): tahan kompresi saat diekspor dari Word.
pub const EC_LEVEL: EcLevel = EcLevel::Q;
/// Margin putih di sekeliling QR (modul), sesuai standar ISO/IEC 18004.
pub const QUIET_ZONE: usize = 4;

fn normalize_base(base: &str) -> &str {
    base.trim_end_matches('/')
}

/// URL verifikasi untuk satu slot.
pub fn slot_url(base: &str, slot: &SlotId) -> String {
    format!("{}/s/{}", normalize_base(base), slot)
}

/// Ambil SlotId dari teks QR. Hanya diterima jika awalan PERSIS `<base>/s/`
/// (skema dan host tidak peka huruf besar/kecil) dan diikuti tepat satu ID.
pub fn parse_slot_url(text: &str, base: &str) -> Option<SlotId> {
    let prefix = format!("{}/s/", normalize_base(base));
    let text = text.trim();
    if text.len() != prefix.len() + ID_TEXT_LEN {
        return None;
    }
    let (head, id) = text.split_at(prefix.len());
    if !head.eq_ignore_ascii_case(&prefix) {
        return None;
    }
    id.parse().ok()
}

/// Matriks modul QR (true = hitam), termasuk quiet zone.
pub struct QrMatrix {
    pub size: usize,
    pub dark: Vec<bool>,
}

pub fn qr_matrix(text: &str) -> Result<QrMatrix, DocsError> {
    let code = QrCode::with_error_correction_level(text.as_bytes(), EC_LEVEL)
        .map_err(|e| DocsError::Qr(e.to_string()))?;
    let w = code.width();
    let colors = code.to_colors();
    let size = w + 2 * QUIET_ZONE;
    let mut dark = vec![false; size * size];
    for y in 0..w {
        for x in 0..w {
            if colors[y * w + x] == Color::Dark {
                dark[(y + QUIET_ZONE) * size + x + QUIET_ZONE] = true;
            }
        }
    }
    Ok(QrMatrix { size, dark })
}

/// Piksel abu-abu 8 bit (0 = hitam, 255 = putih), `scale` piksel per modul.
pub fn qr_luma(text: &str, scale: usize) -> Result<(usize, Vec<u8>), DocsError> {
    let m = qr_matrix(text)?;
    let px = m.size * scale;
    let mut buf = vec![255u8; px * px];
    for y in 0..px {
        for x in 0..px {
            if m.dark[(y / scale) * m.size + x / scale] {
                buf[y * px + x] = 0;
            }
        }
    }
    Ok((px, buf))
}

/// Gambar PNG QR (untuk Mode B: ditempel pengguna di Word/Excel).
/// Resolusi tinggi (12 px/modul) agar tetap terbaca setelah kompresi.
pub fn qr_png(text: &str) -> Result<Vec<u8>, DocsError> {
    let (px, buf) = qr_luma(text, 12)?;
    let img: ImageBuffer<Luma<u8>, Vec<u8>> = ImageBuffer::from_raw(px as u32, px as u32, buf)
        .ok_or_else(|| DocsError::Image("buffer".into()))?;
    let mut out = std::io::Cursor::new(Vec::new());
    img.write_to(&mut out, image::ImageFormat::Png)
        .map_err(|e| DocsError::Image(e.to_string()))?;
    Ok(out.into_inner())
}

/// Baca semua QR dari gambar abu-abu.
pub fn decode_luma(width: usize, height: usize, pixels: &[u8]) -> Vec<String> {
    if width == 0 || height == 0 || pixels.len() < width * height {
        return Vec::new();
    }
    let mut img =
        rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| pixels[y * width + x]);
    img.detect_grids()
        .into_iter()
        .filter_map(|g| g.decode().ok().map(|(_, s)| s))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "https://verify.trustsign.id";

    #[test]
    fn url_bolak_balik() {
        let s = SlotId::random();
        let url = slot_url(BASE, &s);
        assert_eq!(parse_slot_url(&url, BASE), Some(s));
        assert_eq!(
            parse_slot_url(&url, "https://verify.trustsign.id/"),
            Some(s)
        );
        assert_eq!(
            parse_slot_url(&url.to_uppercase().replace("/S/", "/s/"), BASE),
            Some(s)
        );
    }

    #[test]
    fn domain_lain_ditolak() {
        let s = SlotId::random();
        for fake in [
            format!("https://verify.trustsign.id.evil.com/s/{s}"),
            format!("https://verify-trustsign.id/s/{s}"),
            format!("http://verify.trustsign.id/s/{s}"),
            format!("https://verify.trustsign.id/s/{s}?x=1"),
            format!("https://verify.trustsign.id/x/{s}"),
            "https://verify.trustsign.id/s/BUKANIDYANGVALIDXXXXXXXXXX".to_string(),
        ] {
            assert_eq!(parse_slot_url(&fake, BASE), None, "{fake}");
        }
    }

    #[test]
    fn png_bisa_dibaca_kembali() {
        let url = slot_url(BASE, &SlotId::random());
        let png = qr_png(&url).unwrap();
        let img = image::load_from_memory(&png).unwrap().to_luma8();
        let found = decode_luma(img.width() as usize, img.height() as usize, img.as_raw());
        assert_eq!(found, vec![url]);
    }
}
