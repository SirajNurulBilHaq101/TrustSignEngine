//! Mode B — temukan QR yang ditempel pengguna di dalam PDF.
//!
//! Word/Excel menyimpan gambar QR yang ditempel sebagai *image XObject*
//! (biasanya FlateDecode atau DCTDecode/JPEG). Setiap gambar di setiap halaman
//! didekode ke abu-abu lalu dipindai. Jika QR terlalu terkompresi sehingga
//! tidak terbaca, pengguna diminta mengekspor ulang dengan kualitas tinggi.

use crate::DocsError;
use crate::qr::{decode_luma, parse_slot_url};
use lopdf::{Document, Object};
use ts_types::SlotId;

/// Batas piksel per gambar (mencegah *decompression bomb*).
const MAX_PIXELS: usize = 40_000_000;
/// Batas jumlah gambar yang dipindai per dokumen.
const MAX_IMAGES: usize = 200;

/// Semua teks QR yang terbaca di PDF (urutan halaman, tanpa duplikat).
pub fn find_qr_texts(pdf: &[u8]) -> Result<Vec<String>, DocsError> {
    let doc = Document::load_mem(pdf)?;
    let mut out: Vec<String> = Vec::new();
    let mut scanned = 0usize;
    for (_, page_id) in doc.get_pages() {
        let Ok(images) = doc.get_page_images(page_id) else {
            continue;
        };
        for img in images {
            scanned += 1;
            if scanned > MAX_IMAGES {
                return Ok(out);
            }
            if let Some((w, h, luma)) = image_to_luma(&doc, &img) {
                for text in decode_luma(w, h, &luma) {
                    if !out.contains(&text) {
                        out.push(text);
                    }
                }
            }
        }
    }
    Ok(out)
}

/// SlotId dari semua QR TrustSign yang valid untuk `verify_base`.
/// Juga mengembalikan jumlah QR lain yang tampak seperti URL slot TrustSign
/// tetapi tidak valid (mis. domain tiruan) — pemanggil sebaiknya menolak dokumen.
pub fn find_slots(pdf: &[u8], verify_base: &str) -> Result<(Vec<SlotId>, Vec<String>), DocsError> {
    let mut slots = Vec::new();
    let mut suspicious = Vec::new();
    for text in find_qr_texts(pdf)? {
        match parse_slot_url(&text, verify_base) {
            Some(s) => {
                if !slots.contains(&s) {
                    slots.push(s);
                }
            }
            None if text.to_ascii_lowercase().contains("/s/")
                || text.to_ascii_lowercase().contains("trustsign") =>
            {
                suspicious.push(text)
            }
            None => {} // QR lain (mis. QRIS) diabaikan
        }
    }
    Ok((slots, suspicious))
}

fn image_to_luma(
    doc: &Document,
    img: &lopdf::xobject::PdfImage<'_>,
) -> Option<(usize, usize, Vec<u8>)> {
    let w = usize::try_from(img.width).ok()?;
    let h = usize::try_from(img.height).ok()?;
    if w == 0 || h == 0 || w.checked_mul(h)? > MAX_PIXELS {
        return None;
    }
    let filters = img.filters.clone().unwrap_or_default();

    if filters.iter().any(|f| f == "DCTDecode") {
        // JPEG: data mentah adalah berkas JPEG (asumsi DCT filter terakhir/tunggal).
        let decoded =
            image::load_from_memory_with_format(img.content, image::ImageFormat::Jpeg).ok()?;
        let l = decoded.to_luma8();
        return Some((l.width() as usize, l.height() as usize, l.into_raw()));
    }
    if filters.iter().any(|f| f != "FlateDecode") {
        return None; // JBIG2, CCITT, JPX: tidak didukung di MVP
    }

    let stream = doc.get_object(img.id).ok()?.as_stream().ok()?;
    let data = if filters.is_empty() {
        stream.content.clone()
    } else {
        stream
            .decompressed_content_with_limit(MAX_PIXELS * 4)
            .ok()?
    };
    let bpc = img.bits_per_component.unwrap_or(8);
    let pixels = w * h;

    match bpc {
        8 => {
            let comps = match img.color_space.as_deref() {
                Some("DeviceGray") | Some("CalGray") => 1,
                Some("DeviceRGB") | Some("CalRGB") => 3,
                Some("DeviceCMYK") => 4,
                _ => data.len() / pixels, // ICCBased dll.: tebak dari panjang data
            };
            if !(1..=4).contains(&comps) || data.len() < pixels * comps {
                return None;
            }
            let luma = (0..pixels)
                .map(|i| {
                    let p = &data[i * comps..(i + 1) * comps];
                    match comps {
                        1 => p[0],
                        3 => {
                            ((p[0] as u32 * 299 + p[1] as u32 * 587 + p[2] as u32 * 114) / 1000)
                                as u8
                        }
                        4 => {
                            255 - ((p[0] as u32 + p[1] as u32 + p[2] as u32) / 3)
                                .max(p[3] as u32)
                                .min(255) as u8
                        }
                        _ => p[0],
                    }
                })
                .collect();
            Some((w, h, luma))
        }
        1 => {
            // 1 bit per piksel (DeviceGray / ImageMask): 0 = hitam.
            let row = w.div_ceil(8);
            if data.len() < row * h {
                return None;
            }
            let invert = matches!(stream.dict.get(b"ImageMask"), Ok(Object::Boolean(true)));
            let luma = (0..pixels)
                .map(|i| {
                    let (x, y) = (i % w, i / w);
                    let bit = (data[y * row + x / 8] >> (7 - (x % 8))) & 1;
                    let white = (bit == 1) ^ invert;
                    if white { 255 } else { 0 }
                })
                .collect();
            Some((w, h, luma))
        }
        _ => None,
    }
}
