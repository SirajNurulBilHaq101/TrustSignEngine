//! Mode A — tempel QR TrustSign (dan teks pendek) ke kolom tanda tangan PDF.
//!
//! Isi halaman asli dibungkus `q … Q` agar perubahan state grafis di dalamnya
//! tidak menggeser posisi QR. QR disisipkan sebagai gambar abu-abu 8 bit
//! (FlateDecode), sehingga tajam di semua ukuran cetak.

use crate::DocsError;
use crate::qr::{qr_luma, slot_url};
use lopdf::{Dictionary, Document, Object, Stream, dictionary};
use ts_types::SlotId;

/// Piksel per modul QR pada gambar yang disisipkan.
const PX_PER_MODULE: usize = 8;
const FONT_RES_NAME: &str = "TSHelv";
const LABEL_FONT_SIZE: f32 = 6.5;

/// Satu QR yang akan ditempel. Koordinat dalam *point* PDF (1/72 inci),
/// dihitung dari pojok **kiri-bawah** halaman.
#[derive(Clone, Debug)]
pub struct Stamp {
    pub slot_id: SlotId,
    /// Nomor halaman, mulai dari 1.
    pub page: u32,
    pub x: f32,
    pub y: f32,
    /// Sisi QR dalam point (mis. 72 = 1 inci ≈ 2,54 cm).
    pub size: f32,
    /// Baris teks kecil di bawah QR (mis. ID singkat, nama, tanggal).
    pub label: Vec<String>,
}

/// Tempel semua `stamps` ke `pdf`. Mengembalikan PDF baru.
pub fn stamp_pdf(pdf: &[u8], verify_base: &str, stamps: &[Stamp]) -> Result<Vec<u8>, DocsError> {
    let mut doc = Document::load_mem(pdf)?;
    let pages = doc.get_pages();
    let mut wrapped = std::collections::BTreeSet::new();

    for s in stamps {
        if !(s.size.is_finite() && s.x.is_finite() && s.y.is_finite())
            || s.size < 20.0
            || s.size > 600.0
        {
            return Err(DocsError::InvalidPlacement);
        }
        let page_id = *pages.get(&s.page).ok_or(DocsError::PageNotFound(s.page))?;

        if wrapped.insert(page_id) {
            wrap_existing_content(&mut doc, page_id)?;
            ensure_font(&mut doc, page_id)?;
        }

        let url = slot_url(verify_base, &s.slot_id);
        let (px, luma) = qr_luma(&url, PX_PER_MODULE)?;
        let mut img = Stream::new(
            dictionary! {
                "Type" => "XObject",
                "Subtype" => "Image",
                "Width" => px as i64,
                "Height" => px as i64,
                "ColorSpace" => "DeviceGray",
                "BitsPerComponent" => 8,
            },
            luma,
        );
        img.compress()?;
        let img_id = doc.add_object(img);
        let name = format!("TSQR{}", s.slot_id);
        doc.add_xobject(page_id, name.as_bytes(), img_id)?;

        let mut content = format!(
            "q {size} 0 0 {size} {x} {y} cm /{name} Do Q\n",
            size = fmt(s.size),
            x = fmt(s.x),
            y = fmt(s.y),
        );
        if !s.label.is_empty() {
            content.push_str(&format!(
                "BT /{FONT_RES_NAME} {fs} Tf 0 g {x} {y} Td {lead} TL\n",
                fs = fmt(LABEL_FONT_SIZE),
                x = fmt(s.x),
                y = fmt(s.y - LABEL_FONT_SIZE - 1.0),
                lead = fmt(LABEL_FONT_SIZE + 1.5),
            ));
            for (i, line) in s.label.iter().take(4).enumerate() {
                if i > 0 {
                    content.push_str("T* ");
                }
                content.push_str(&format!("({}) Tj\n", pdf_string(line)));
            }
            content.push_str("ET\n");
        }
        doc.add_page_contents(page_id, content.into_bytes())?;
    }

    let mut out = Vec::new();
    doc.save_to(&mut out)
        .map_err(|e| DocsError::Pdf(e.to_string()))?;
    Ok(out)
}

fn fmt(v: f32) -> String {
    let s = format!("{v:.2}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Escape string literal PDF; karakter di luar ASCII cetak diganti `?`
/// (font standar Helvetica dengan WinAnsiEncoding).
fn pdf_string(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars().take(80) {
        match c {
            '(' | ')' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            ' '..='~' => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

/// Bungkus isi halaman asli dengan `q … Q`.
fn wrap_existing_content(doc: &mut Document, page_id: lopdf::ObjectId) -> Result<(), DocsError> {
    let page = doc.get_dictionary(page_id)?;
    let mut list: Vec<Object> = match page.get(b"Contents") {
        Ok(Object::Reference(id)) => match doc.get_object(*id) {
            Ok(Object::Array(arr)) => arr.clone(),
            _ => vec![Object::Reference(*id)],
        },
        Ok(Object::Array(arr)) => arr.clone(),
        _ => vec![],
    };
    let open = doc.add_object(Stream::new(Dictionary::new(), b"q\n".to_vec()));
    let close = doc.add_object(Stream::new(Dictionary::new(), b"\nQ\n".to_vec()));
    list.insert(0, Object::Reference(open));
    list.push(Object::Reference(close));
    doc.get_object_mut(page_id)
        .and_then(Object::as_dict_mut)?
        .set("Contents", list);
    Ok(())
}

/// Daftarkan font Helvetica standar ke resource halaman.
fn ensure_font(doc: &mut Document, page_id: lopdf::ObjectId) -> Result<(), DocsError> {
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });
    // Resource Font bisa berupa dictionary langsung atau referensi.
    let font_ref = {
        let res = doc.get_or_create_resources(page_id)?.as_dict_mut()?;
        if !res.has(b"Font") {
            res.set("Font", Dictionary::new());
        }
        match res.get(b"Font")? {
            Object::Reference(id) => Some(*id),
            _ => None,
        }
    };
    let fonts = match font_ref {
        Some(id) => doc.get_object_mut(id)?.as_dict_mut()?,
        None => doc
            .get_or_create_resources(page_id)?
            .as_dict_mut()?
            .get_mut(b"Font")?
            .as_dict_mut()?,
    };
    fonts.set(FONT_RES_NAME, Object::Reference(font_id));
    Ok(())
}
