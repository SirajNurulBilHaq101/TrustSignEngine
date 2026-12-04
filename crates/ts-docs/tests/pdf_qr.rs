//! Mode A (tempel) dan Mode B (deteksi) pada PDF sungguhan.

use ts_docs::detect::{find_qr_texts, find_slots};
use ts_docs::qr::{qr_png, slot_url};
use ts_docs::stamp::{Stamp, stamp_pdf};
use ts_docs::{file_hash, sample};
use ts_types::SlotId;

const BASE: &str = "https://verify.trustsign.id";

fn stamp(slot: SlotId, page: u32, x: f32) -> Stamp {
    Stamp {
        slot_id: slot,
        page,
        x,
        y: 120.0,
        size: 80.0,
        label: vec![format!("TrustSign {slot}"), "Budi (Rektor)".into()],
    }
}

#[test]
fn mode_a_tempel_lalu_terdeteksi() {
    let pdf = sample::text_pdf(2);
    let (a, b) = (SlotId::random(), SlotId::random());
    let out = stamp_pdf(&pdf, BASE, &[stamp(a, 1, 72.0), stamp(b, 2, 300.0)]).unwrap();
    assert_ne!(file_hash(&out), file_hash(&pdf));

    let texts = find_qr_texts(&out).unwrap();
    assert!(texts.contains(&slot_url(BASE, &a)));
    assert!(texts.contains(&slot_url(BASE, &b)));

    let (slots, suspicious) = find_slots(&out, BASE).unwrap();
    assert_eq!(slots.len(), 2);
    assert!(slots.contains(&a) && slots.contains(&b));
    assert!(suspicious.is_empty());

    // PDF hasil tempel tetap bisa dibuka ulang.
    lopdf::Document::load_mem(&out).unwrap();
}

#[test]
fn mode_a_halaman_tidak_ada_ditolak() {
    let pdf = sample::text_pdf(1);
    assert!(stamp_pdf(&pdf, BASE, &[stamp(SlotId::random(), 3, 72.0)]).is_err());
    let mut bad = stamp(SlotId::random(), 1, 72.0);
    bad.size = 5.0;
    assert!(stamp_pdf(&pdf, BASE, &[bad]).is_err());
}

#[test]
fn mode_b_qr_jpeg_dari_word_terdeteksi() {
    // Simulasi: pengguna menempel PNG QR ke Word, Word mengekspor sebagai JPEG.
    let slot = SlotId::random();
    let png = qr_png(&slot_url(BASE, &slot)).unwrap();
    let rgb = image::load_from_memory(&png).unwrap().to_rgb8();
    let mut jpeg = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 60)
        .encode_image(&rgb)
        .unwrap();
    let pdf = sample::pdf_with_jpeg(&jpeg, rgb.width(), rgb.height(), 90.0);
    let (slots, _) = find_slots(&pdf, BASE).unwrap();
    assert_eq!(slots, vec![slot]);
}

#[test]
fn mode_b_qr_domain_tiruan_ditandai() {
    let slot = SlotId::random();
    let png = qr_png(&format!("https://verify-trustsign.id/s/{slot}")).unwrap();
    let rgb = image::load_from_memory(&png).unwrap().to_rgb8();
    let mut jpeg = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 90)
        .encode_image(&rgb)
        .unwrap();
    let pdf = sample::pdf_with_jpeg(&jpeg, rgb.width(), rgb.height(), 90.0);
    let (slots, suspicious) = find_slots(&pdf, BASE).unwrap();
    assert!(slots.is_empty());
    assert_eq!(suspicious.len(), 1);
}

#[test]
fn pdf_tanpa_qr() {
    let (slots, suspicious) = find_slots(&sample::text_pdf(1), BASE).unwrap();
    assert!(slots.is_empty() && suspicious.is_empty());
}
