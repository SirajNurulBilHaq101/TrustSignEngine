//! # ts-docs
//!
//! - [`qr`]: isi QR (`<base>/s/<SlotId>`), gambar QR, dan pembacaan URL slot.
//! - [`stamp`]: Mode A — tempel QR + teks ke kolom tanda tangan PDF.
//! - [`detect`]: Mode B — temukan QR yang ditempel pengguna (lewat Word/Excel) di PDF.
//! - [`file_hash`]: SHA3-256 berkas. Setelah dokumen dikunci, berkas tidak boleh
//!   diubah sedikit pun.

pub mod detect;
pub mod qr;
pub mod stamp;

use ts_crypto::{Hash32, sha3_256};

#[derive(Debug, thiserror::Error)]
pub enum DocsError {
    #[error("PDF tidak bisa dibaca: {0}")]
    Pdf(String),
    #[error("halaman {0} tidak ada di dokumen")]
    PageNotFound(u32),
    #[error("posisi atau ukuran QR tidak valid")]
    InvalidPlacement,
    #[error("QR tidak bisa dibuat: {0}")]
    Qr(String),
    #[error("gambar tidak bisa diproses: {0}")]
    Image(String),
}

impl From<lopdf::Error> for DocsError {
    fn from(e: lopdf::Error) -> Self {
        DocsError::Pdf(e.to_string())
    }
}

/// SHA3-256 atas byte berkas apa adanya.
pub fn file_hash(bytes: &[u8]) -> Hash32 {
    sha3_256(bytes)
}

/// Pastikan data berawalan tanda tangan PDF (`%PDF-`).
pub fn looks_like_pdf(bytes: &[u8]) -> bool {
    bytes.len() > 5 && bytes.windows(5).take(1024).any(|w| w == b"%PDF-")
}

/// Pembuat PDF contoh untuk pengujian dan demo (bukan untuk produksi).
pub mod sample {
    use lopdf::content::{Content, Operation};
    use lopdf::{Document, Object, Stream, dictionary};

    fn new_doc(
        pages: u32,
        extra_ops: impl Fn(u32) -> Vec<Operation>,
        xobjects: lopdf::Dictionary,
    ) -> Vec<u8> {
        let mut doc = Document::with_version("1.7");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica",
        });
        let resources_id = doc.add_object(dictionary! {
            "Font" => dictionary! { "F1" => font_id },
            "XObject" => xobjects,
        });
        let mut kids = Vec::new();
        for p in 1..=pages {
            let mut ops = vec![
                Operation::new("BT", vec![]),
                Operation::new("Tf", vec!["F1".into(), 14.into()]),
                Operation::new("Td", vec![72.into(), 760.into()]),
                Operation::new(
                    "Tj",
                    vec![Object::string_literal(format!(
                        "SURAT KETERANGAN - halaman {p}"
                    ))],
                ),
                Operation::new("ET", vec![]),
            ];
            ops.extend(extra_ops(p));
            let content = Content { operations: ops };
            let content_id = doc.add_object(Stream::new(dictionary! {}, content.encode().unwrap()));
            let page_id = doc.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
                "Contents" => content_id,
            });
            kids.push(page_id.into());
        }
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => kids,
                "Count" => pages as i64,
                "Resources" => resources_id,
                "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
            }),
        );
        let catalog_id = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
        doc.trailer.set("Root", catalog_id);
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }

    /// PDF A4 sederhana berisi teks.
    pub fn text_pdf(pages: u32) -> Vec<u8> {
        new_doc(pages, |_| vec![], lopdf::Dictionary::new())
    }

    /// PDF berisi satu gambar JPEG (meniru QR yang ditempel lalu diekspor Word).
    pub fn pdf_with_jpeg(jpeg: &[u8], w: u32, h: u32, draw_size: f32) -> Vec<u8> {
        let mut doc = Document::with_version("1.7");
        let img_id = doc.add_object(Stream::new(
            dictionary! {
                "Type" => "XObject", "Subtype" => "Image",
                "Width" => w as i64, "Height" => h as i64,
                "ColorSpace" => "DeviceRGB", "BitsPerComponent" => 8,
                "Filter" => "DCTDecode",
            },
            jpeg.to_vec(),
        ));
        let pages_id = doc.new_object_id();
        let content = Content {
            operations: vec![
                Operation::new("q", vec![]),
                Operation::new(
                    "cm",
                    vec![
                        draw_size.into(),
                        0.into(),
                        0.into(),
                        draw_size.into(),
                        400.into(),
                        100.into(),
                    ],
                ),
                Operation::new("Do", vec!["Im1".into()]),
                Operation::new("Q", vec![]),
            ],
        };
        let content_id = doc.add_object(Stream::new(dictionary! {}, content.encode().unwrap()));
        let resources_id =
            doc.add_object(dictionary! { "XObject" => dictionary! { "Im1" => img_id } });
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page", "Parent" => pages_id, "Contents" => content_id,
        });
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages", "Kids" => vec![page_id.into()], "Count" => 1,
                "Resources" => resources_id,
                "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
            }),
        );
        let catalog_id = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
        doc.trailer.set("Root", catalog_id);
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }
}
