//! Uji ujung-ke-ujung: **matriks keabsahan** (`docs/03` §5) lewat Engine,
//! Mode A & Mode B, restart, serta alur lengkap lewat HTTP.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tower::ServiceExt;
use ts_api::engine::LockRequest;
use ts_api::http::{internal_router, public_router};
use ts_api::{Config, Engine, EngineError};
use ts_docs::qr::{qr_png, slot_url};
use ts_docs::sample;
use ts_docs::stamp::Stamp;
use ts_keystore::MasterKey;
use ts_ledger::{RuleError, Verdict};
use ts_types::{DocId, KeyId, Pseudonym, SlotAssignment, SlotId};

const BASE: &str = "https://verify.trustsign.id";
const MASTER: &str = "4242424242424242424242424242424242424242424242424242424242424242";
const TOKEN: &str = "token-internal-uji-yang-panjangnya-minimal-32";

fn config(dir: &TempDir) -> Config {
    let mut c = Config::new(dir.path(), BASE);
    c.block_interval = Duration::from_millis(10);
    c
}

fn start(dir: &TempDir) -> Arc<Engine> {
    Engine::start(config(dir), MasterKey::from_hex(MASTER).unwrap()).unwrap()
}

struct Signer {
    key: KeyId,
}

async fn user(e: &Engine) -> Signer {
    Signer {
        key: e.create_key(Pseudonym::random()).await.unwrap().key_id,
    }
}

fn stamps(slots: &[SlotId]) -> Vec<Stamp> {
    slots
        .iter()
        .enumerate()
        .map(|(i, s)| Stamp {
            slot_id: *s,
            page: 1,
            x: 72.0 + 200.0 * i as f32,
            y: 100.0,
            size: 80.0,
            label: vec![format!("TS-{}", &s.to_string()[..8]), "04/12/2026".into()],
        })
        .collect()
}

/// Mode A: buat slot, tempel ke PDF, kunci. Mengembalikan (PDF final, DocId, slot).
async fn lock_mode_a(e: &Engine, signers: &[&Signer], pdf: &[u8]) -> (Vec<u8>, DocId, Vec<SlotId>) {
    let slots: Vec<SlotId> = e
        .new_slots(signers.len())
        .unwrap()
        .into_iter()
        .map(|t| t.slot_id)
        .collect();
    let stamped = e.stamp(pdf, &stamps(&slots)).unwrap();
    let res = e
        .lock_document(LockRequest {
            pdf: stamped.clone(),
            owner: Pseudonym::random(),
            slots: slots
                .iter()
                .zip(signers)
                .map(|(s, u)| SlotAssignment {
                    slot_id: *s,
                    key_id: u.key,
                })
                .collect(),
            supersedes: None,
        })
        .await
        .unwrap();
    assert!(res.receipt.verify_inclusion());
    (stamped, res.doc_id, slots)
}

// ======================================================== matriks keabsahan

#[tokio::test]
async fn s1_dokumen_asli_dan_qr_asli_sah() {
    let dir = tempfile::tempdir().unwrap();
    let e = start(&dir);
    let (budi, siti) = (user(&e).await, user(&e).await);
    let (pdf, doc, slots) = lock_mode_a(&e, &[&budi, &siti], &sample::text_pdf(1)).await;
    e.sign_slot(slots[0], budi.key).await.unwrap();
    e.sign_slot(slots[1], siti.key).await.unwrap();

    let by_file = e.verify_file(&pdf).unwrap();
    assert_eq!(by_file.verdict, Verdict::Sah);
    assert_eq!(by_file.doc_id, Some(doc));
    let by_qr = e.verify_slot(&slots[1]).unwrap();
    assert_eq!(by_qr.verdict, Verdict::Sah);
    assert!(by_qr.slots.iter().all(|s| s.signature_valid == Some(true)));
}

#[tokio::test]
async fn s2_qr_asli_disalin_ke_dokumen_lain_tidak_sah() {
    let dir = tempfile::tempdir().unwrap();
    let e = start(&dir);
    let budi = user(&e).await;
    let (_, doc, slots) = lock_mode_a(&e, &[&budi], &sample::text_pdf(1)).await;
    e.sign_slot(slots[0], budi.key).await.unwrap();

    // Pemalsu menempel QR yang SAMA ke dokumen lain.
    let fake = e.stamp(&sample::text_pdf(2), &stamps(&slots)).unwrap();
    assert_eq!(e.verify_file(&fake).unwrap().verdict, Verdict::TidakSah);

    // Mencoba mengunci dokumen palsu dengan slot yang sama → ditolak ledger.
    let err = e
        .lock_document(LockRequest {
            pdf: fake.clone(),
            owner: Pseudonym::random(),
            slots: vec![SlotAssignment {
                slot_id: slots[0],
                key_id: budi.key,
            }],
            supersedes: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, EngineError::Rejected(RuleError::SlotAlreadyUsed)),
        "{err}"
    );
    // Indeks dibersihkan: berkas palsu tetap tidak dikenal.
    assert_eq!(e.verify_file(&fake).unwrap().verdict, Verdict::TidakSah);

    // Memindai QR (di kertas palsu) selalu menunjuk dokumen ASLI → pemeriksa bisa membandingkan.
    let rep = e.verify_slot(&slots[0]).unwrap();
    assert_eq!(rep.doc_id, Some(doc));
}

#[tokio::test]
async fn s3_dokumen_diedit_setelah_ditandatangani_tidak_sah() {
    let dir = tempfile::tempdir().unwrap();
    let e = start(&dir);
    let budi = user(&e).await;
    let (pdf, _, slots) = lock_mode_a(&e, &[&budi], &sample::text_pdf(1)).await;
    e.sign_slot(slots[0], budi.key).await.unwrap();

    let mut edited = pdf.clone();
    let pos = edited.windows(5).position(|w| w == b"SURAT").unwrap();
    edited[pos] = b'X'; // satu huruf diubah
    assert_eq!(e.verify_file(&edited).unwrap().verdict, Verdict::TidakSah);
    let mut appended = pdf.clone();
    appended.extend_from_slice(b"\n%");
    assert_eq!(e.verify_file(&appended).unwrap().verdict, Verdict::TidakSah);
    assert_eq!(e.verify_file(&pdf).unwrap().verdict, Verdict::Sah);
}

#[tokio::test]
async fn s4_id_karangan_tidak_dikenal() {
    let dir = tempfile::tempdir().unwrap();
    let e = start(&dir);
    assert_eq!(
        e.verify_slot(&SlotId::random()).unwrap().verdict,
        Verdict::TidakDikenal
    );
}

#[tokio::test]
async fn s5_qr_domain_tiruan_ditolak_saat_penguncian() {
    let dir = tempfile::tempdir().unwrap();
    let e = start(&dir);
    let budi = user(&e).await;
    let slot = e.new_slots(1).unwrap()[0].slot_id;
    let with_real = e.stamp(&sample::text_pdf(1), &stamps(&[slot])).unwrap();
    let phishing = ts_docs::stamp::stamp_pdf(
        &with_real,
        "https://verify-trustsign.id",
        &[Stamp {
            slot_id: SlotId::random(),
            page: 1,
            x: 400.0,
            y: 400.0,
            size: 80.0,
            label: vec![],
        }],
    )
    .unwrap();
    let err = e
        .lock_document(LockRequest {
            pdf: phishing,
            owner: Pseudonym::random(),
            slots: vec![SlotAssignment {
                slot_id: slot,
                key_id: budi.key,
            }],
            supersedes: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, EngineError::BadRequest(ref m) if m.contains("meniru")),
        "{err}"
    );
}

#[tokio::test]
async fn s6_belum_semua_menandatangani() {
    let dir = tempfile::tempdir().unwrap();
    let e = start(&dir);
    let (budi, siti) = (user(&e).await, user(&e).await);
    let (pdf, _, slots) = lock_mode_a(&e, &[&budi, &siti], &sample::text_pdf(1)).await;
    assert_eq!(e.verify_file(&pdf).unwrap().verdict, Verdict::BelumLengkap);
    e.sign_slot(slots[0], budi.key).await.unwrap();
    let rep = e.verify_file(&pdf).unwrap();
    assert_eq!(rep.verdict, Verdict::BelumLengkap);
    assert_eq!(rep.signed_count, 1);
}

#[tokio::test]
async fn s7_dicabut_dan_digantikan() {
    let dir = tempfile::tempdir().unwrap();
    let e = start(&dir);
    let budi = user(&e).await;

    let (pdf1, doc1, s1) = lock_mode_a(&e, &[&budi], &sample::text_pdf(1)).await;
    e.sign_slot(s1[0], budi.key).await.unwrap();
    e.revoke_document(doc1, 7).await.unwrap();
    let rep = e.verify_file(&pdf1).unwrap();
    assert_eq!(rep.verdict, Verdict::Dicabut);
    assert_eq!(rep.revoke_reason, Some(7));

    let (pdf2, doc2, s2) = lock_mode_a(&e, &[&budi], &sample::text_pdf(2)).await;
    e.sign_slot(s2[0], budi.key).await.unwrap();
    let slot3 = e.new_slots(1).unwrap()[0].slot_id;
    let pdf3 = e.stamp(&sample::text_pdf(3), &stamps(&[slot3])).unwrap();
    let v3 = e
        .lock_document(LockRequest {
            pdf: pdf3,
            owner: Pseudonym::random(),
            slots: vec![SlotAssignment {
                slot_id: slot3,
                key_id: budi.key,
            }],
            supersedes: Some(doc2),
        })
        .await
        .unwrap();
    let rep = e.verify_file(&pdf2).unwrap();
    assert_eq!(rep.verdict, Verdict::Digantikan);
    assert_eq!(rep.superseded_by, Some(v3.doc_id));
}

#[tokio::test]
async fn s8_hanya_pemilik_slot_yang_bisa_menandatangani() {
    let dir = tempfile::tempdir().unwrap();
    let e = start(&dir);
    let (budi, siti) = (user(&e).await, user(&e).await);
    let (_, _, slots) = lock_mode_a(&e, &[&budi], &sample::text_pdf(1)).await;
    let err = e.sign_slot(slots[0], siti.key).await.unwrap_err();
    assert!(matches!(
        err,
        EngineError::Rejected(RuleError::WrongKeyForSlot)
    ));
    e.sign_slot(slots[0], budi.key).await.unwrap();
    let err = e.sign_slot(slots[0], budi.key).await.unwrap_err();
    assert!(matches!(
        err,
        EngineError::Rejected(RuleError::SlotAlreadySigned)
    ));
}

// ========================================================= Mode B & lainnya

#[tokio::test]
async fn mode_b_qr_dulu_dari_word() {
    let dir = tempfile::tempdir().unwrap();
    let e = start(&dir);
    let budi = user(&e).await;
    let ticket = e.new_slots(1).unwrap().remove(0);
    assert_eq!(ticket.url, slot_url(BASE, &ticket.slot_id));

    // Pengguna menempel PNG ke Word lalu mengekspor PDF (gambar menjadi JPEG).
    let rgb = image::load_from_memory(&ticket.qr_png).unwrap().to_rgb8();
    let mut jpeg = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg, 70)
        .encode_image(&rgb)
        .unwrap();
    let pdf = sample::pdf_with_jpeg(&jpeg, rgb.width(), rgb.height(), 90.0);

    // Sebelum dikunci, QR belum berarti apa-apa.
    assert_eq!(
        e.verify_slot(&ticket.slot_id).unwrap().verdict,
        Verdict::TidakDikenal
    );

    e.lock_document(LockRequest {
        pdf: pdf.clone(),
        owner: Pseudonym::random(),
        slots: vec![SlotAssignment {
            slot_id: ticket.slot_id,
            key_id: budi.key,
        }],
        supersedes: None,
    })
    .await
    .unwrap();
    e.sign_slot(ticket.slot_id, budi.key).await.unwrap();
    assert_eq!(e.verify_file(&pdf).unwrap().verdict, Verdict::Sah);
}

#[tokio::test]
async fn mode_b_qr_hilang_atau_asing_ditolak() {
    let dir = tempfile::tempdir().unwrap();
    let e = start(&dir);
    let budi = user(&e).await;
    // QR slot tidak ada di PDF
    let slot = e.new_slots(1).unwrap()[0].slot_id;
    let err = e
        .lock_document(LockRequest {
            pdf: sample::text_pdf(1),
            owner: Pseudonym::random(),
            slots: vec![SlotAssignment {
                slot_id: slot,
                key_id: budi.key,
            }],
            supersedes: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, EngineError::BadRequest(ref m) if m.contains("tidak terbaca")),
        "{err}"
    );

    // PDF berisi dua QR TrustSign, tetapi hanya satu yang didaftarkan
    let two: Vec<SlotId> = e
        .new_slots(2)
        .unwrap()
        .into_iter()
        .map(|t| t.slot_id)
        .collect();
    let pdf = e.stamp(&sample::text_pdf(1), &stamps(&two)).unwrap();
    let err = e
        .lock_document(LockRequest {
            pdf,
            owner: Pseudonym::random(),
            slots: vec![SlotAssignment {
                slot_id: two[0],
                key_id: budi.key,
            }],
            supersedes: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, EngineError::BadRequest(ref m) if m.contains("bukan milik")),
        "{err}"
    );
}

#[tokio::test]
async fn berkas_identik_tidak_bisa_dikunci_dua_kali() {
    let dir = tempfile::tempdir().unwrap();
    let e = start(&dir);
    let budi = user(&e).await;
    let (pdf, _, slots) = lock_mode_a(&e, &[&budi], &sample::text_pdf(1)).await;
    let err = e
        .lock_document(LockRequest {
            pdf,
            owner: Pseudonym::random(),
            slots: vec![SlotAssignment {
                slot_id: slots[0],
                key_id: budi.key,
            }],
            supersedes: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::Conflict(_)), "{err}");
}

#[tokio::test]
async fn kunci_nonaktif_tidak_bisa_menandatangani_dan_tanda_tangan_lama_tetap_sah() {
    let dir = tempfile::tempdir().unwrap();
    let e = start(&dir);
    let budi = user(&e).await;
    let (pdf1, _, s1) = lock_mode_a(&e, &[&budi], &sample::text_pdf(1)).await;
    e.sign_slot(s1[0], budi.key).await.unwrap();
    let (_, _, s2) = lock_mode_a(&e, &[&budi], &sample::text_pdf(2)).await;
    e.disable_key(budi.key, 1).await.unwrap();
    let err = e.sign_slot(s2[0], budi.key).await.unwrap_err();
    assert!(matches!(err, EngineError::Rejected(RuleError::KeyDisabled)));
    assert_eq!(e.verify_file(&pdf1).unwrap().verdict, Verdict::Sah);
}

#[tokio::test]
async fn restart_engine_data_tetap_dan_audit_lolos() {
    let dir = tempfile::tempdir().unwrap();
    let (pdf, budi_key) = {
        let e = start(&dir);
        let budi = user(&e).await;
        let (pdf, _, slots) = lock_mode_a(&e, &[&budi], &sample::text_pdf(1)).await;
        e.sign_slot(slots[0], budi.key).await.unwrap();
        e.checkpoint().unwrap();
        (pdf, budi.key)
    }; // engine ditutup di sini
    let e = start(&dir);
    assert_eq!(e.verify_file(&pdf).unwrap().verdict, Verdict::Sah);
    let a = e.audit().unwrap();
    assert_eq!(a.checkpoints_verified, 1);
    assert!(e.with_ledger(|l| l.state().keys.contains_key(&budi_key)));
    assert!(dir.path().join("checkpoints").read_dir().unwrap().count() >= 1);
    drop(e);
    // Master key salah → engine menolak menyala.
    let wrong = MasterKey::from_hex(&"00".repeat(32)).unwrap();
    assert!(Engine::start(config(&dir), wrong).is_err());
}

// ================================================================ HTTP

async fn call(
    router: &axum::Router,
    method: &str,
    uri: &str,
    auth: bool,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if auth {
        req = req.header("authorization", format!("Bearer {TOKEN}"));
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 100 * 1024 * 1024)
        .await
        .unwrap();
    let v = serde_json::from_slice(&bytes)
        .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into()));
    (status, v)
}

#[tokio::test]
async fn http_alur_lengkap() {
    use ts_api::dto::{b64, unb64};
    let dir = tempfile::tempdir().unwrap();
    let e = start(&dir);
    let internal = internal_router(e.clone(), TOKEN.into());
    let public = public_router(e.clone());

    // Tanpa token → 401
    let (st, _) = call(
        &internal,
        "POST",
        "/internal/v1/keys",
        false,
        Some(json!({"pseudonym": Pseudonym::random().to_string()})),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, key) = call(
        &internal,
        "POST",
        "/internal/v1/keys",
        true,
        Some(json!({"pseudonym": Pseudonym::random().to_string()})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{key}");
    let key_id = key["key_id"].as_str().unwrap().to_string();

    let (_, slots) = call(
        &internal,
        "POST",
        "/internal/v1/slots",
        true,
        Some(json!({"count": 1})),
    )
    .await;
    let slot_id = slots[0]["slot_id"].as_str().unwrap().to_string();
    assert!(qr_png(&slot_url(BASE, &slot_id.parse().unwrap())).is_ok());

    let (st, stamped) = call(&internal, "POST", "/internal/v1/documents/stamp", true, Some(json!({
        "pdf_base64": b64(&sample::text_pdf(1)),
        "stamps": [{"slot_id": slot_id, "page": 1, "x": 72, "y": 100, "size": 80, "label": ["Budi"]}],
    }))).await;
    assert_eq!(st, StatusCode::OK, "{stamped}");
    let pdf = unb64(stamped["pdf_base64"].as_str().unwrap()).unwrap();

    let (st, locked) = call(
        &internal,
        "POST",
        "/internal/v1/documents/lock",
        true,
        Some(json!({
            "pdf_base64": b64(&pdf),
            "owner": Pseudonym::random().to_string(),
            "slots": [{"slot_id": slot_id, "key_id": key_id}],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{locked}");

    let (st, sig) = call(
        &internal,
        "POST",
        &format!("/internal/v1/slots/{slot_id}/sign"),
        true,
        Some(json!({"key_id": key_id})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sig}");
    let (st, again) = call(
        &internal,
        "POST",
        &format!("/internal/v1/slots/{slot_id}/sign"),
        true,
        Some(json!({"key_id": key_id})),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{again}");

    // Verifikasi publik
    let (_, rep) = call(
        &public,
        "GET",
        &format!("/v1/verify/slot/{slot_id}"),
        false,
        None,
    )
    .await;
    assert_eq!(rep["result"], "SAH", "{rep}");
    let req = Request::builder()
        .method("POST")
        .uri("/v1/verify/file")
        .header("content-type", "application/pdf")
        .body(Body::from(pdf.clone()))
        .unwrap();
    let resp = public.clone().oneshot(req).await.unwrap();
    let rep: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rep["result"], "SAH", "{rep}");
    let (_, rep) = call(&public, "GET", &format!("/s/{slot_id}"), false, None).await;
    assert_eq!(rep["result"], "SAH", "rute QR /s/<ID>: {rep}");
    let (_, rep) = call(&public, "GET", "/v1/verify/slot/bukan-id", false, None).await;
    assert_eq!(rep["result"], "TIDAK_DIKENAL");

    // Blok, tanda terima, checkpoint, audit
    let (_, tip) = call(&public, "GET", "/v1/blocks/tip", false, None).await;
    let h = tip["height"].as_u64().unwrap();
    let (st, blk) = call(&public, "GET", &format!("/v1/blocks/{h}"), false, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(blk["records"][0]["kind"], "SlotSigned");
    let (st, _) = call(&public, "GET", &format!("/v1/receipts/{h}/0"), false, None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(&internal, "POST", "/internal/v1/checkpoints", true, None).await;
    assert_eq!(st, StatusCode::OK);
    let (_, cps) = call(&public, "GET", "/v1/checkpoints", false, None).await;
    assert_eq!(cps.as_array().unwrap().len(), 1);
    let (_, audit) = call(&internal, "GET", "/internal/v1/audit", true, None).await;
    assert_eq!(audit["ok"], true, "{audit}");
}
