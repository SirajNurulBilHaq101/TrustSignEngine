//! Router HTTP.
//!
//! **Internal** (`/internal/v1/...`): hanya untuk backend aplikasi, wajib header
//! `Authorization: Bearer <token>`. Jangan pernah diekspos ke internet.
//!
//! **Publik** (`/v1/...`): baca-saja — verifikasi, blok, tanda terima, checkpoint.

use crate::dto::*;
use crate::engine::{Engine, LockRequest};
use crate::error::EngineError;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use std::sync::Arc;
use ts_docs::stamp::Stamp;
use ts_ledger::RecordLoc;
use ts_types::{DocId, KeyId, Pseudonym, SlotAssignment, SlotId};

/// Batas tubuh permintaan: PDF 50 MiB dalam base64 ≈ 67 MiB.
const BODY_LIMIT: usize = 70 * 1024 * 1024;

impl IntoResponse for EngineError {
    fn into_response(self) -> Response {
        let status = match &self {
            EngineError::BadRequest(_) => StatusCode::BAD_REQUEST,
            EngineError::Rejected(_) => StatusCode::UNPROCESSABLE_ENTITY,
            EngineError::Conflict(_) => StatusCode::CONFLICT,
            EngineError::NotFound(_) => StatusCode::NOT_FOUND,
            EngineError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        if matches!(self, EngineError::Internal(_)) {
            eprintln!("[trustsign] {self}");
        }
        (
            status,
            Json(ErrorDto {
                error: self.code(),
                message: self.to_string(),
            }),
        )
            .into_response()
    }
}

type ApiResult<T> = Result<Json<T>, EngineError>;
type Eng = State<Arc<Engine>>;

fn bad(msg: impl Into<String>) -> EngineError {
    EngineError::BadRequest(msg.into())
}

fn parse<T: std::str::FromStr>(s: &str, what: &str) -> Result<T, EngineError> {
    s.trim()
        .parse()
        .map_err(|_| bad(format!("{what} tidak valid")))
}

/// Jalankan pekerjaan sinkron yang berat (hash/parse PDF, verifikasi) di
/// thread pool blocking agar tidak menahan runtime async.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, EngineError> + Send + 'static,
) -> Result<T, EngineError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(EngineError::internal)?
}

// ================================================================ internal

pub fn internal_router(engine: Arc<Engine>, token: String) -> Router {
    let token = Arc::new(token);
    Router::new()
        .route("/internal/v1/keys", post(create_key))
        .route("/internal/v1/keys/{key_id}/disable", post(disable_key))
        .route("/internal/v1/slots", post(new_slots))
        .route("/internal/v1/slots/{slot_id}/sign", post(sign_slot))
        .route("/internal/v1/documents/stamp", post(stamp))
        .route("/internal/v1/documents/lock", post(lock))
        .route("/internal/v1/documents/{doc_id}/revoke", post(revoke))
        .route("/internal/v1/checkpoints", post(make_checkpoint))
        .route("/internal/v1/audit", get(audit))
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let token = token.clone();
            async move { require_token(&token, req, next).await }
        }))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(engine)
}

async fn require_token(token: &str, req: Request, next: Next) -> Response {
    let ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|given| constant_time_eq(given.as_bytes(), token.as_bytes()));
    if ok {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorDto {
                error: "UNAUTHORIZED",
                message: "token internal tidak valid".into(),
            }),
        )
            .into_response()
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn create_key(State(e): Eng, Json(req): Json<CreateKeyReq>) -> ApiResult<KeyDto> {
    let owner: Pseudonym = parse(&req.pseudonym, "pseudonym")?;
    let k = e.create_key(owner).await?;
    Ok(Json(KeyDto {
        key_id: k.key_id.to_string(),
        public_key_base64: b64(&k.public_key),
        receipt: (&k.receipt).into(),
    }))
}

async fn disable_key(
    State(e): Eng,
    Path(key_id): Path<String>,
    Json(req): Json<ReasonReq>,
) -> ApiResult<ReceiptDto> {
    let key_id: KeyId = parse(&key_id, "key_id")?;
    Ok(Json((&e.disable_key(key_id, req.reason).await?).into()))
}

async fn new_slots(State(e): Eng, Json(req): Json<NewSlotsReq>) -> ApiResult<Vec<SlotTicketDto>> {
    let tickets = blocking(move || e.new_slots(req.count)).await?;
    Ok(Json(
        tickets
            .into_iter()
            .map(|t| SlotTicketDto {
                slot_id: t.slot_id.to_string(),
                url: t.url,
                qr_png_base64: b64(&t.qr_png),
            })
            .collect(),
    ))
}

async fn stamp(State(e): Eng, Json(req): Json<StampReq>) -> ApiResult<StampDto> {
    let pdf = unb64(&req.pdf_base64).map_err(bad)?;
    let stamps = req
        .stamps
        .iter()
        .map(|s| {
            Ok(Stamp {
                slot_id: parse(&s.slot_id, "slot_id")?,
                page: s.page,
                x: s.x,
                y: s.y,
                size: s.size,
                label: s.label.clone(),
            })
        })
        .collect::<Result<Vec<_>, EngineError>>()?;
    let out = blocking(move || e.stamp(&pdf, &stamps)).await?;
    Ok(Json(StampDto {
        pdf_base64: b64(&out),
    }))
}

async fn lock(State(e): Eng, Json(req): Json<LockReq>) -> ApiResult<LockDto> {
    let pdf = unb64(&req.pdf_base64).map_err(bad)?;
    let owner: Pseudonym = parse(&req.owner, "owner")?;
    let slots = req
        .slots
        .iter()
        .map(|s| {
            Ok(SlotAssignment {
                slot_id: parse(&s.slot_id, "slot_id")?,
                key_id: parse(&s.key_id, "key_id")?,
            })
        })
        .collect::<Result<Vec<_>, EngineError>>()?;
    let supersedes: Option<DocId> = req
        .supersedes
        .as_deref()
        .map(|s| parse(s, "supersedes"))
        .transpose()?;
    let r = e
        .lock_document(LockRequest {
            pdf,
            owner,
            slots,
            supersedes,
        })
        .await?;
    Ok(Json(LockDto {
        doc_id: r.doc_id.to_string(),
        commitment: r.commitment.to_hex(),
        salt: hex::encode(r.salt),
        file_hash: r.file_hash.to_hex(),
        receipt: (&r.receipt).into(),
    }))
}

async fn sign_slot(
    State(e): Eng,
    Path(slot_id): Path<String>,
    Json(req): Json<SignReq>,
) -> ApiResult<ReceiptDto> {
    let slot_id: SlotId = parse(&slot_id, "slot_id")?;
    let key_id: KeyId = parse(&req.key_id, "key_id")?;
    Ok(Json((&e.sign_slot(slot_id, key_id).await?).into()))
}

async fn revoke(
    State(e): Eng,
    Path(doc_id): Path<String>,
    Json(req): Json<ReasonReq>,
) -> ApiResult<ReceiptDto> {
    let doc_id: DocId = parse(&doc_id, "doc_id")?;
    Ok(Json((&e.revoke_document(doc_id, req.reason).await?).into()))
}

async fn make_checkpoint(State(e): Eng) -> ApiResult<CheckpointDto> {
    let cp = blocking(move || e.checkpoint()).await?;
    Ok(Json((&cp).into()))
}

async fn audit(State(e): Eng) -> ApiResult<AuditDto> {
    let r = blocking(move || e.audit()).await?;
    Ok(Json(AuditDto {
        ok: true,
        blocks: r.blocks,
        records: r.records,
        checkpoints_verified: r.checkpoints_verified,
    }))
}

// ================================================================ publik

pub fn public_router(engine: Arc<Engine>) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/verify/slot/{slot_id}", get(verify_slot))
        // Isi QR = <TRUSTSIGN_VERIFY_BASE>/s/<ID>. Rute ini membuat QR langsung bisa
        // dipindai saat pengembangan (base = alamat API publik). Di produksi, alamat
        // ini biasanya dilayani halaman web aplikasi yang memanggil /v1/verify/slot.
        .route("/s/{slot_id}", get(verify_slot))
        .route("/v1/verify/file", post(verify_file))
        .route("/v1/blocks/tip", get(tip))
        .route("/v1/blocks/{height}", get(block))
        .route("/v1/receipts/{height}/{index}", get(receipt))
        .route("/v1/checkpoints", get(checkpoints))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(engine)
}

async fn health() -> &'static str {
    "ok"
}

async fn verify_slot(State(e): Eng, Path(slot_id): Path<String>) -> ApiResult<ReportDto> {
    // ID yang formatnya salah diperlakukan sama dengan ID tidak dikenal.
    let Ok(slot_id) = slot_id.trim().parse::<SlotId>() else {
        return Ok(Json(
            (&ts_ledger::DocumentReport::unknown("format ID tanda tangan tidak valid")).into(),
        ));
    };
    let r = blocking(move || e.verify_slot(&slot_id)).await?;
    Ok(Json((&r).into()))
}

/// Tubuh permintaan = byte PDF mentah (`Content-Type: application/pdf`).
async fn verify_file(State(e): Eng, _headers: HeaderMap, body: Bytes) -> ApiResult<ReportDto> {
    if body.is_empty() {
        return Err(bad("tubuh permintaan kosong; kirim byte PDF"));
    }
    let r = blocking(move || e.verify_file(&body)).await?;
    Ok(Json((&r).into()))
}

async fn tip(State(e): Eng) -> ApiResult<TipDto> {
    let platform = e.platform_key().to_string();
    e.with_ledger(|l| {
        let t = l
            .tip()
            .ok_or_else(|| EngineError::NotFound("ledger kosong".into()))?;
        Ok(Json(TipDto {
            height: t.height,
            block_hash: t.hash.to_hex(),
            timestamp: t.timestamp,
            total_records: l.state().total_records,
            platform_key: platform,
        }))
    })
}

async fn block(State(e): Eng, Path(height): Path<u64>) -> ApiResult<BlockDto> {
    let b = blocking(move || {
        e.with_ledger(|l| l.block(height))
            .map_err(EngineError::internal)
    })
    .await?;
    let b = b.ok_or_else(|| EngineError::NotFound(format!("blok {height}")))?;
    Ok(Json((&b).into()))
}

async fn receipt(State(e): Eng, Path((height, index)): Path<(u64, u32)>) -> ApiResult<ReceiptDto> {
    let r = blocking(move || {
        e.with_ledger(|l| l.receipt(RecordLoc { height, index }))
            .map_err(|_| EngineError::NotFound("record tidak ditemukan".into()))
    })
    .await?;
    Ok(Json((&r).into()))
}

async fn checkpoints(State(e): Eng) -> ApiResult<Vec<CheckpointDto>> {
    let cps = e
        .with_ledger(|l| l.checkpoints())
        .map_err(EngineError::internal)?;
    Ok(Json(cps.iter().map(CheckpointDto::from).collect()))
}
