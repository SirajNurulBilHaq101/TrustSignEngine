//! Bentuk JSON API. Konvensi: ID 16 byte = base32 (26 karakter), hash dan
//! KeyId = hex, data biner besar (PDF, PNG, kunci, tanda tangan) = base64,
//! waktu = milidetik UNIX UTC.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use ts_ledger::{DocumentReport, Receipt, SlotReport};
use ts_types::{Block, Record, SignedCheckpoint, StatusTarget};

pub fn b64(data: &[u8]) -> String {
    B64.encode(data)
}

pub fn unb64(s: &str) -> Result<Vec<u8>, String> {
    B64.decode(s.trim())
        .map_err(|_| "base64 tidak valid".to_string())
}

// ------------------------------------------------------------------ permintaan

#[derive(Deserialize)]
pub struct CreateKeyReq {
    pub pseudonym: String,
}

#[derive(Deserialize)]
pub struct NewSlotsReq {
    pub count: usize,
}

#[derive(Deserialize)]
pub struct StampItem {
    pub slot_id: String,
    pub page: u32,
    pub x: f32,
    pub y: f32,
    pub size: f32,
    #[serde(default)]
    pub label: Vec<String>,
}

#[derive(Deserialize)]
pub struct StampReq {
    pub pdf_base64: String,
    pub stamps: Vec<StampItem>,
}

#[derive(Deserialize)]
pub struct SlotKey {
    pub slot_id: String,
    pub key_id: String,
}

#[derive(Deserialize)]
pub struct LockReq {
    pub pdf_base64: String,
    pub owner: String,
    pub slots: Vec<SlotKey>,
    #[serde(default)]
    pub supersedes: Option<String>,
}

#[derive(Deserialize)]
pub struct SignReq {
    pub key_id: String,
}

#[derive(Deserialize)]
pub struct ReasonReq {
    #[serde(default)]
    pub reason: u16,
}

// ------------------------------------------------------------------ jawaban

#[derive(Serialize)]
pub struct ReceiptDto {
    pub block_height: u64,
    pub record_index: u32,
    pub block_hash: String,
    pub records_root: String,
    pub record_count: u32,
    pub leaf_hash: String,
    pub merkle_proof: Vec<String>,
    pub block_timestamp: u64,
}

impl From<&Receipt> for ReceiptDto {
    fn from(r: &Receipt) -> Self {
        ReceiptDto {
            block_height: r.loc.height,
            record_index: r.loc.index,
            block_hash: r.block_hash.to_hex(),
            records_root: r.header.records_root.to_hex(),
            record_count: r.header.record_count,
            leaf_hash: r.leaf.to_hex(),
            merkle_proof: r.proof.iter().map(|h| h.to_hex()).collect(),
            block_timestamp: r.header.timestamp,
        }
    }
}

#[derive(Serialize)]
pub struct KeyDto {
    pub key_id: String,
    pub public_key_base64: String,
    pub receipt: ReceiptDto,
}

#[derive(Serialize)]
pub struct SlotTicketDto {
    pub slot_id: String,
    pub url: String,
    pub qr_png_base64: String,
}

#[derive(Serialize)]
pub struct StampDto {
    pub pdf_base64: String,
}

#[derive(Serialize)]
pub struct LockDto {
    pub doc_id: String,
    pub commitment: String,
    /// Berikan ke pemilik dokumen: bersama berkasnya, cukup untuk audit independen.
    pub salt: String,
    pub file_hash: String,
    pub receipt: ReceiptDto,
}

#[derive(Serialize)]
pub struct SlotReportDto {
    pub slot_id: String,
    pub key_id: String,
    /// Pseudonim; aplikasi memetakannya ke nama tampilan.
    pub signer: String,
    pub signed: bool,
    pub approved_at: Option<u64>,
    pub block_height: Option<u64>,
    pub signature_valid: Option<bool>,
    pub key_active: bool,
}

impl From<&SlotReport> for SlotReportDto {
    fn from(s: &SlotReport) -> Self {
        SlotReportDto {
            slot_id: s.slot_id.to_string(),
            key_id: s.key_id.to_string(),
            signer: s.signer.to_string(),
            signed: s.signed,
            approved_at: s.approved_at,
            block_height: s.block_height,
            signature_valid: s.signature_valid,
            key_active: s.key_active,
        }
    }
}

#[derive(Serialize)]
pub struct ReportDto {
    /// SAH | BELUM_LENGKAP | DICABUT | DIGANTIKAN | TIDAK_DIKENAL | TIDAK_SAH
    pub result: &'static str,
    pub reason: Option<String>,
    pub doc_id: Option<String>,
    pub checked_slot: Option<String>,
    pub owner: Option<String>,
    pub locked_at: Option<u64>,
    pub locked_in_block: Option<u64>,
    pub supersedes: Option<String>,
    pub superseded_by: Option<String>,
    pub revoked_at: Option<u64>,
    pub revoke_reason: Option<u16>,
    pub signed_count: usize,
    pub total_slots: usize,
    pub ledger_integrity: bool,
    pub slots: Vec<SlotReportDto>,
}

impl From<&DocumentReport> for ReportDto {
    fn from(r: &DocumentReport) -> Self {
        ReportDto {
            result: r.verdict.as_str(),
            reason: r.reason.clone(),
            doc_id: r.doc_id.map(|d| d.to_string()),
            checked_slot: r.checked_slot.map(|s| s.to_string()),
            owner: r.owner.map(|p| p.to_string()),
            locked_at: r.locked_at,
            locked_in_block: r.locked_in_block,
            supersedes: r.supersedes.map(|d| d.to_string()),
            superseded_by: r.superseded_by.map(|d| d.to_string()),
            revoked_at: r.revoked_at,
            revoke_reason: r.revoke_reason,
            signed_count: r.signed_count,
            total_slots: r.slots.len(),
            ledger_integrity: r.ledger_integrity,
            slots: r.slots.iter().map(SlotReportDto::from).collect(),
        }
    }
}

#[derive(Serialize)]
pub struct TipDto {
    pub height: u64,
    pub block_hash: String,
    pub timestamp: u64,
    pub total_records: u64,
    pub platform_key: String,
}

#[derive(Serialize)]
pub struct SealDto {
    pub key_id: String,
    pub signature_base64: String,
}

#[derive(Serialize)]
pub struct RecordDto {
    pub kind: &'static str,
    pub leaf_hash: String,
    /// Encoding kanonis lengkap (base64) — cukup untuk verifikasi independen.
    pub bytes_base64: String,
    pub summary: serde_json::Value,
}

#[derive(Serialize)]
pub struct BlockDto {
    pub version: u16,
    pub height: u64,
    pub block_hash: String,
    pub prev_hash: String,
    pub timestamp: u64,
    pub records_root: String,
    pub record_count: u32,
    pub proposer: String,
    pub seals: Vec<SealDto>,
    pub records: Vec<RecordDto>,
}

fn summary(r: &Record) -> serde_json::Value {
    use serde_json::json;
    match r {
        Record::KeyRegistered(k) => json!({
            "key_id": k.key_id.to_string(), "algorithm": k.algorithm,
            "owner": k.owner.to_string(), "registered_at": k.registered_at,
        }),
        Record::DocumentLocked(d) => json!({
            "doc_id": d.doc_id.to_string(), "commitment": d.commitment.to_hex(),
            "owner": d.owner.to_string(), "locked_at": d.locked_at,
            "supersedes": d.supersedes.map(|x| x.to_string()),
            "slots": d.slots.iter().map(|s| json!({"slot_id": s.slot_id.to_string(), "key_id": s.key_id.to_string()})).collect::<Vec<_>>(),
        }),
        Record::SlotSigned(s) => json!({
            "slot_id": s.slot_id.to_string(), "doc_id": s.doc_id.to_string(),
            "key_id": s.key_id.to_string(), "approved_at": s.approved_at,
        }),
        Record::StatusChanged(c) => json!({
            "target": match c.target {
                StatusTarget::Document(d) => json!({"document": d.to_string()}),
                StatusTarget::Key(k) => json!({"key": k.to_string()}),
            },
            "new_status": format!("{:?}", c.new_status), "reason": c.reason, "effective_at": c.effective_at,
        }),
    }
}

impl From<&Block> for BlockDto {
    fn from(b: &Block) -> Self {
        let leaves = b.leaf_hashes();
        BlockDto {
            version: b.header.version,
            height: b.header.height,
            block_hash: b.hash().to_hex(),
            prev_hash: b.header.prev_hash.to_hex(),
            timestamp: b.header.timestamp,
            records_root: b.header.records_root.to_hex(),
            record_count: b.header.record_count,
            proposer: b.header.proposer.to_string(),
            seals: b
                .seals
                .iter()
                .map(|s| SealDto {
                    key_id: s.key_id.to_string(),
                    signature_base64: b64(&s.signature),
                })
                .collect(),
            records: b
                .records
                .iter()
                .zip(leaves)
                .map(|(r, leaf)| RecordDto {
                    kind: r.kind_name(),
                    leaf_hash: leaf.to_hex(),
                    bytes_base64: b64(&r.encode()),
                    summary: summary(r),
                })
                .collect(),
        }
    }
}

#[derive(Serialize)]
pub struct CheckpointDto {
    pub version: u16,
    pub height: u64,
    pub block_hash: String,
    pub total_records: u64,
    pub created_at: u64,
    pub signer: String,
    pub signature_base64: String,
    /// Encoding kanonis lengkap (checkpoint ∥ tanda tangan), base64.
    pub bytes_base64: String,
}

impl From<&SignedCheckpoint> for CheckpointDto {
    fn from(s: &SignedCheckpoint) -> Self {
        let c = &s.checkpoint;
        CheckpointDto {
            version: c.version,
            height: c.height,
            block_hash: c.block_hash.to_hex(),
            total_records: c.total_records,
            created_at: c.created_at,
            signer: c.signer.to_string(),
            signature_base64: b64(&s.signature),
            bytes_base64: b64(&s.encode()),
        }
    }
}

#[derive(Serialize)]
pub struct AuditDto {
    pub ok: bool,
    pub blocks: u64,
    pub records: u64,
    pub checkpoints_verified: usize,
}

#[derive(Serialize)]
pub struct ErrorDto {
    pub error: &'static str,
    pub message: String,
}
