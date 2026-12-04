//! Laporan verifikasi untuk halaman publik dan API (matriks keabsahan
//! `docs/03` §5).
//!
//! Selain membaca state, verifikasi memeriksa ulang **isi blok** yang memuat
//! record terkait: akar Merkle, segel validator, dan tanda tangan ML-DSA
//! penanda tangan. Jika berkas database dimanipulasi, hasilnya TIDAK SAH.

use crate::ledger::{Ledger, LedgerError};
use crate::state::{DocStatus, RecordLoc, State};
use std::collections::HashMap;
use ts_crypto::{Hash32, MlDsa65, SignatureScheme};
use ts_types::message::{CTX_BLOCK, CTX_DOC, sign_message};
use ts_types::{Block, DocId, KeyId, Pseudonym, Record, SlotId};

/// Hasil akhir verifikasi.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Semua slot ditandatangani, dokumen aktif, ledger utuh.
    Sah,
    /// Sebagian slot belum ditandatangani.
    BelumLengkap,
    /// Dokumen dicabut penerbitnya.
    Dicabut,
    /// Dokumen digantikan versi lain.
    Digantikan,
    /// ID tidak dikenal TrustSign.
    TidakDikenal,
    /// Berkas tidak cocok, atau catatan ledger rusak.
    TidakSah,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Sah => "SAH",
            Verdict::BelumLengkap => "BELUM_LENGKAP",
            Verdict::Dicabut => "DICABUT",
            Verdict::Digantikan => "DIGANTIKAN",
            Verdict::TidakDikenal => "TIDAK_DIKENAL",
            Verdict::TidakSah => "TIDAK_SAH",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotReport {
    pub slot_id: SlotId,
    pub key_id: KeyId,
    pub signer: Pseudonym,
    pub signed: bool,
    pub approved_at: Option<u64>,
    pub block_height: Option<u64>,
    /// Hasil verifikasi ulang tanda tangan ML-DSA (None jika belum ditandatangani).
    pub signature_valid: Option<bool>,
    pub key_active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentReport {
    pub verdict: Verdict,
    pub reason: Option<String>,
    pub doc_id: Option<DocId>,
    pub checked_slot: Option<SlotId>,
    pub owner: Option<Pseudonym>,
    pub locked_at: Option<u64>,
    pub locked_in_block: Option<u64>,
    pub supersedes: Option<DocId>,
    pub superseded_by: Option<DocId>,
    pub revoked_at: Option<u64>,
    pub revoke_reason: Option<u16>,
    pub slots: Vec<SlotReport>,
    pub signed_count: usize,
    pub ledger_integrity: bool,
}

impl DocumentReport {
    fn bare(verdict: Verdict, reason: &str) -> Self {
        DocumentReport {
            verdict,
            reason: Some(reason.to_string()),
            doc_id: None,
            checked_slot: None,
            owner: None,
            locked_at: None,
            locked_in_block: None,
            supersedes: None,
            superseded_by: None,
            revoked_at: None,
            revoke_reason: None,
            slots: Vec::new(),
            signed_count: 0,
            ledger_integrity: false,
        }
    }

    pub fn unknown(reason: &str) -> Self {
        Self::bare(Verdict::TidakDikenal, reason)
    }

    pub fn invalid(reason: &str) -> Self {
        Self::bare(Verdict::TidakSah, reason)
    }
}

/// Pemeriksa blok dengan cache agar satu blok hanya diperiksa sekali.
struct BlockChecker<'a> {
    ledger: &'a Ledger,
    state: &'a State,
    cache: HashMap<u64, Option<Block>>,
}

impl<'a> BlockChecker<'a> {
    /// Blok di `height` jika header, akar Merkle, dan segelnya valid.
    fn verified_block(&mut self, height: u64) -> Result<Option<&Block>, LedgerError> {
        if !self.cache.contains_key(&height) {
            let checked = match self.ledger.block(height) {
                Ok(Some(b)) if self.block_ok(&b) => Some(b),
                Ok(_) | Err(LedgerError::Decode { .. }) => None,
                Err(e) => return Err(e),
            };
            self.cache.insert(height, checked);
        }
        Ok(self.cache[&height].as_ref())
    }

    fn block_ok(&self, b: &Block) -> bool {
        if b.compute_records_root() != b.header.records_root || b.seals.is_empty() {
            return false;
        }
        let hash = b.hash();
        b.seals.iter().all(|s| {
            self.state.validators.contains(&s.key_id)
                && self.state.keys.get(&s.key_id).is_some_and(|k| {
                    MlDsa65::verify(&k.public_key, hash.as_bytes(), CTX_BLOCK, &s.signature)
                })
        })
    }

    fn record_at(&mut self, loc: RecordLoc) -> Result<Option<Record>, LedgerError> {
        Ok(self
            .verified_block(loc.height)?
            .and_then(|b| b.records.get(loc.index as usize).cloned()))
    }
}

impl Ledger {
    /// Verifikasi dokumen. Jika `expected_commitment` diisi (verifikasi berkas),
    /// commitment di ledger harus sama persis.
    pub fn verify_document(
        &self,
        doc_id: &DocId,
        expected_commitment: Option<&Hash32>,
    ) -> Result<DocumentReport, LedgerError> {
        let state = self.state();
        let Some(doc) = state.docs.get(doc_id) else {
            return Ok(DocumentReport::unknown(
                "dokumen tidak terdaftar di TrustSign",
            ));
        };
        let mut checker = BlockChecker {
            ledger: self,
            state,
            cache: HashMap::new(),
        };

        // 1. Record penguncian dokumen harus ada di blok yang utuh.
        let locked = match checker.record_at(doc.loc)? {
            Some(Record::DocumentLocked(r))
                if r.doc_id == *doc_id && r.commitment == doc.commitment =>
            {
                r
            }
            _ => {
                return Ok(DocumentReport::invalid(
                    "catatan ledger untuk dokumen ini rusak",
                ));
            }
        };
        if expected_commitment.is_some_and(|e| *e != locked.commitment) {
            return Ok(DocumentReport::invalid(
                "berkas tidak cocok dengan dokumen yang dikunci",
            ));
        }

        // 2. Setiap slot: status dan verifikasi ulang tanda tangan.
        let mut integrity = true;
        let mut slots = Vec::new();
        for a in &doc.slots {
            let key = state.keys.get(&a.key_id);
            let signer = key.map(|k| k.owner).unwrap_or(Pseudonym([0; 16]));
            let slot_state = state.slots.get(&a.slot_id);
            let mut report = SlotReport {
                slot_id: a.slot_id,
                key_id: a.key_id,
                signer,
                signed: false,
                approved_at: None,
                block_height: None,
                signature_valid: None,
                key_active: key.is_some_and(|k| k.is_active()),
            };
            if let Some(info) = slot_state.and_then(|s| s.signed.as_ref()) {
                report.signed = true;
                report.approved_at = Some(info.approved_at);
                report.block_height = Some(info.loc.height);
                let valid = match (checker.record_at(info.loc)?, key) {
                    (Some(Record::SlotSigned(r)), Some(k))
                        if r.slot_id == a.slot_id
                            && r.doc_id == *doc_id
                            && r.key_id == a.key_id =>
                    {
                        let msg = sign_message(
                            doc_id,
                            &locked.commitment,
                            &r.slot_id,
                            &r.key_id,
                            &k.owner,
                            r.approved_at,
                        );
                        MlDsa65::verify(&k.public_key, &msg, CTX_DOC, &r.signature)
                    }
                    _ => false,
                };
                report.signature_valid = Some(valid);
                integrity &= valid;
            }
            slots.push(report);
        }

        let signed_count = slots.iter().filter(|s| s.signed).count();
        let mut rep = DocumentReport {
            verdict: Verdict::Sah,
            reason: None,
            doc_id: Some(*doc_id),
            checked_slot: None,
            owner: Some(doc.owner),
            locked_at: Some(doc.locked_at),
            locked_in_block: Some(doc.loc.height),
            supersedes: doc.supersedes,
            superseded_by: None,
            revoked_at: None,
            revoke_reason: None,
            slots,
            signed_count,
            ledger_integrity: integrity,
        };

        // 3. Putuskan hasil. Integritas rusak selalu menang.
        if !integrity {
            rep.verdict = Verdict::TidakSah;
            rep.reason = Some("tanda tangan atau catatan ledger tidak valid".into());
            return Ok(rep);
        }
        match &doc.status {
            DocStatus::Revoked { at, reason } => {
                rep.verdict = Verdict::Dicabut;
                rep.revoked_at = Some(*at);
                rep.revoke_reason = Some(*reason);
                rep.reason = Some("dokumen telah dicabut penerbitnya".into());
            }
            DocStatus::Superseded { by, .. } => {
                rep.verdict = Verdict::Digantikan;
                rep.superseded_by = Some(*by);
                rep.reason = Some("dokumen telah digantikan versi yang lebih baru".into());
            }
            DocStatus::Active => {
                if rep.signed_count < rep.slots.len() {
                    rep.verdict = Verdict::BelumLengkap;
                    rep.reason = Some(format!(
                        "{} dari {} penanda tangan telah menandatangani",
                        rep.signed_count,
                        rep.slots.len()
                    ));
                }
            }
        }
        Ok(rep)
    }

    /// Verifikasi dari QR (ID slot).
    pub fn verify_slot(&self, slot_id: &SlotId) -> Result<DocumentReport, LedgerError> {
        let Some(slot) = self.state().slots.get(slot_id) else {
            return Ok(DocumentReport::unknown(
                "ID tanda tangan tidak dikenal atau dokumen belum dikunci",
            ));
        };
        let mut rep = self.verify_document(&slot.doc_id, None)?;
        rep.checked_slot = Some(*slot_id);
        Ok(rep)
    }
}
