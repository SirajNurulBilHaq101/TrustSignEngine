//! State turunan ledger dan **aturan validasi** (state machine, `docs/08` §7).
//!
//! Setiap fungsi `apply_*` memeriksa SEMUA syarat terlebih dahulu, dan baru
//! mengubah state jika semuanya lolos. Record yang ditolak tidak meninggalkan
//! jejak apa pun di state.

use crate::MAX_CLOCK_SKEW_MS;
use std::collections::{BTreeMap, BTreeSet};
use ts_crypto::{Hash32, MlDsa65, SignatureScheme};
use ts_types::message::{CTX_DOC, sign_message};
use ts_types::record::{MAX_SLOTS_PER_DOCUMENT, public_key_len};
use ts_types::{
    DocId, DocumentLocked, KeyId, KeyRegistered, NewStatus, Pseudonym, Record, SlotAssignment,
    SlotId, SlotSigned, StatusChanged, StatusTarget,
};

/// Lokasi record di rantai: (tinggi blok, indeks record di blok).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecordLoc {
    pub height: u64,
    pub index: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyState {
    pub algorithm: u8,
    pub public_key: Vec<u8>,
    pub owner: Pseudonym,
    pub registered_at: u64,
    pub disabled_at: Option<u64>,
    pub loc: RecordLoc,
}

impl KeyState {
    pub fn is_active(&self) -> bool {
        self.disabled_at.is_none()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DocStatus {
    Active,
    Revoked { at: u64, reason: u16 },
    Superseded { by: DocId, at: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocState {
    pub commitment: Hash32,
    pub owner: Pseudonym,
    pub locked_at: u64,
    pub supersedes: Option<DocId>,
    pub slots: Vec<SlotAssignment>,
    pub status: DocStatus,
    pub loc: RecordLoc,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedInfo {
    pub approved_at: u64,
    pub loc: RecordLoc,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotState {
    pub doc_id: DocId,
    pub key_id: KeyId,
    pub signed: Option<SignedInfo>,
}

/// Alasan record ditolak. Pesan berbahasa Indonesia karena diteruskan ke aplikasi.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    #[error("kunci sudah terdaftar")]
    KeyAlreadyExists,
    #[error("key_id tidak sama dengan SHA3-256(kunci publik)")]
    KeyIdMismatch,
    #[error("algoritma kunci tidak dikenal")]
    UnknownAlgorithm,
    #[error("panjang kunci publik salah")]
    PublicKeyLength,
    #[error("kunci platform hanya boleh didaftarkan di blok genesis")]
    PlatformKeyOutsideGenesis,
    #[error("blok genesis hanya boleh berisi kunci platform")]
    GenesisOnlyPlatformKeys,
    #[error("dokumen sudah terdaftar")]
    DocAlreadyExists,
    #[error("dokumen harus memiliki minimal satu slot")]
    NoSlots,
    #[error("terlalu banyak slot")]
    TooManySlots,
    #[error("slot ganda di dokumen yang sama")]
    DuplicateSlot,
    #[error("slot sudah pernah dipakai dokumen lain")]
    SlotAlreadyUsed,
    #[error("kunci tidak terdaftar")]
    UnknownKey,
    #[error("kunci sudah dinonaktifkan")]
    KeyDisabled,
    #[error("dokumen yang digantikan tidak ditemukan")]
    SupersededDocUnknown,
    #[error("dokumen yang digantikan sudah tidak aktif")]
    SupersededDocNotActive,
    #[error("slot tidak ditemukan")]
    UnknownSlot,
    #[error("slot bukan milik dokumen ini")]
    SlotDocMismatch,
    #[error("slot sudah ditandatangani")]
    SlotAlreadySigned,
    #[error("kunci bukan kunci yang ditetapkan untuk slot ini")]
    WrongKeyForSlot,
    #[error("dokumen sudah dicabut atau digantikan")]
    DocumentNotActive,
    #[error("waktu persetujuan lebih awal dari waktu penguncian dokumen")]
    ApprovedBeforeLock,
    #[error("waktu di record terlalu jauh di depan waktu blok")]
    TimestampInFuture,
    #[error("tanda tangan ML-DSA tidak valid")]
    InvalidSignature,
    #[error("target perubahan status tidak ditemukan")]
    StatusTargetUnknown,
    #[error("status sudah tidak aktif; tidak bisa diubah lagi")]
    StatusAlreadyFinal,
}

/// State lengkap yang diturunkan dari rantai blok.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub keys: BTreeMap<KeyId, KeyState>,
    pub docs: BTreeMap<DocId, DocState>,
    pub slots: BTreeMap<SlotId, SlotState>,
    /// Kunci penyegel blok, ditetapkan oleh blok genesis.
    pub validators: BTreeSet<KeyId>,
    pub total_records: u64,
}

fn check_time(t: u64, block_time: u64) -> Result<(), RuleError> {
    if t > block_time.saturating_add(MAX_CLOCK_SKEW_MS) {
        Err(RuleError::TimestampInFuture)
    } else {
        Ok(())
    }
}

impl State {
    /// Terapkan satu record. `verify_signatures = false` hanya dipakai saat
    /// *replay* cepat dari penyimpanan lokal yang sudah pernah divalidasi penuh.
    pub fn apply(
        &mut self,
        rec: &Record,
        block_time: u64,
        loc: RecordLoc,
        verify_signatures: bool,
    ) -> Result<(), RuleError> {
        match rec {
            Record::KeyRegistered(r) => self.apply_key(r, block_time, loc),
            Record::DocumentLocked(r) => self.apply_lock(r, block_time, loc),
            Record::SlotSigned(r) => self.apply_sign(r, block_time, loc, verify_signatures),
            Record::StatusChanged(r) => self.apply_status(r, block_time),
        }?;
        self.total_records += 1;
        Ok(())
    }

    fn apply_key(
        &mut self,
        r: &KeyRegistered,
        block_time: u64,
        loc: RecordLoc,
    ) -> Result<(), RuleError> {
        let is_genesis = loc.height == 0;
        let is_platform = r.owner == Pseudonym::PLATFORM;
        if is_genesis && !is_platform {
            return Err(RuleError::GenesisOnlyPlatformKeys);
        }
        if !is_genesis && is_platform {
            return Err(RuleError::PlatformKeyOutsideGenesis);
        }
        if self.keys.contains_key(&r.key_id) {
            return Err(RuleError::KeyAlreadyExists);
        }
        let len = public_key_len(r.algorithm).ok_or(RuleError::UnknownAlgorithm)?;
        if r.public_key.len() != len {
            return Err(RuleError::PublicKeyLength);
        }
        if KeyId::from_public_key(&r.public_key) != r.key_id {
            return Err(RuleError::KeyIdMismatch);
        }
        check_time(r.registered_at, block_time)?;

        self.keys.insert(
            r.key_id,
            KeyState {
                algorithm: r.algorithm,
                public_key: r.public_key.clone(),
                owner: r.owner,
                registered_at: r.registered_at,
                disabled_at: None,
                loc,
            },
        );
        if is_genesis {
            self.validators.insert(r.key_id);
        }
        Ok(())
    }

    fn apply_lock(
        &mut self,
        r: &DocumentLocked,
        block_time: u64,
        loc: RecordLoc,
    ) -> Result<(), RuleError> {
        if self.docs.contains_key(&r.doc_id) {
            return Err(RuleError::DocAlreadyExists);
        }
        if r.slots.is_empty() {
            return Err(RuleError::NoSlots);
        }
        if r.slots.len() > MAX_SLOTS_PER_DOCUMENT {
            return Err(RuleError::TooManySlots);
        }
        let mut seen = BTreeSet::new();
        for s in &r.slots {
            if !seen.insert(s.slot_id) {
                return Err(RuleError::DuplicateSlot);
            }
            if self.slots.contains_key(&s.slot_id) {
                return Err(RuleError::SlotAlreadyUsed);
            }
            let key = self.keys.get(&s.key_id).ok_or(RuleError::UnknownKey)?;
            if !key.is_active() {
                return Err(RuleError::KeyDisabled);
            }
        }
        if let Some(old) = r.supersedes {
            let old_doc = self.docs.get(&old).ok_or(RuleError::SupersededDocUnknown)?;
            if old_doc.status != DocStatus::Active {
                return Err(RuleError::SupersededDocNotActive);
            }
        }
        check_time(r.locked_at, block_time)?;

        // Semua syarat lolos: ubah state.
        if let Some(d) = r.supersedes.and_then(|old| self.docs.get_mut(&old)) {
            d.status = DocStatus::Superseded {
                by: r.doc_id,
                at: r.locked_at,
            };
        }
        for s in &r.slots {
            self.slots.insert(
                s.slot_id,
                SlotState {
                    doc_id: r.doc_id,
                    key_id: s.key_id,
                    signed: None,
                },
            );
        }
        self.docs.insert(
            r.doc_id,
            DocState {
                commitment: r.commitment,
                owner: r.owner,
                locked_at: r.locked_at,
                supersedes: r.supersedes,
                slots: r.slots.clone(),
                status: DocStatus::Active,
                loc,
            },
        );
        Ok(())
    }

    fn apply_sign(
        &mut self,
        r: &SlotSigned,
        block_time: u64,
        loc: RecordLoc,
        verify_signatures: bool,
    ) -> Result<(), RuleError> {
        let slot = self.slots.get(&r.slot_id).ok_or(RuleError::UnknownSlot)?;
        if slot.doc_id != r.doc_id {
            return Err(RuleError::SlotDocMismatch);
        }
        if slot.signed.is_some() {
            return Err(RuleError::SlotAlreadySigned);
        }
        if slot.key_id != r.key_id {
            return Err(RuleError::WrongKeyForSlot);
        }
        let key = self.keys.get(&r.key_id).ok_or(RuleError::UnknownKey)?;
        if !key.is_active() {
            return Err(RuleError::KeyDisabled);
        }
        let doc = self.docs.get(&r.doc_id).ok_or(RuleError::SlotDocMismatch)?;
        if doc.status != DocStatus::Active {
            return Err(RuleError::DocumentNotActive);
        }
        if r.approved_at < doc.locked_at {
            return Err(RuleError::ApprovedBeforeLock);
        }
        check_time(r.approved_at, block_time)?;
        if verify_signatures {
            let msg = sign_message(
                &r.doc_id,
                &doc.commitment,
                &r.slot_id,
                &r.key_id,
                &key.owner,
                r.approved_at,
            );
            if !MlDsa65::verify(&key.public_key, &msg, CTX_DOC, &r.signature) {
                return Err(RuleError::InvalidSignature);
            }
        }

        let slot = self.slots.get_mut(&r.slot_id).expect("sudah diperiksa");
        slot.signed = Some(SignedInfo {
            approved_at: r.approved_at,
            loc,
        });
        Ok(())
    }

    fn apply_status(&mut self, r: &StatusChanged, block_time: u64) -> Result<(), RuleError> {
        check_time(r.effective_at, block_time)?;
        match (r.target, r.new_status) {
            (StatusTarget::Document(d), NewStatus::DocRevoked) => {
                let doc = self
                    .docs
                    .get_mut(&d)
                    .ok_or(RuleError::StatusTargetUnknown)?;
                if doc.status != DocStatus::Active {
                    return Err(RuleError::StatusAlreadyFinal);
                }
                doc.status = DocStatus::Revoked {
                    at: r.effective_at,
                    reason: r.reason,
                };
            }
            (StatusTarget::Key(k), NewStatus::KeyDisabled) => {
                let key = self
                    .keys
                    .get_mut(&k)
                    .ok_or(RuleError::StatusTargetUnknown)?;
                if key.disabled_at.is_some() {
                    return Err(RuleError::StatusAlreadyFinal);
                }
                key.disabled_at = Some(r.effective_at);
            }
            // Kombinasi lain sudah ditolak decoder; dijaga juga di sini.
            _ => return Err(RuleError::StatusTargetUnknown),
        }
        Ok(())
    }
}
