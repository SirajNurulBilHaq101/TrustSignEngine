//! Empat jenis record ledger (lihat `docs/08` §6 dan `SPEC-encoding.md`).
//!
//! Setiap record diawali `tag (u8)` dan `versi (u8)`. Versi saat ini: 1.

use crate::codec::{DecodeError, Reader, Writer};
use crate::id::{DocId, KeyId, Pseudonym, SlotId};
use ts_crypto::{Hash32, MlDsa65, SignatureScheme};

pub const RECORD_VERSION: u8 = 1;

pub const TAG_KEY_REGISTERED: u8 = 0x01;
pub const TAG_DOCUMENT_LOCKED: u8 = 0x02;
pub const TAG_SLOT_SIGNED: u8 = 0x03;
pub const TAG_STATUS_CHANGED: u8 = 0x04;

/// Kode algoritma ML-DSA-65 di record `KeyRegistered`.
pub const ALG_ML_DSA_65: u8 = MlDsa65::ALGORITHM_ID;

/// Panjang kunci publik per kode algoritma.
pub fn public_key_len(algorithm: u8) -> Option<usize> {
    match algorithm {
        ALG_ML_DSA_65 => Some(MlDsa65::PUBLIC_KEY_LEN),
        _ => None,
    }
}

/// Panjang tanda tangan pada record `SlotSigned` versi 1 (ML-DSA-65).
pub const SIGNATURE_LEN_V1: usize = MlDsa65::SIGNATURE_LEN;

/// Batas jumlah slot per dokumen (mencegah record raksasa).
pub const MAX_SLOTS_PER_DOCUMENT: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRegistered {
    pub key_id: KeyId,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
    pub owner: Pseudonym,
    pub registered_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotAssignment {
    pub slot_id: SlotId,
    pub key_id: KeyId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentLocked {
    pub doc_id: DocId,
    /// `C = SHA3-256("TS/commit/v1" ∥ salt ∥ file_hash)`
    pub commitment: Hash32,
    pub owner: Pseudonym,
    pub locked_at: u64,
    /// Dokumen lama yang digantikan versi ini (opsional).
    pub supersedes: Option<DocId>,
    pub slots: Vec<SlotAssignment>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotSigned {
    pub slot_id: SlotId,
    pub doc_id: DocId,
    pub key_id: KeyId,
    pub approved_at: u64,
    /// ML-DSA-65 atas `message::sign_message(...)`, context `TS/doc/v1`.
    pub signature: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusTarget {
    Document(DocId),
    Key(KeyId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NewStatus {
    /// Dokumen dicabut penerbitnya.
    DocRevoked = 1,
    /// Kunci dinonaktifkan: tanda tangan baru dengan kunci ini ditolak.
    KeyDisabled = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusChanged {
    pub target: StatusTarget,
    pub new_status: NewStatus,
    pub reason: u16,
    pub effective_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    KeyRegistered(KeyRegistered),
    DocumentLocked(DocumentLocked),
    SlotSigned(SlotSigned),
    StatusChanged(StatusChanged),
}

const TARGET_DOCUMENT: u8 = 1;
const TARGET_KEY: u8 = 2;

impl Record {
    pub fn tag(&self) -> u8 {
        match self {
            Record::KeyRegistered(_) => TAG_KEY_REGISTERED,
            Record::DocumentLocked(_) => TAG_DOCUMENT_LOCKED,
            Record::SlotSigned(_) => TAG_SLOT_SIGNED,
            Record::StatusChanged(_) => TAG_STATUS_CHANGED,
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Record::KeyRegistered(_) => "KeyRegistered",
            Record::DocumentLocked(_) => "DocumentLocked",
            Record::SlotSigned(_) => "SlotSigned",
            Record::StatusChanged(_) => "StatusChanged",
        }
    }

    /// Encoding kanonis.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(self.tag()).u8(RECORD_VERSION);
        match self {
            Record::KeyRegistered(r) => {
                w.fixed(r.key_id.as_bytes())
                    .u8(r.algorithm)
                    .fixed(&r.public_key)
                    .fixed(r.owner.as_bytes())
                    .u64(r.registered_at);
            }
            Record::DocumentLocked(r) => {
                w.fixed(r.doc_id.as_bytes())
                    .fixed(r.commitment.as_bytes())
                    .fixed(r.owner.as_bytes())
                    .u64(r.locked_at);
                match r.supersedes {
                    Some(old) => w.u8(1).fixed(old.as_bytes()),
                    None => w.u8(0).fixed(&[0u8; 16]),
                };
                w.u32(r.slots.len() as u32);
                for s in &r.slots {
                    w.fixed(s.slot_id.as_bytes()).fixed(s.key_id.as_bytes());
                }
            }
            Record::SlotSigned(r) => {
                w.fixed(r.slot_id.as_bytes())
                    .fixed(r.doc_id.as_bytes())
                    .fixed(r.key_id.as_bytes())
                    .u64(r.approved_at)
                    .fixed(&r.signature);
            }
            Record::StatusChanged(r) => {
                let mut target = [0u8; 32];
                let kind = match r.target {
                    StatusTarget::Document(d) => {
                        target[..16].copy_from_slice(d.as_bytes());
                        TARGET_DOCUMENT
                    }
                    StatusTarget::Key(k) => {
                        target.copy_from_slice(k.as_bytes());
                        TARGET_KEY
                    }
                };
                w.u8(kind)
                    .fixed(&target)
                    .u8(r.new_status as u8)
                    .u16(r.reason)
                    .u64(r.effective_at);
            }
        }
        w.finish()
    }

    /// Decoding ketat: menolak tag/versi tak dikenal, panjang salah, sisa byte,
    /// dan kombinasi nilai yang tidak sah. `decode(encode(x)) == x` dan
    /// `encode(decode(b)) == b` untuk semua `b` yang diterima.
    pub fn decode(bytes: &[u8]) -> Result<Record, DecodeError> {
        let mut r = Reader::new(bytes);
        let tag = r.u8()?;
        let version = r.u8()?;
        if version != RECORD_VERSION {
            return Err(DecodeError::UnsupportedVersion(version as u16));
        }
        let rec = match tag {
            TAG_KEY_REGISTERED => {
                let key_id = KeyId(Hash32(r.array()?));
                let algorithm = r.u8()?;
                let len = public_key_len(algorithm)
                    .ok_or(DecodeError::Invalid("algoritma tidak dikenal"))?;
                let public_key = r.bytes(len)?.to_vec();
                let owner = Pseudonym(r.array()?);
                let registered_at = r.u64()?;
                Record::KeyRegistered(KeyRegistered {
                    key_id,
                    algorithm,
                    public_key,
                    owner,
                    registered_at,
                })
            }
            TAG_DOCUMENT_LOCKED => {
                let doc_id = DocId(r.array()?);
                let commitment = Hash32(r.array()?);
                let owner = Pseudonym(r.array()?);
                let locked_at = r.u64()?;
                let flag = r.u8()?;
                let old: [u8; 16] = r.array()?;
                let supersedes = match flag {
                    0 if old == [0u8; 16] => None,
                    1 => Some(DocId(old)),
                    _ => return Err(DecodeError::Invalid("penanda supersedes tidak sah")),
                };
                let n = r.u32()? as usize;
                if n > MAX_SLOTS_PER_DOCUMENT {
                    return Err(DecodeError::Invalid("terlalu banyak slot"));
                }
                let mut slots = Vec::with_capacity(n);
                for _ in 0..n {
                    let slot_id = SlotId(r.array()?);
                    let key_id = KeyId(Hash32(r.array()?));
                    slots.push(SlotAssignment { slot_id, key_id });
                }
                Record::DocumentLocked(DocumentLocked {
                    doc_id,
                    commitment,
                    owner,
                    locked_at,
                    supersedes,
                    slots,
                })
            }
            TAG_SLOT_SIGNED => {
                let slot_id = SlotId(r.array()?);
                let doc_id = DocId(r.array()?);
                let key_id = KeyId(Hash32(r.array()?));
                let approved_at = r.u64()?;
                let signature = r.bytes(SIGNATURE_LEN_V1)?.to_vec();
                Record::SlotSigned(SlotSigned {
                    slot_id,
                    doc_id,
                    key_id,
                    approved_at,
                    signature,
                })
            }
            TAG_STATUS_CHANGED => {
                let kind = r.u8()?;
                let target_bytes: [u8; 32] = r.array()?;
                let status = r.u8()?;
                let reason = r.u16()?;
                let effective_at = r.u64()?;
                let (target, new_status) = match (kind, status) {
                    (TARGET_DOCUMENT, 1) => {
                        if target_bytes[16..] != [0u8; 16] {
                            return Err(DecodeError::Invalid("padding DocId bukan nol"));
                        }
                        let mut d = [0u8; 16];
                        d.copy_from_slice(&target_bytes[..16]);
                        (StatusTarget::Document(DocId(d)), NewStatus::DocRevoked)
                    }
                    (TARGET_KEY, 2) => (
                        StatusTarget::Key(KeyId(Hash32(target_bytes))),
                        NewStatus::KeyDisabled,
                    ),
                    _ => return Err(DecodeError::Invalid("kombinasi target/status tidak sah")),
                };
                Record::StatusChanged(StatusChanged {
                    target,
                    new_status,
                    reason,
                    effective_at,
                })
            }
            other => return Err(DecodeError::UnknownTag(other)),
        };
        r.finish()?;
        Ok(rec)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn sample_records() -> Vec<Record> {
        vec![
            Record::KeyRegistered(KeyRegistered {
                key_id: KeyId(Hash32([1; 32])),
                algorithm: ALG_ML_DSA_65,
                public_key: vec![2; 1952],
                owner: Pseudonym([3; 16]),
                registered_at: 1_764_806_400_000,
            }),
            Record::DocumentLocked(DocumentLocked {
                doc_id: DocId([4; 16]),
                commitment: Hash32([5; 32]),
                owner: Pseudonym([6; 16]),
                locked_at: 7,
                supersedes: Some(DocId([8; 16])),
                slots: vec![
                    SlotAssignment {
                        slot_id: SlotId([9; 16]),
                        key_id: KeyId(Hash32([10; 32])),
                    },
                    SlotAssignment {
                        slot_id: SlotId([11; 16]),
                        key_id: KeyId(Hash32([12; 32])),
                    },
                ],
            }),
            Record::DocumentLocked(DocumentLocked {
                doc_id: DocId([4; 16]),
                commitment: Hash32([5; 32]),
                owner: Pseudonym([6; 16]),
                locked_at: 7,
                supersedes: None,
                slots: vec![SlotAssignment {
                    slot_id: SlotId([9; 16]),
                    key_id: KeyId(Hash32([10; 32])),
                }],
            }),
            Record::SlotSigned(SlotSigned {
                slot_id: SlotId([13; 16]),
                doc_id: DocId([14; 16]),
                key_id: KeyId(Hash32([15; 32])),
                approved_at: 16,
                signature: vec![17; 3309],
            }),
            Record::StatusChanged(StatusChanged {
                target: StatusTarget::Document(DocId([18; 16])),
                new_status: NewStatus::DocRevoked,
                reason: 3,
                effective_at: 19,
            }),
            Record::StatusChanged(StatusChanged {
                target: StatusTarget::Key(KeyId(Hash32([20; 32]))),
                new_status: NewStatus::KeyDisabled,
                reason: 1,
                effective_at: 21,
            }),
        ]
    }

    #[test]
    fn bolak_balik_semua_record() {
        for rec in sample_records() {
            let b = rec.encode();
            let back = Record::decode(&b).unwrap();
            assert_eq!(back, rec);
            assert_eq!(back.encode(), b, "encoding harus stabil");
        }
    }

    #[test]
    fn ukuran_record_sesuai_spesifikasi() {
        let recs = sample_records();
        assert_eq!(recs[0].encode().len(), 2 + 32 + 1 + 1952 + 16 + 8);
        assert_eq!(
            recs[1].encode().len(),
            2 + 16 + 32 + 16 + 8 + 1 + 16 + 4 + 2 * 48
        );
        assert_eq!(recs[3].encode().len(), 2 + 16 + 16 + 32 + 8 + 3309);
        assert_eq!(recs[4].encode().len(), 2 + 1 + 32 + 1 + 2 + 8);
    }

    #[test]
    fn vektor_uji_status_changed() {
        // Vektor ini juga tercantum di SPEC-encoding.md §6.4. Jika berubah,
        // berarti format byte berubah — wajib menaikkan versi record.
        let rec = Record::StatusChanged(StatusChanged {
            target: StatusTarget::Document(DocId([0xAB; 16])),
            new_status: NewStatus::DocRevoked,
            reason: 0x0102,
            effective_at: 0x0000_019A_E0F1_2C00,
        });
        assert_eq!(
            hex::encode(rec.encode()),
            concat!(
                "0401",
                "01",
                "abababababababababababababababab",
                "00000000000000000000000000000000",
                "01",
                "0201",
                "002cf1e09a010000"
            )
        );
    }

    #[test]
    fn tag_dan_versi_asing_ditolak() {
        let mut b = sample_records()[4].encode();
        b[0] = 0x09;
        assert_eq!(Record::decode(&b), Err(DecodeError::UnknownTag(0x09)));
        let mut b = sample_records()[4].encode();
        b[1] = 2;
        assert_eq!(Record::decode(&b), Err(DecodeError::UnsupportedVersion(2)));
    }

    #[test]
    fn sisa_byte_dan_data_terpotong_ditolak() {
        let mut b = sample_records()[3].encode();
        b.push(0);
        assert_eq!(Record::decode(&b), Err(DecodeError::TrailingBytes));
        let b = sample_records()[3].encode();
        assert_eq!(
            Record::decode(&b[..b.len() - 1]),
            Err(DecodeError::UnexpectedEnd)
        );
    }

    #[test]
    fn kombinasi_status_tidak_sah_ditolak() {
        // target dokumen + status KeyDisabled
        let mut b = sample_records()[4].encode();
        b[2 + 1 + 32] = 2;
        assert!(matches!(Record::decode(&b), Err(DecodeError::Invalid(_))));
        // padding DocId tidak nol
        let mut b = sample_records()[4].encode();
        b[2 + 1 + 20] = 1;
        assert!(matches!(Record::decode(&b), Err(DecodeError::Invalid(_))));
    }

    #[test]
    fn supersedes_tidak_kanonis_ditolak() {
        // flag 0 tetapi DocId lama tidak nol → dua encoding untuk nilai yang sama, ditolak
        let mut b = sample_records()[2].encode();
        let off = 2 + 16 + 32 + 16 + 8 + 1;
        b[off] = 1;
        assert!(matches!(Record::decode(&b), Err(DecodeError::Invalid(_))));
    }
}
