//! Aturan tingkat blok: urutan rantai, akar Merkle, dan segel validator.

use crate::state::{RecordLoc, RuleError, State};
use ts_crypto::{Hash32, MlDsa65, SignatureScheme};
use ts_types::block::{BLOCK_VERSION, MAX_RECORDS_PER_BLOCK};
use ts_types::message::CTX_BLOCK;
use ts_types::{Block, Record};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    #[error("versi blok tidak didukung")]
    Version,
    #[error("tinggi blok salah: diharapkan {expected}, didapat {got}")]
    Height { expected: u64, got: u64 },
    #[error("prev_hash tidak cocok dengan blok sebelumnya")]
    PrevHash,
    #[error("waktu blok mundur dari blok sebelumnya")]
    TimestampBackwards,
    #[error("blok kosong atau terlalu besar")]
    RecordCount,
    #[error("akar Merkle tidak cocok dengan isi record")]
    RecordsRoot,
    #[error("pengusul blok bukan validator aktif")]
    Proposer,
    #[error("segel blok tidak lengkap atau ganda")]
    Seals,
    #[error("segel blok oleh kunci yang bukan validator aktif")]
    SealNotValidator,
    #[error("tanda tangan segel blok tidak valid")]
    SealSignature,
    #[error("record ke-{index} ditolak: {err}")]
    Rule { index: u32, err: RuleError },
}

/// Posisi ujung rantai yang dipakai untuk memeriksa blok berikutnya.
#[derive(Clone, Copy, Debug)]
pub struct Parent {
    pub height: u64,
    pub hash: Hash32,
    pub timestamp: u64,
}

/// Periksa header blok terhadap induknya (tanpa segel dan tanpa isi record).
pub fn check_header(block: &Block, parent: Option<Parent>) -> Result<(), ChainError> {
    let h = &block.header;
    if h.version != BLOCK_VERSION {
        return Err(ChainError::Version);
    }
    match parent {
        None => {
            if h.height != 0 {
                return Err(ChainError::Height {
                    expected: 0,
                    got: h.height,
                });
            }
            if h.prev_hash != Hash32::ZERO {
                return Err(ChainError::PrevHash);
            }
        }
        Some(p) => {
            if h.height != p.height + 1 {
                return Err(ChainError::Height {
                    expected: p.height + 1,
                    got: h.height,
                });
            }
            if h.prev_hash != p.hash {
                return Err(ChainError::PrevHash);
            }
            if h.timestamp < p.timestamp {
                return Err(ChainError::TimestampBackwards);
            }
        }
    }
    if block.records.is_empty()
        || block.records.len() > MAX_RECORDS_PER_BLOCK
        || h.record_count as usize != block.records.len()
    {
        return Err(ChainError::RecordCount);
    }
    if block.compute_records_root() != h.records_root {
        return Err(ChainError::RecordsRoot);
    }
    Ok(())
}

/// Periksa segel. `state` harus sudah memuat validator (untuk genesis:
/// state setelah record genesis diterapkan).
pub fn check_seals(
    block: &Block,
    state: &State,
    verify_signatures: bool,
) -> Result<(), ChainError> {
    let proposer = block.header.proposer;
    let is_active_validator =
        |k| state.validators.contains(k) && state.keys.get(k).is_some_and(|ks| ks.is_active());
    if !is_active_validator(&proposer) {
        return Err(ChainError::Proposer);
    }
    if block.seals.is_empty() || block.seals[0].key_id != proposer {
        return Err(ChainError::Seals);
    }
    let mut seen = std::collections::BTreeSet::new();
    let hash = block.hash();
    for seal in &block.seals {
        if !seen.insert(seal.key_id) {
            return Err(ChainError::Seals);
        }
        if !is_active_validator(&seal.key_id) {
            return Err(ChainError::SealNotValidator);
        }
        if verify_signatures {
            let pk = &state.keys[&seal.key_id].public_key;
            if !MlDsa65::verify(pk, hash.as_bytes(), CTX_BLOCK, &seal.signature) {
                return Err(ChainError::SealSignature);
            }
        }
    }
    Ok(())
}

/// Validasi penuh satu blok lalu terapkan ke `state`.
///
/// Untuk blok non-genesis, segel diperiksa SEBELUM record diterapkan (validator
/// sudah dikenal). Untuk genesis, record diterapkan dulu karena validator
/// justru didefinisikan oleh isi genesis. Jika gagal, `state` bisa sudah
/// berubah sebagian: pemanggil wajib membuang state tersebut.
pub fn apply_block(
    state: &mut State,
    block: &Block,
    parent: Option<Parent>,
    verify_signatures: bool,
) -> Result<(), ChainError> {
    check_header(block, parent)?;
    let genesis = parent.is_none();
    if !genesis {
        check_seals(block, state, verify_signatures)?;
    }
    for (i, rec) in block.records.iter().enumerate() {
        if genesis && !matches!(rec, Record::KeyRegistered(_)) {
            return Err(ChainError::Rule {
                index: i as u32,
                err: RuleError::GenesisOnlyPlatformKeys,
            });
        }
        let loc = RecordLoc {
            height: block.header.height,
            index: i as u32,
        };
        state
            .apply(rec, block.header.timestamp, loc, verify_signatures)
            .map_err(|err| ChainError::Rule {
                index: i as u32,
                err,
            })?;
    }
    if genesis {
        check_seals(block, state, verify_signatures)?;
    }
    Ok(())
}
