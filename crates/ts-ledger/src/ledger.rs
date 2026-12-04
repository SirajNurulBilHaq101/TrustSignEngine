//! [`Ledger`]: menggabungkan penyimpanan, state, pembentukan blok, replay,
//! checkpoint, dan audit.

use crate::chain::{self, ChainError, Parent};
use crate::state::{RecordLoc, RuleError, State};
use crate::store::Store;
use std::path::Path;
use ts_crypto::{Hash32, MlDsa65, SignatureScheme};
use ts_types::block::{BLOCK_VERSION, MAX_RECORDS_PER_BLOCK};
use ts_types::checkpoint::CHECKPOINT_VERSION;
use ts_types::message::{CTX_BLOCK, CTX_CHECKPOINT};
use ts_types::{
    Block, BlockHeader, Checkpoint, DecodeError, KeyId, KeyRegistered, Record, Seal,
    SignedCheckpoint, merkle,
};

/// Penandatangan platform (penyegel blok dan checkpoint). Diimplementasikan
/// oleh keystore; ledger tidak pernah memegang kunci privat.
pub trait PlatformSigner {
    fn key_id(&self) -> KeyId;
    fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, String>;
}

/// Cara membangun ulang state saat ledger dibuka.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayMode {
    /// Periksa struktur rantai, akar Merkle, dan semua aturan, tetapi tidak
    /// memverifikasi ulang tanda tangan ML-DSA (cepat; untuk start-up).
    Fast,
    /// Verifikasi semuanya termasuk setiap tanda tangan (untuk audit).
    Full,
}

#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("penyimpanan: {0}")]
    Store(#[from] redb::Error),
    #[error("data rusak di tinggi {height}: {err}")]
    Decode { height: u64, err: DecodeError },
    #[error("rantai tidak valid di tinggi {height}: {err}")]
    Chain { height: u64, err: ChainError },
    #[error("ledger belum memiliki blok genesis")]
    NoGenesis,
    #[error("ledger sudah memiliki blok genesis")]
    AlreadyInitialized,
    #[error("penandatangan platform bukan validator aktif")]
    SignerNotValidator,
    #[error("penandatangan platform gagal: {0}")]
    Signer(String),
    #[error("batch terlalu besar")]
    BatchTooLarge,
    #[error("ledger tidak konsisten setelah kegagalan penyimpanan; jalankan ulang engine")]
    Poisoned,
    #[error("tidak ditemukan")]
    NotFound,
    #[error("state hasil audit berbeda dengan state berjalan")]
    StateMismatch,
    #[error("checkpoint di tinggi {0} tidak cocok dengan rantai")]
    CheckpointMismatch(u64),
}

macro_rules! from_redb {
    ($($t:ty),*) => {$(
        impl From<$t> for LedgerError {
            fn from(e: $t) -> Self { LedgerError::Store(e.into()) }
        }
    )*};
}
from_redb!(
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError
);

/// Ujung rantai saat ini.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tip {
    pub height: u64,
    pub hash: Hash32,
    pub timestamp: u64,
}

impl From<Tip> for Parent {
    fn from(t: Tip) -> Parent {
        Parent {
            height: t.height,
            hash: t.hash,
            timestamp: t.timestamp,
        }
    }
}

/// Tanda terima: bukti bahwa satu record tercatat di blok bersegel.
#[derive(Clone, Debug)]
pub struct Receipt {
    pub loc: RecordLoc,
    pub leaf: Hash32,
    pub proof: Vec<Hash32>,
    pub header: BlockHeader,
    pub block_hash: Hash32,
    pub seals: Vec<Seal>,
}

impl Receipt {
    /// Periksa bukti inklusi Merkle terhadap header (tanpa engine).
    pub fn verify_inclusion(&self) -> bool {
        merkle::verify_inclusion(
            &self.leaf,
            self.loc.index as u64,
            self.header.record_count as u64,
            &self.proof,
            &self.header.records_root,
        )
    }
}

/// Hasil satu putaran pembentukan blok.
#[derive(Debug)]
pub struct BuildOutcome {
    pub block: Option<Block>,
    /// Per entri antrean: lokasi jika diterima, atau alasan penolakan.
    pub results: Vec<(u64, Result<RecordLoc, RuleError>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    pub blocks: u64,
    pub records: u64,
    pub checkpoints_verified: usize,
}

pub struct Ledger {
    store: Store,
    state: State,
    tip: Option<Tip>,
    poisoned: bool,
}

impl Ledger {
    /// Buka (atau buat) ledger dan bangun ulang state dari semua blok.
    pub fn open(path: &Path, mode: ReplayMode) -> Result<Self, LedgerError> {
        let store = Store::open(path)?;
        let (state, tip) = replay(&store, mode)?;
        Ok(Ledger {
            store,
            state,
            tip,
            poisoned: false,
        })
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    pub fn tip(&self) -> Option<Tip> {
        self.tip
    }

    pub fn is_initialized(&self) -> bool {
        self.tip.is_some()
    }

    #[doc(hidden)]
    pub fn store(&self) -> &Store {
        &self.store
    }

    fn ensure_healthy(&self) -> Result<(), LedgerError> {
        if self.poisoned {
            Err(LedgerError::Poisoned)
        } else {
            Ok(())
        }
    }

    /// Buat blok genesis berisi kunci-kunci platform (validator).
    pub fn create_genesis(
        &mut self,
        platform_keys: Vec<KeyRegistered>,
        signer: &dyn PlatformSigner,
        now: u64,
    ) -> Result<Block, LedgerError> {
        self.ensure_healthy()?;
        if self.tip.is_some() {
            return Err(LedgerError::AlreadyInitialized);
        }
        let records: Vec<Record> = platform_keys
            .into_iter()
            .map(Record::KeyRegistered)
            .collect();
        let block = seal_block(0, Hash32::ZERO, now, records, signer)?;
        let mut state = State::default();
        chain::apply_block(&mut state, &block, None, true)
            .map_err(|err| LedgerError::Chain { height: 0, err })?;
        self.store.append_block(0, &block.encode(), &[])?;
        self.tip = Some(Tip {
            height: 0,
            hash: block.hash(),
            timestamp: block.header.timestamp,
        });
        self.state = state;
        Ok(block)
    }

    /// Masukkan record ke antrean persisten (WAL). Record di antrean tetap
    /// aman walau engine mati sebelum blok berikutnya dibentuk.
    pub fn enqueue(&self, rec: &Record) -> Result<u64, LedgerError> {
        self.ensure_healthy()?;
        Ok(self.store.enqueue_pending(&rec.encode())?)
    }

    /// Isi antrean yang belum masuk blok (urut). Entri yang tidak bisa
    /// di-decode dibuang dari antrean.
    pub fn pending(&self) -> Result<Vec<(u64, Record)>, LedgerError> {
        let mut out = Vec::new();
        let mut broken = Vec::new();
        for (id, bytes) in self.store.list_pending()? {
            match Record::decode(&bytes) {
                Ok(r) => out.push((id, r)),
                Err(_) => broken.push(id),
            }
        }
        if !broken.is_empty() {
            self.store.remove_pending(&broken)?;
        }
        Ok(out)
    }

    /// Bentuk satu blok dari `batch`. Record yang melanggar aturan ditolak
    /// (tidak masuk blok) tanpa memengaruhi record lain. Blok dan penghapusan
    /// entri antrean disimpan dalam satu transaksi atomik.
    pub fn build_block(
        &mut self,
        batch: Vec<(u64, Record)>,
        now: u64,
        signer: &dyn PlatformSigner,
    ) -> Result<BuildOutcome, LedgerError> {
        self.ensure_healthy()?;
        let tip = self.tip.ok_or(LedgerError::NoGenesis)?;
        if batch.len() > MAX_RECORDS_PER_BLOCK {
            return Err(LedgerError::BatchTooLarge);
        }
        let proposer = signer.key_id();
        let signer_ok = self.state.validators.contains(&proposer)
            && self
                .state
                .keys
                .get(&proposer)
                .is_some_and(|k| k.is_active());
        if !signer_ok {
            return Err(LedgerError::SignerNotValidator);
        }

        let height = tip.height + 1;
        let timestamp = now.max(tip.timestamp);
        let ids: Vec<u64> = batch.iter().map(|(id, _)| *id).collect();
        let mut accepted = Vec::new();
        let mut results = Vec::with_capacity(batch.len());
        for (id, rec) in batch {
            let loc = RecordLoc {
                height,
                index: accepted.len() as u32,
            };
            // `apply` memeriksa semua syarat sebelum mengubah state.
            match self.state.apply(&rec, timestamp, loc, true) {
                Ok(()) => {
                    accepted.push(rec);
                    results.push((id, Ok(loc)));
                }
                Err(e) => results.push((id, Err(e))),
            }
        }

        if accepted.is_empty() {
            self.store.remove_pending(&ids)?;
            return Ok(BuildOutcome {
                block: None,
                results,
            });
        }

        let block = match seal_block(height, tip.hash, timestamp, accepted, signer) {
            Ok(b) => b,
            Err(e) => {
                // State sudah berubah tetapi blok gagal dibentuk.
                self.poisoned = true;
                return Err(e);
            }
        };
        if let Err(e) = self.store.append_block(height, &block.encode(), &ids) {
            self.poisoned = true;
            return Err(e.into());
        }
        self.tip = Some(Tip {
            height,
            hash: block.hash(),
            timestamp,
        });
        Ok(BuildOutcome {
            block: Some(block),
            results,
        })
    }

    pub fn block(&self, height: u64) -> Result<Option<Block>, LedgerError> {
        match self.store.get_block(height)? {
            None => Ok(None),
            Some(bytes) => Block::decode(&bytes)
                .map(Some)
                .map_err(|err| LedgerError::Decode { height, err }),
        }
    }

    /// Tanda terima (dengan bukti Merkle) untuk record di `loc`.
    pub fn receipt(&self, loc: RecordLoc) -> Result<Receipt, LedgerError> {
        let block = self.block(loc.height)?.ok_or(LedgerError::NotFound)?;
        let leaves = block.leaf_hashes();
        let idx = loc.index as usize;
        if idx >= leaves.len() {
            return Err(LedgerError::NotFound);
        }
        Ok(Receipt {
            loc,
            leaf: leaves[idx],
            proof: merkle::inclusion_proof(&leaves, idx),
            block_hash: block.hash(),
            header: block.header,
            seals: block.seals,
        })
    }

    /// Buat dan simpan checkpoint untuk ujung rantai saat ini.
    pub fn make_checkpoint(
        &mut self,
        signer: &dyn PlatformSigner,
        now: u64,
    ) -> Result<SignedCheckpoint, LedgerError> {
        self.ensure_healthy()?;
        let tip = self.tip.ok_or(LedgerError::NoGenesis)?;
        let checkpoint = Checkpoint {
            version: CHECKPOINT_VERSION,
            height: tip.height,
            block_hash: tip.hash,
            total_records: self.state.total_records,
            created_at: now,
            signer: signer.key_id(),
        };
        let signature = signer
            .sign(&checkpoint.encode(), CTX_CHECKPOINT)
            .map_err(LedgerError::Signer)?;
        let signed = SignedCheckpoint {
            checkpoint,
            signature,
        };
        self.store.put_checkpoint(tip.height, &signed.encode())?;
        Ok(signed)
    }

    pub fn checkpoints(&self) -> Result<Vec<SignedCheckpoint>, LedgerError> {
        self.store
            .list_checkpoints()?
            .into_iter()
            .map(|(h, b)| {
                SignedCheckpoint::decode(&b).map_err(|err| LedgerError::Decode { height: h, err })
            })
            .collect()
    }

    /// Audit penuh: putar ulang seluruh rantai dari penyimpanan dengan
    /// verifikasi SEMUA tanda tangan, pastikan state identik dengan state
    /// berjalan, dan cocokkan setiap checkpoint dengan rantai.
    pub fn audit(&self) -> Result<AuditReport, LedgerError> {
        let (state, tip) = replay(&self.store, ReplayMode::Full)?;
        if state != self.state || tip != self.tip {
            return Err(LedgerError::StateMismatch);
        }
        let checkpoints = self.checkpoints()?;
        for cp in &checkpoints {
            verify_checkpoint_against_chain(self, &state, cp)?;
        }
        Ok(AuditReport {
            blocks: tip.map(|t| t.height + 1).unwrap_or(0),
            records: state.total_records,
            checkpoints_verified: checkpoints.len(),
        })
    }
}

/// Periksa checkpoint: tanda tangan oleh validator, dan hash blok di tinggi
/// tersebut sama dengan yang tercatat di checkpoint.
pub fn verify_checkpoint_against_chain(
    ledger: &Ledger,
    state: &State,
    cp: &SignedCheckpoint,
) -> Result<(), LedgerError> {
    let c = &cp.checkpoint;
    let key = state
        .keys
        .get(&c.signer)
        .filter(|_| state.validators.contains(&c.signer));
    let sig_ok = key.is_some_and(|k| {
        MlDsa65::verify(&k.public_key, &c.encode(), CTX_CHECKPOINT, &cp.signature)
    });
    let block = ledger.block(c.height)?;
    let hash_ok = block.is_some_and(|b| b.hash() == c.block_hash);
    if sig_ok && hash_ok {
        Ok(())
    } else {
        Err(LedgerError::CheckpointMismatch(c.height))
    }
}

/// Susun header, hitung akar Merkle, dan segel blok.
fn seal_block(
    height: u64,
    prev_hash: Hash32,
    timestamp: u64,
    records: Vec<Record>,
    signer: &dyn PlatformSigner,
) -> Result<Block, LedgerError> {
    let mut block = Block {
        header: BlockHeader {
            version: BLOCK_VERSION,
            height,
            prev_hash,
            timestamp,
            records_root: Hash32::ZERO,
            record_count: records.len() as u32,
            proposer: signer.key_id(),
        },
        seals: Vec::new(),
        records,
    };
    block.header.records_root = block.compute_records_root();
    let signature = signer
        .sign(block.hash().as_bytes(), CTX_BLOCK)
        .map_err(LedgerError::Signer)?;
    block.seals.push(Seal {
        key_id: signer.key_id(),
        signature,
    });
    Ok(block)
}

fn replay(store: &Store, mode: ReplayMode) -> Result<(State, Option<Tip>), LedgerError> {
    let mut state = State::default();
    let mut tip: Option<Tip> = None;
    for (expected, (height, bytes)) in store.all_blocks()?.into_iter().enumerate() {
        if height != expected as u64 {
            return Err(LedgerError::Chain {
                height,
                err: ChainError::Height {
                    expected: expected as u64,
                    got: height,
                },
            });
        }
        let block = Block::decode(&bytes).map_err(|err| LedgerError::Decode { height, err })?;
        chain::apply_block(
            &mut state,
            &block,
            tip.map(Parent::from),
            mode == ReplayMode::Full,
        )
        .map_err(|err| LedgerError::Chain { height, err })?;
        tip = Some(Tip {
            height,
            hash: block.hash(),
            timestamp: block.header.timestamp,
        });
    }
    Ok((state, tip))
}
