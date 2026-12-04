//! [`Engine`]: alur lengkap TrustSign di atas keystore, ledger, dan dokumen.
//!
//! Alur penulisan: permintaan → record → antrean WAL (persisten) → kanal ke
//! *block builder* (thread tunggal) → blok bersegel → tanda terima.

use crate::error::EngineError;
use std::path::PathBuf;
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;
use ts_crypto::{Hash32, random};
use ts_docs::detect::find_slots;
use ts_docs::qr::{qr_png, slot_url};
use ts_docs::stamp::{Stamp, stamp_pdf};
use ts_docs::{file_hash, looks_like_pdf};
use ts_keystore::{Keystore, MasterKey};
use ts_ledger::{
    DocumentReport, Ledger, PlatformSigner, PrivateIndex, Receipt, RecordLoc, ReplayMode, RuleError,
};
use ts_types::message::{CTX_DOC, commitment, sign_message};
use ts_types::record::{ALG_ML_DSA_65, MAX_SLOTS_PER_DOCUMENT};
use ts_types::{
    DocId, DocumentLocked, KeyId, KeyRegistered, NewStatus, Pseudonym, Record, SignedCheckpoint,
    SlotAssignment, SlotId, SlotSigned, StatusChanged, StatusTarget,
};

/// Batas ukuran PDF yang diterima (50 MiB).
pub const MAX_PDF_BYTES: usize = 50 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Config {
    pub data_dir: PathBuf,
    /// Dasar URL verifikasi publik, mis. `https://verify.trustsign.id`.
    pub verify_base: String,
    /// Waktu tunggu maksimum pengumpulan record sebelum blok dibentuk.
    pub block_interval: Duration,
    /// Jumlah record maksimum per blok.
    pub max_batch: usize,
}

impl Config {
    pub fn new(data_dir: impl Into<PathBuf>, verify_base: impl Into<String>) -> Self {
        Config {
            data_dir: data_dir.into(),
            verify_base: verify_base.into(),
            block_interval: Duration::from_millis(200),
            max_batch: 500,
        }
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Penandatangan platform berbasis keystore.
struct KsSigner {
    keystore: Arc<Keystore>,
    key_id: KeyId,
}

impl PlatformSigner for KsSigner {
    fn key_id(&self) -> KeyId {
        self.key_id
    }
    fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, String> {
        self.keystore
            .sign(&self.key_id, msg, ctx)
            .map_err(|e| e.to_string())
    }
}

type Reply = oneshot::Sender<Result<RecordLoc, RuleError>>;

struct Job {
    pending_id: u64,
    record: Record,
    reply: Option<Reply>,
}

/// Slot baru beserta QR-nya (Mode B: ditempel pengguna di Word/Excel).
pub struct SlotTicket {
    pub slot_id: SlotId,
    pub url: String,
    pub qr_png: Vec<u8>,
}

pub struct LockRequest {
    pub pdf: Vec<u8>,
    pub owner: Pseudonym,
    pub slots: Vec<SlotAssignment>,
    pub supersedes: Option<DocId>,
}

#[derive(Debug)]
pub struct LockResult {
    pub doc_id: DocId,
    pub commitment: Hash32,
    pub salt: [u8; 32],
    pub file_hash: Hash32,
    pub receipt: Receipt,
}

#[derive(Debug)]
pub struct KeyInfo {
    pub key_id: KeyId,
    pub public_key: Vec<u8>,
    pub receipt: Receipt,
}

pub struct Engine {
    config: Config,
    ledger: Arc<RwLock<Ledger>>,
    keystore: Arc<Keystore>,
    index: PrivateIndex,
    platform_key: KeyId,
    jobs: Mutex<Option<std_mpsc::Sender<Job>>>,
    builder: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for Engine {
    /// Tutup kanal lalu tunggu block builder selesai, agar berkas ledger
    /// tertutup rapi sebelum engine dibuka lagi.
    fn drop(&mut self) {
        self.jobs.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(h) = self
            .builder
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = h.join();
        }
    }
}

impl Engine {
    /// Buka semua penyimpanan, buat genesis jika perlu, jalankan block builder.
    pub fn start(config: Config, master: MasterKey) -> Result<Arc<Engine>, EngineError> {
        std::fs::create_dir_all(&config.data_dir).map_err(EngineError::internal)?;
        let keystore = Arc::new(
            Keystore::open(&config.data_dir.join("keystore.redb"), master)
                .map_err(EngineError::internal)?,
        );
        let (platform_key, platform_pk, _) = keystore
            .ensure_platform_key()
            .map_err(EngineError::internal)?;
        let signer = KsSigner {
            keystore: keystore.clone(),
            key_id: platform_key,
        };

        let mut ledger = Ledger::open(&config.data_dir.join("ledger.redb"), ReplayMode::Fast)
            .map_err(EngineError::internal)?;
        if !ledger.is_initialized() {
            let now = now_ms();
            let genesis = KeyRegistered {
                key_id: platform_key,
                algorithm: ALG_ML_DSA_65,
                public_key: platform_pk,
                owner: Pseudonym::PLATFORM,
                registered_at: now,
            };
            ledger
                .create_genesis(vec![genesis], &signer, now)
                .map_err(EngineError::internal)?;
        }
        if !ledger.state().validators.contains(&platform_key) {
            return Err(EngineError::Internal(
                "kunci platform di keystore bukan validator ledger ini (keystore/ledger tidak berpasangan)".into(),
            ));
        }
        let pending = ledger.pending().map_err(EngineError::internal)?;
        let index = PrivateIndex::open(&config.data_dir.join("private_index.redb"))
            .map_err(EngineError::internal)?;

        let ledger = Arc::new(RwLock::new(ledger));
        let (tx, rx) = std_mpsc::channel::<Job>();

        // Record yang tertinggal di antrean dari proses sebelumnya.
        for (pending_id, record) in pending {
            let _ = tx.send(Job {
                pending_id,
                record,
                reply: None,
            });
        }

        let builder_ledger = ledger.clone();
        let interval = config.block_interval;
        let max_batch = config.max_batch.max(1);
        let handle = thread::Builder::new()
            .name("ts-block-builder".into())
            .spawn(move || block_builder(rx, builder_ledger, signer, interval, max_batch))
            .map_err(EngineError::internal)?;

        Ok(Arc::new(Engine {
            config,
            ledger,
            keystore,
            index,
            platform_key,
            jobs: Mutex::new(Some(tx)),
            builder: Mutex::new(Some(handle)),
        }))
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn platform_key(&self) -> KeyId {
        self.platform_key
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Ledger> {
        self.ledger.read().unwrap_or_else(|p| p.into_inner())
    }

    /// Antrekan record dan tunggu sampai masuk blok (atau ditolak).
    async fn submit(&self, record: Record) -> Result<Receipt, EngineError> {
        let pending_id = self
            .read()
            .enqueue(&record)
            .map_err(EngineError::internal)?;
        let (tx, rx) = oneshot::channel();
        let sender = self.jobs.lock().unwrap_or_else(|p| p.into_inner()).clone();
        sender
            .ok_or_else(|| EngineError::Internal("engine sedang berhenti".into()))?
            .send(Job {
                pending_id,
                record,
                reply: Some(tx),
            })
            .map_err(|_| EngineError::Internal("block builder berhenti".into()))?;
        let loc = rx
            .await
            .map_err(|_| EngineError::Internal("block builder berhenti".into()))?
            .map_err(EngineError::Rejected)?;
        self.read().receipt(loc).map_err(EngineError::internal)
    }

    // ------------------------------------------------------------- kunci

    /// Buat kunci ML-DSA-65 kustodian untuk pengguna dan daftarkan ke ledger.
    pub async fn create_key(&self, owner: Pseudonym) -> Result<KeyInfo, EngineError> {
        if owner == Pseudonym::PLATFORM {
            return Err(EngineError::BadRequest(
                "pseudonim dicadangkan untuk platform".into(),
            ));
        }
        let (key_id, public_key) = self.keystore.create_key().map_err(EngineError::internal)?;
        let rec = Record::KeyRegistered(KeyRegistered {
            key_id,
            algorithm: ALG_ML_DSA_65,
            public_key: public_key.clone(),
            owner,
            registered_at: now_ms(),
        });
        let receipt = self.submit(rec).await?;
        Ok(KeyInfo {
            key_id,
            public_key,
            receipt,
        })
    }

    pub async fn disable_key(&self, key_id: KeyId, reason: u16) -> Result<Receipt, EngineError> {
        if key_id == self.platform_key {
            return Err(EngineError::BadRequest(
                "kunci platform tidak bisa dinonaktifkan lewat API".into(),
            ));
        }
        self.submit(Record::StatusChanged(StatusChanged {
            target: StatusTarget::Key(key_id),
            new_status: NewStatus::KeyDisabled,
            reason,
            effective_at: now_ms(),
        }))
        .await
    }

    // ------------------------------------------------------------- slot & QR

    /// Buat `count` slot baru (status DIPESAN dikelola aplikasi) + gambar QR.
    pub fn new_slots(&self, count: usize) -> Result<Vec<SlotTicket>, EngineError> {
        if count == 0 || count > MAX_SLOTS_PER_DOCUMENT {
            return Err(EngineError::BadRequest(format!(
                "jumlah slot harus 1–{MAX_SLOTS_PER_DOCUMENT}"
            )));
        }
        (0..count)
            .map(|_| {
                let slot_id = SlotId::random();
                let url = slot_url(&self.config.verify_base, &slot_id);
                let qr_png = qr_png(&url).map_err(EngineError::internal)?;
                Ok(SlotTicket {
                    slot_id,
                    url,
                    qr_png,
                })
            })
            .collect()
    }

    /// Mode A: tempel QR ke PDF. Belum mengunci apa pun.
    pub fn stamp(&self, pdf: &[u8], stamps: &[Stamp]) -> Result<Vec<u8>, EngineError> {
        check_pdf(pdf)?;
        stamp_pdf(pdf, &self.config.verify_base, stamps)
            .map_err(|e| EngineError::BadRequest(e.to_string()))
    }

    // ------------------------------------------------------------- dokumen

    /// Kunci dokumen: berkas final (sudah ber-QR) di-hash, commitment dicatat.
    ///
    /// Berlaku untuk Mode A dan B: setiap slot yang diminta WAJIB ada sebagai
    /// QR terbaca di PDF, dan tidak boleh ada QR TrustSign lain/tiruan.
    pub async fn lock_document(&self, req: LockRequest) -> Result<LockResult, EngineError> {
        check_pdf(&req.pdf)?;
        if req.slots.is_empty() || req.slots.len() > MAX_SLOTS_PER_DOCUMENT {
            return Err(EngineError::BadRequest(format!(
                "jumlah slot harus 1–{MAX_SLOTS_PER_DOCUMENT}"
            )));
        }

        let (found, suspicious) = find_slots(&req.pdf, &self.config.verify_base)
            .map_err(|e| EngineError::BadRequest(e.to_string()))?;
        if !suspicious.is_empty() {
            return Err(EngineError::BadRequest(format!(
                "PDF memuat QR yang meniru TrustSign: {}",
                suspicious.join(", ")
            )));
        }
        let missing: Vec<String> = req
            .slots
            .iter()
            .filter(|s| !found.contains(&s.slot_id))
            .map(|s| s.slot_id.to_string())
            .collect();
        if !missing.is_empty() {
            return Err(EngineError::BadRequest(format!(
                "QR slot berikut tidak terbaca di PDF (ekspor ulang dengan kualitas gambar tinggi): {}",
                missing.join(", ")
            )));
        }
        let foreign: Vec<String> = found
            .iter()
            .filter(|f| !req.slots.iter().any(|s| s.slot_id == **f))
            .map(|f| f.to_string())
            .collect();
        if !foreign.is_empty() {
            return Err(EngineError::BadRequest(format!(
                "PDF memuat QR TrustSign yang bukan milik dokumen ini: {}",
                foreign.join(", ")
            )));
        }

        let fh = file_hash(&req.pdf);
        let salt: [u8; 32] = random::array();
        let c = commitment(&salt, &fh);
        let doc_id = DocId::random();

        // Indeks ditulis lebih dulu; dibatalkan jika ledger menolak.
        self.index
            .insert(&fh, &doc_id, &salt)
            .map_err(|e| match e {
                ts_ledger::index::IndexError::DuplicateFile => {
                    EngineError::Conflict("berkas identik sudah pernah dikunci".into())
                }
                other => EngineError::internal(other),
            })?;

        let rec = Record::DocumentLocked(DocumentLocked {
            doc_id,
            commitment: c,
            owner: req.owner,
            locked_at: now_ms(),
            supersedes: req.supersedes,
            slots: req.slots,
        });
        match self.submit(rec).await {
            Ok(receipt) => Ok(LockResult {
                doc_id,
                commitment: c,
                salt,
                file_hash: fh,
                receipt,
            }),
            Err(e) => {
                let _ = self.index.remove(&fh, &doc_id);
                Err(e)
            }
        }
    }

    /// Penanda tangan menyetujui slot (dipanggil aplikasi SETELAH OTP lolos).
    pub async fn sign_slot(&self, slot_id: SlotId, key_id: KeyId) -> Result<Receipt, EngineError> {
        let approved_at = now_ms();
        let msg = {
            let ledger = self.read();
            let st = ledger.state();
            let slot = st
                .slots
                .get(&slot_id)
                .ok_or_else(|| EngineError::NotFound("slot belum dikunci".into()))?;
            if slot.key_id != key_id {
                return Err(EngineError::Rejected(RuleError::WrongKeyForSlot));
            }
            if slot.signed.is_some() {
                return Err(EngineError::Rejected(RuleError::SlotAlreadySigned));
            }
            let key = st
                .keys
                .get(&key_id)
                .ok_or(EngineError::Rejected(RuleError::UnknownKey))?;
            if !key.is_active() {
                return Err(EngineError::Rejected(RuleError::KeyDisabled));
            }
            let doc = &st.docs[&slot.doc_id];
            if doc.status != ts_ledger::DocStatus::Active {
                return Err(EngineError::Rejected(RuleError::DocumentNotActive));
            }
            (
                slot.doc_id,
                sign_message(
                    &slot.doc_id,
                    &doc.commitment,
                    &slot_id,
                    &key_id,
                    &key.owner,
                    approved_at,
                ),
            )
        };
        let (doc_id, msg) = msg;
        let signature = self
            .keystore
            .sign(&key_id, &msg, CTX_DOC)
            .map_err(|e| match e {
                ts_keystore::KeystoreError::UnknownKey => {
                    EngineError::BadRequest("kunci ini tidak dikelola engine ini".into())
                }
                other => EngineError::internal(other),
            })?;
        self.submit(Record::SlotSigned(SlotSigned {
            slot_id,
            doc_id,
            key_id,
            approved_at,
            signature,
        }))
        .await
    }

    pub async fn revoke_document(
        &self,
        doc_id: DocId,
        reason: u16,
    ) -> Result<Receipt, EngineError> {
        self.submit(Record::StatusChanged(StatusChanged {
            target: StatusTarget::Document(doc_id),
            new_status: NewStatus::DocRevoked,
            reason,
            effective_at: now_ms(),
        }))
        .await
    }

    // ------------------------------------------------------------- verifikasi

    /// Verifikasi dari QR (ID slot).
    pub fn verify_slot(&self, slot_id: &SlotId) -> Result<DocumentReport, EngineError> {
        self.read()
            .verify_slot(slot_id)
            .map_err(EngineError::internal)
    }

    /// Verifikasi berkas yang diunggah pemeriksa. Berkas tidak disimpan.
    pub fn verify_file(&self, bytes: &[u8]) -> Result<DocumentReport, EngineError> {
        let fh = file_hash(bytes);
        let Some(doc_id) = self
            .index
            .doc_for_file(&fh)
            .map_err(EngineError::internal)?
        else {
            return Ok(DocumentReport::invalid(
                "berkas tidak cocok dengan dokumen TrustSign mana pun (palsu atau telah diubah)",
            ));
        };
        let (salt, stored_fh) = self
            .index
            .doc_info(&doc_id)
            .map_err(EngineError::internal)?
            .ok_or_else(|| EngineError::Internal("indeks privat tidak lengkap".into()))?;
        if stored_fh != fh {
            return Ok(DocumentReport::invalid("indeks privat tidak konsisten"));
        }
        let c = commitment(&salt, &fh);
        self.read()
            .verify_document(&doc_id, Some(&c))
            .map_err(EngineError::internal)
    }

    // ------------------------------------------------------------- rantai

    pub fn with_ledger<T>(&self, f: impl FnOnce(&Ledger) -> T) -> T {
        f(&self.read())
    }

    /// Buat checkpoint dan tulis salinan JSON ke `data_dir/checkpoints/`.
    pub fn checkpoint(&self) -> Result<SignedCheckpoint, EngineError> {
        let signer = KsSigner {
            keystore: self.keystore.clone(),
            key_id: self.platform_key,
        };
        let cp = self
            .ledger
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .make_checkpoint(&signer, now_ms())
            .map_err(EngineError::internal)?;
        let dir = self.config.data_dir.join("checkpoints");
        std::fs::create_dir_all(&dir).map_err(EngineError::internal)?;
        let json = serde_json::to_vec_pretty(&crate::dto::CheckpointDto::from(&cp))
            .map_err(EngineError::internal)?;
        std::fs::write(dir.join(format!("{:012}.json", cp.checkpoint.height)), json)
            .map_err(EngineError::internal)?;
        Ok(cp)
    }

    pub fn audit(&self) -> Result<ts_ledger::ledger::AuditReport, EngineError> {
        self.read().audit().map_err(EngineError::internal)
    }
}

fn check_pdf(pdf: &[u8]) -> Result<(), EngineError> {
    if pdf.len() > MAX_PDF_BYTES {
        return Err(EngineError::BadRequest(
            "PDF terlalu besar (maks 50 MiB)".into(),
        ));
    }
    if !looks_like_pdf(pdf) {
        return Err(EngineError::BadRequest("berkas bukan PDF".into()));
    }
    Ok(())
}

/// Thread tunggal penulis ledger: kumpulkan record, bentuk blok, balas.
fn block_builder(
    rx: std_mpsc::Receiver<Job>,
    ledger: Arc<RwLock<Ledger>>,
    signer: KsSigner,
    interval: Duration,
    max_batch: usize,
) {
    while let Ok(first) = rx.recv() {
        let mut jobs = vec![first];
        let deadline = Instant::now() + interval;
        while jobs.len() < max_batch {
            let left = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok(j) => jobs.push(j),
                Err(_) => break,
            }
        }

        let batch: Vec<(u64, Record)> = jobs
            .iter()
            .map(|j| (j.pending_id, j.record.clone()))
            .collect();
        let outcome = {
            let mut l = ledger.write().unwrap_or_else(|p| p.into_inner());
            l.build_block(batch, now_ms(), &signer)
        };
        match outcome {
            Ok(out) => {
                for (job, (_, result)) in jobs.into_iter().zip(out.results) {
                    if let Some(reply) = job.reply {
                        let _ = reply.send(result);
                    }
                }
            }
            Err(e) => {
                // Kegagalan penyimpanan: ledger ditandai tidak konsisten. Semua
                // permintaan dibatalkan; engine harus dijalankan ulang.
                eprintln!("[trustsign] pembentukan blok gagal: {e}");
                drop(jobs);
            }
        }
    }
}
