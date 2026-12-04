//! Uji aturan ledger (`docs/08` §7), persistensi, audit, dan manipulasi.

use tempfile::TempDir;
use ts_crypto::{MlDsa65, SecretSeed, SignatureScheme};
use ts_ledger::{Ledger, PlatformSigner, ReplayMode, RuleError, Verdict};
use ts_types::message::{CTX_DOC, commitment, sign_message};
use ts_types::record::ALG_ML_DSA_65;
use ts_types::{
    Block, DocId, DocumentLocked, Hash32, KeyId, KeyRegistered, NewStatus, Pseudonym, Record,
    SlotAssignment, SlotId, SlotSigned, StatusChanged, StatusTarget,
};

const T0: u64 = 1_764_806_400_000; // 4 Des 2025, ms

struct Signer(SecretSeed);
impl PlatformSigner for Signer {
    fn key_id(&self) -> KeyId {
        KeyId::from_public_key(&MlDsa65::public_key_from_seed(&self.0))
    }
    fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, String> {
        MlDsa65::sign(&self.0, msg, ctx).map_err(|e| e.to_string())
    }
}

struct User {
    seed: SecretSeed,
    pseudonym: Pseudonym,
}
impl User {
    fn new() -> Self {
        User {
            seed: SecretSeed::random(),
            pseudonym: Pseudonym::random(),
        }
    }
    fn pk(&self) -> Vec<u8> {
        MlDsa65::public_key_from_seed(&self.seed)
    }
    fn key_id(&self) -> KeyId {
        KeyId::from_public_key(&self.pk())
    }
    fn register(&self, at: u64) -> Record {
        Record::KeyRegistered(KeyRegistered {
            key_id: self.key_id(),
            algorithm: ALG_ML_DSA_65,
            public_key: self.pk(),
            owner: self.pseudonym,
            registered_at: at,
        })
    }
}

struct Env {
    _dir: TempDir,
    path: std::path::PathBuf,
    ledger: Ledger,
    signer: Signer,
    now: u64,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.redb");
        let mut ledger = Ledger::open(&path, ReplayMode::Fast).unwrap();
        let signer = Signer(SecretSeed::random());
        let pk = MlDsa65::public_key_from_seed(&signer.0);
        let genesis = KeyRegistered {
            key_id: KeyId::from_public_key(&pk),
            algorithm: ALG_ML_DSA_65,
            public_key: pk,
            owner: Pseudonym::PLATFORM,
            registered_at: T0,
        };
        ledger.create_genesis(vec![genesis], &signer, T0).unwrap();
        Env {
            _dir: dir,
            path,
            ledger,
            signer,
            now: T0,
        }
    }

    /// Antrekan record lalu bentuk satu blok. Mengembalikan hasil per record.
    fn commit(&mut self, recs: Vec<Record>) -> Vec<Result<(), RuleError>> {
        self.now += 1000;
        for r in &recs {
            self.ledger.enqueue(r).unwrap();
        }
        let pending = self.ledger.pending().unwrap();
        let out = self
            .ledger
            .build_block(pending, self.now, &self.signer)
            .unwrap();
        out.results
            .into_iter()
            .map(|(_, r)| r.map(|_| ()))
            .collect()
    }

    fn ok(&mut self, recs: Vec<Record>) {
        for r in self.commit(recs) {
            r.unwrap();
        }
    }

    fn err(&mut self, rec: Record) -> RuleError {
        self.commit(vec![rec]).remove(0).unwrap_err()
    }
}

struct Doc {
    id: DocId,
    c: Hash32,
    slots: Vec<SlotAssignment>,
    locked_at: u64,
}

fn lock(doc_users: &[&User], at: u64) -> (Doc, Record) {
    let id = DocId::random();
    let c = commitment(&[7; 32], &Hash32([id.0[0]; 32]));
    let slots: Vec<_> = doc_users
        .iter()
        .map(|u| SlotAssignment {
            slot_id: SlotId::random(),
            key_id: u.key_id(),
        })
        .collect();
    let rec = Record::DocumentLocked(DocumentLocked {
        doc_id: id,
        commitment: c,
        owner: Pseudonym::random(),
        locked_at: at,
        supersedes: None,
        slots: slots.clone(),
    });
    (
        Doc {
            id,
            c,
            slots,
            locked_at: at,
        },
        rec,
    )
}

fn sign(u: &User, doc: &Doc, slot: usize, at: u64) -> Record {
    let s = doc.slots[slot];
    let msg = sign_message(&doc.id, &doc.c, &s.slot_id, &s.key_id, &u.pseudonym, at);
    Record::SlotSigned(SlotSigned {
        slot_id: s.slot_id,
        doc_id: doc.id,
        key_id: s.key_id,
        approved_at: at,
        signature: MlDsa65::sign(&u.seed, &msg, CTX_DOC).unwrap(),
    })
}

fn setup_two_signers() -> (Env, User, User, Doc) {
    let mut env = Env::new();
    let (a, b) = (User::new(), User::new());
    env.ok(vec![a.register(T0), b.register(T0)]);
    let (doc, rec) = lock(&[&a, &b], env.now);
    env.ok(vec![rec]);
    (env, a, b, doc)
}

// ---------------------------------------------------------------- alur normal

#[test]
fn genesis_menetapkan_validator() {
    let env = Env::new();
    assert_eq!(env.ledger.tip().unwrap().height, 0);
    assert!(env.ledger.state().validators.contains(&env.signer.key_id()));
    env.ledger.audit().unwrap();
}

#[test]
fn dokumen_lengkap_sah_dan_sebagian_belum_lengkap() {
    let (mut env, a, b, doc) = setup_two_signers();
    let t = doc.locked_at + 10;

    env.ok(vec![sign(&a, &doc, 0, t)]);
    let rep = env.ledger.verify_document(&doc.id, None).unwrap();
    assert_eq!(rep.verdict, Verdict::BelumLengkap);
    assert_eq!(rep.signed_count, 1);

    env.ok(vec![sign(&b, &doc, 1, t)]);
    let rep = env.ledger.verify_document(&doc.id, Some(&doc.c)).unwrap();
    assert_eq!(rep.verdict, Verdict::Sah);
    assert!(rep.ledger_integrity);
    assert!(rep.slots.iter().all(|s| s.signature_valid == Some(true)));

    let rep = env.ledger.verify_slot(&doc.slots[1].slot_id).unwrap();
    assert_eq!(rep.verdict, Verdict::Sah);
    assert_eq!(rep.checked_slot, Some(doc.slots[1].slot_id));
}

#[test]
fn commitment_berbeda_tidak_sah() {
    let (mut env, a, b, doc) = setup_two_signers();
    env.ok(vec![sign(&a, &doc, 0, env.now), sign(&b, &doc, 1, env.now)]);
    let rep = env
        .ledger
        .verify_document(&doc.id, Some(&Hash32([0xEE; 32])))
        .unwrap();
    assert_eq!(rep.verdict, Verdict::TidakSah);
}

#[test]
fn id_tidak_dikenal() {
    let env = Env::new();
    assert_eq!(
        env.ledger.verify_slot(&SlotId::random()).unwrap().verdict,
        Verdict::TidakDikenal
    );
    assert_eq!(
        env.ledger
            .verify_document(&DocId::random(), None)
            .unwrap()
            .verdict,
        Verdict::TidakDikenal
    );
}

#[test]
fn tanda_terima_membuktikan_inklusi() {
    let (env, _, _, doc) = setup_two_signers();
    let loc = env.ledger.state().docs[&doc.id].loc;
    let r = env.ledger.receipt(loc).unwrap();
    assert!(r.verify_inclusion());
    assert_eq!(r.block_hash, r.header.hash());
}

// ------------------------------------------------------- aturan DocumentLocked

#[test]
fn slot_sekali_pakai() {
    let (mut env, a, _, doc) = setup_two_signers();
    // Dokumen lain mencoba memakai slot dokumen pertama (QR disalin).
    let rec = Record::DocumentLocked(DocumentLocked {
        doc_id: DocId::random(),
        commitment: Hash32([1; 32]),
        owner: Pseudonym::random(),
        locked_at: env.now,
        supersedes: None,
        slots: vec![SlotAssignment {
            slot_id: doc.slots[0].slot_id,
            key_id: a.key_id(),
        }],
    });
    assert_eq!(env.err(rec), RuleError::SlotAlreadyUsed);
}

#[test]
fn penguncian_tidak_sah_ditolak() {
    let mut env = Env::new();
    let a = User::new();
    env.ok(vec![a.register(T0)]);
    let base = DocumentLocked {
        doc_id: DocId::random(),
        commitment: Hash32([1; 32]),
        owner: Pseudonym::random(),
        locked_at: env.now,
        supersedes: None,
        slots: vec![],
    };
    assert_eq!(
        env.err(Record::DocumentLocked(base.clone())),
        RuleError::NoSlots
    );

    let s = SlotId::random();
    let mut dup = base.clone();
    dup.slots = vec![
        SlotAssignment {
            slot_id: s,
            key_id: a.key_id()
        };
        2
    ];
    assert_eq!(
        env.err(Record::DocumentLocked(dup)),
        RuleError::DuplicateSlot
    );

    let mut unknown = base.clone();
    unknown.slots = vec![SlotAssignment {
        slot_id: SlotId::random(),
        key_id: User::new().key_id(),
    }];
    assert_eq!(
        env.err(Record::DocumentLocked(unknown)),
        RuleError::UnknownKey
    );

    let mut future = base.clone();
    future.slots = vec![SlotAssignment {
        slot_id: SlotId::random(),
        key_id: a.key_id(),
    }];
    future.locked_at = env.now + 3_600_000;
    assert_eq!(
        env.err(Record::DocumentLocked(future)),
        RuleError::TimestampInFuture
    );
}

// ----------------------------------------------------------- aturan SlotSigned

#[test]
fn slot_tidak_bisa_ditandatangani_dua_kali() {
    let (mut env, a, _, doc) = setup_two_signers();
    env.ok(vec![sign(&a, &doc, 0, env.now)]);
    assert_eq!(
        env.err(sign(&a, &doc, 0, env.now)),
        RuleError::SlotAlreadySigned
    );
}

#[test]
fn kunci_lain_tidak_bisa_menandatangani_slot_orang_lain() {
    let (mut env, a, _, doc) = setup_two_signers();
    // A mencoba menandatangani slot milik B (key_id A di record).
    let s = doc.slots[1];
    let msg = sign_message(
        &doc.id,
        &doc.c,
        &s.slot_id,
        &a.key_id(),
        &a.pseudonym,
        env.now,
    );
    let rec = Record::SlotSigned(SlotSigned {
        slot_id: s.slot_id,
        doc_id: doc.id,
        key_id: a.key_id(),
        approved_at: env.now,
        signature: MlDsa65::sign(&a.seed, &msg, CTX_DOC).unwrap(),
    });
    assert_eq!(env.err(rec), RuleError::WrongKeyForSlot);
}

#[test]
fn tanda_tangan_palsu_ditolak() {
    let (mut env, a, b, doc) = setup_two_signers();
    // 1. Byte acak
    let mut forged = sign(&b, &doc, 1, env.now);
    if let Record::SlotSigned(r) = &mut forged {
        r.signature = ts_crypto::random::array::<3309>().to_vec();
    }
    assert_eq!(env.err(forged), RuleError::InvalidSignature);

    // 2. A menandatangani atas nama B (key_id B, kunci A)
    let s = doc.slots[1];
    let msg = sign_message(
        &doc.id,
        &doc.c,
        &s.slot_id,
        &s.key_id,
        &b.pseudonym,
        env.now,
    );
    let rec = Record::SlotSigned(SlotSigned {
        slot_id: s.slot_id,
        doc_id: doc.id,
        key_id: s.key_id,
        approved_at: env.now,
        signature: MlDsa65::sign(&a.seed, &msg, CTX_DOC).unwrap(),
    });
    assert_eq!(env.err(rec), RuleError::InvalidSignature);

    // 3. Tanda tangan sah, tetapi atas commitment dokumen lain
    let other = Doc {
        c: Hash32([0x42; 32]),
        ..Doc {
            id: doc.id,
            c: doc.c,
            slots: doc.slots.clone(),
            locked_at: 0,
        }
    };
    assert_eq!(
        env.err(sign(&b, &other, 1, env.now)),
        RuleError::InvalidSignature
    );

    // 4. Tanda tangan sah, tetapi waktu persetujuan diubah setelah ditandatangani
    let mut moved = sign(&b, &doc, 1, env.now);
    if let Record::SlotSigned(r) = &mut moved {
        r.approved_at += 1;
    }
    assert_eq!(env.err(moved), RuleError::InvalidSignature);

    // Tanda tangan asli tetap diterima
    env.ok(vec![sign(&a, &doc, 0, env.now), sign(&b, &doc, 1, env.now)]);
}

#[test]
fn persetujuan_sebelum_penguncian_ditolak() {
    let (mut env, a, _, doc) = setup_two_signers();
    assert_eq!(
        env.err(sign(&a, &doc, 0, doc.locked_at - 1)),
        RuleError::ApprovedBeforeLock
    );
}

// -------------------------------------------------------- status & pencabutan

#[test]
fn dokumen_dicabut() {
    let (mut env, a, b, doc) = setup_two_signers();
    env.ok(vec![sign(&a, &doc, 0, env.now)]);
    env.ok(vec![Record::StatusChanged(StatusChanged {
        target: StatusTarget::Document(doc.id),
        new_status: NewStatus::DocRevoked,
        reason: 1,
        effective_at: env.now,
    })]);
    assert_eq!(
        env.ledger.verify_document(&doc.id, None).unwrap().verdict,
        Verdict::Dicabut
    );
    assert_eq!(
        env.err(sign(&b, &doc, 1, env.now)),
        RuleError::DocumentNotActive
    );
    // tidak bisa dicabut dua kali / dihidupkan kembali
    let again = Record::StatusChanged(StatusChanged {
        target: StatusTarget::Document(doc.id),
        new_status: NewStatus::DocRevoked,
        reason: 1,
        effective_at: env.now,
    });
    assert_eq!(env.err(again), RuleError::StatusAlreadyFinal);
}

#[test]
fn dokumen_digantikan_versi_baru() {
    let (mut env, a, b, doc) = setup_two_signers();
    env.ok(vec![sign(&a, &doc, 0, env.now), sign(&b, &doc, 1, env.now)]);
    let (mut v2, rec) = lock(&[&a], env.now + 1000);
    let rec = match rec {
        Record::DocumentLocked(mut r) => {
            r.supersedes = Some(doc.id);
            Record::DocumentLocked(r)
        }
        _ => unreachable!(),
    };
    env.ok(vec![rec]);
    v2.locked_at = env.now;
    let old = env.ledger.verify_document(&doc.id, None).unwrap();
    assert_eq!(old.verdict, Verdict::Digantikan);
    assert_eq!(old.superseded_by, Some(v2.id));
    assert_eq!(
        env.ledger.verify_document(&v2.id, None).unwrap().verdict,
        Verdict::BelumLengkap
    );
}

#[test]
fn kunci_nonaktif_tidak_bisa_menandatangani() {
    let (mut env, a, _, doc) = setup_two_signers();
    env.ok(vec![Record::StatusChanged(StatusChanged {
        target: StatusTarget::Key(a.key_id()),
        new_status: NewStatus::KeyDisabled,
        reason: 2,
        effective_at: env.now,
    })]);
    assert_eq!(env.err(sign(&a, &doc, 0, env.now)), RuleError::KeyDisabled);
    let (_, rec) = lock(&[&a], env.now);
    assert_eq!(env.err(rec), RuleError::KeyDisabled);
}

// ----------------------------------------------------------- aturan kunci

#[test]
fn pendaftaran_kunci_tidak_sah_ditolak() {
    let mut env = Env::new();
    let a = User::new();
    env.ok(vec![a.register(T0)]);
    assert_eq!(env.err(a.register(T0)), RuleError::KeyAlreadyExists);

    let mut bad = match User::new().register(T0) {
        Record::KeyRegistered(r) => r,
        _ => unreachable!(),
    };
    bad.key_id = KeyId(Hash32([1; 32]));
    assert_eq!(
        env.err(Record::KeyRegistered(bad.clone())),
        RuleError::KeyIdMismatch
    );

    // Kunci platform baru tidak boleh disisipkan setelah genesis.
    let u = User::new();
    let mut plat = match u.register(T0) {
        Record::KeyRegistered(r) => r,
        _ => unreachable!(),
    };
    plat.owner = Pseudonym::PLATFORM;
    assert_eq!(
        env.err(Record::KeyRegistered(plat)),
        RuleError::PlatformKeyOutsideGenesis
    );
}

#[test]
fn record_ditolak_tidak_mengganggu_record_lain_di_batch() {
    let (mut env, a, b, doc) = setup_two_signers();
    let before = env.ledger.state().clone();
    let results = env.commit(vec![
        sign(&a, &doc, 0, env.now),
        sign(&a, &doc, 1, env.now), // A memakai kunci sendiri untuk slot B (key_id B) → ditolak
        sign(&b, &doc, 1, env.now),
    ]);
    assert!(results[0].is_ok());
    assert_eq!(results[1], Err(RuleError::InvalidSignature));
    assert!(results[2].is_ok());
    assert_eq!(env.ledger.state().total_records, before.total_records + 2);
    assert_eq!(
        env.ledger.verify_document(&doc.id, None).unwrap().verdict,
        Verdict::Sah
    );
}

#[test]
fn batch_semua_ditolak_tidak_membuat_blok() {
    let (mut env, a, _, doc) = setup_two_signers();
    let h = env.ledger.tip().unwrap().height;
    let _ = env.commit(vec![sign(&a, &doc, 1, env.now)]);
    assert_eq!(env.ledger.tip().unwrap().height, h);
    assert!(env.ledger.pending().unwrap().is_empty());
}

// -------------------------------------------- persistensi, replay, dan audit

#[test]
fn replay_menghasilkan_state_identik() {
    let (mut env, a, b, doc) = setup_two_signers();
    env.ok(vec![sign(&a, &doc, 0, env.now), sign(&b, &doc, 1, env.now)]);
    let live = env.ledger.state().clone();
    let tip = env.ledger.tip();
    drop(env.ledger);
    for mode in [ReplayMode::Fast, ReplayMode::Full] {
        let l = Ledger::open(&env.path, mode).unwrap();
        assert_eq!(l.state(), &live);
        assert_eq!(l.tip(), tip);
    }
}

#[test]
fn antrean_bertahan_saat_engine_mati() {
    let (env, a, _, doc) = setup_two_signers();
    let rec = sign(&a, &doc, 0, env.now);
    env.ledger.enqueue(&rec).unwrap();
    drop(env.ledger); // "crash" sebelum blok dibentuk
    let mut l = Ledger::open(&env.path, ReplayMode::Fast).unwrap();
    let pending = l.pending().unwrap();
    assert_eq!(pending.len(), 1);
    let out = l.build_block(pending, env.now + 1000, &env.signer).unwrap();
    assert!(out.results[0].1.is_ok());
    assert!(l.pending().unwrap().is_empty());
}

#[test]
fn audit_dan_checkpoint() {
    let (mut env, a, b, doc) = setup_two_signers();
    env.ok(vec![sign(&a, &doc, 0, env.now)]);
    let cp1 = env.ledger.make_checkpoint(&env.signer, env.now).unwrap();
    env.ok(vec![sign(&b, &doc, 1, env.now)]);
    let cp2 = env.ledger.make_checkpoint(&env.signer, env.now).unwrap();
    assert!(cp2.checkpoint.height > cp1.checkpoint.height);
    let rep = env.ledger.audit().unwrap();
    assert_eq!(rep.checkpoints_verified, 2);
    assert_eq!(rep.records, env.ledger.state().total_records);
}

// --------------------------------------------------------------- manipulasi

fn tamper(env: &Env, height: u64, f: impl FnOnce(&mut Block)) {
    let mut b = env.ledger.block(height).unwrap().unwrap();
    f(&mut b);
    env.ledger
        .store()
        .overwrite_block_for_tamper_test(height, &b.encode())
        .unwrap();
}

#[test]
fn manipulasi_tanda_tangan_di_database_terdeteksi() {
    let (mut env, a, b, doc) = setup_two_signers();
    env.ok(vec![sign(&a, &doc, 0, env.now), sign(&b, &doc, 1, env.now)]);
    let h = env.ledger.tip().unwrap().height;
    tamper(&env, h, |blk| {
        if let Record::SlotSigned(r) = &mut blk.records[0] {
            r.signature[10] ^= 1;
        }
    });
    assert_eq!(
        env.ledger.verify_document(&doc.id, None).unwrap().verdict,
        Verdict::TidakSah
    );
    assert!(env.ledger.audit().is_err());
    drop(env.ledger);
    assert!(
        Ledger::open(&env.path, ReplayMode::Fast).is_err(),
        "akar Merkle tidak cocok"
    );
}

#[test]
fn manipulasi_header_dan_isi_sekaligus_terdeteksi_lewat_segel() {
    // Penyerang mengubah record DAN menghitung ulang akar Merkle agar cocok.
    // Segel ML-DSA platform tidak bisa ia buat ulang → tetap ketahuan.
    let (mut env, a, b, doc) = setup_two_signers();
    env.ok(vec![sign(&a, &doc, 0, env.now), sign(&b, &doc, 1, env.now)]);
    let h = env.ledger.tip().unwrap().height;
    tamper(&env, h, |blk| {
        blk.records.truncate(1);
        blk.header.record_count = 1;
        blk.header.records_root = blk.compute_records_root();
    });
    assert!(env.ledger.audit().is_err());
    let rep = env.ledger.verify_document(&doc.id, None).unwrap();
    assert_eq!(rep.verdict, Verdict::TidakSah);
}

#[test]
fn manipulasi_blok_lama_memutus_rantai() {
    let (mut env, a, _, doc) = setup_two_signers();
    env.ok(vec![sign(&a, &doc, 0, env.now)]);
    tamper(&env, 1, |blk| blk.header.timestamp += 1);
    drop(env.ledger);
    assert!(
        Ledger::open(&env.path, ReplayMode::Fast).is_err(),
        "prev_hash blok 2 tidak cocok"
    );
}
