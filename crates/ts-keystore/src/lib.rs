//! # ts-keystore — manajemen kunci minimal (`docs/04` §3, `docs/08` §10)
//!
//! - Yang disimpan per kunci hanya **seed 32 byte** (FIPS 204 ξ), dienkripsi
//!   AES-256-GCM dengan **master key** yang TIDAK disimpan di disk ini.
//! - AAD = KeyId, sehingga ciphertext tidak bisa ditukar antar-kunci.
//! - Seed dihapus dari memori segera setelah dipakai.
//! - Master key yang salah terdeteksi saat keystore dibuka.

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use std::path::Path;
use ts_crypto::{CryptoError, MlDsa65, SecretSeed, SignatureScheme, aead, random};
use ts_types::KeyId;
use zeroize::Zeroizing;

const SEEDS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("seeds");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

const META_CHECK: &str = "master_check";
const META_PLATFORM: &str = "platform_key_id";
const CHECK_AAD: &[u8] = b"TS/keystore/check/v1";
const CHECK_PLAINTEXT: &[u8] = b"trustsign-keystore-ok";

#[derive(Debug, thiserror::Error)]
pub enum KeystoreError {
    #[error("penyimpanan: {0}")]
    Store(#[from] redb::Error),
    #[error("kriptografi: {0}")]
    Crypto(#[from] CryptoError),
    #[error("kunci tidak ditemukan di keystore")]
    UnknownKey,
    #[error("master key salah untuk keystore ini")]
    WrongMasterKey,
    #[error("master key harus 64 karakter heksadesimal (32 byte)")]
    InvalidMasterKey,
}

macro_rules! from_redb {
    ($($t:ty),*) => {$(
        impl From<$t> for KeystoreError {
            fn from(e: $t) -> Self { KeystoreError::Store(e.into()) }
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

/// Master key 32 byte. Diambil dari variabel lingkungan / secret manager.
pub struct MasterKey(Zeroizing<[u8; 32]>);

impl MasterKey {
    pub fn from_hex(s: &str) -> Result<Self, KeystoreError> {
        let v = Zeroizing::new(hex::decode(s.trim()).map_err(|_| KeystoreError::InvalidMasterKey)?);
        let arr: [u8; 32] = v
            .as_slice()
            .try_into()
            .map_err(|_| KeystoreError::InvalidMasterKey)?;
        Ok(MasterKey(Zeroizing::new(arr)))
    }

    /// Master key baru (untuk perintah `keygen-master`).
    pub fn generate_hex() -> Zeroizing<String> {
        let k: Zeroizing<[u8; 32]> = Zeroizing::new(random::array());
        Zeroizing::new(hex::encode(*k))
    }

    fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

pub struct Keystore {
    db: Database,
    master: MasterKey,
}

impl Keystore {
    /// Buka (atau buat) keystore. Gagal jika master key tidak cocok dengan
    /// master key yang dipakai saat keystore pertama kali dibuat.
    pub fn open(path: &Path, master: MasterKey) -> Result<Self, KeystoreError> {
        let db = Database::create(path)?;
        let w = db.begin_write()?;
        {
            w.open_table(SEEDS)?;
            let mut meta = w.open_table(META)?;
            let existing = meta.get(META_CHECK)?.map(|v| v.value().to_vec());
            match existing {
                Some(sealed) => {
                    let pt = aead::open(master.bytes(), CHECK_AAD, &sealed)
                        .map_err(|_| KeystoreError::WrongMasterKey)?;
                    if pt.as_slice() != CHECK_PLAINTEXT {
                        return Err(KeystoreError::WrongMasterKey);
                    }
                }
                None => {
                    let sealed = aead::seal(master.bytes(), CHECK_AAD, CHECK_PLAINTEXT)?;
                    meta.insert(META_CHECK, sealed.as_slice())?;
                }
            }
        }
        w.commit()?;
        Ok(Keystore { db, master })
    }

    /// Buat pasangan kunci ML-DSA-65 baru. Mengembalikan (KeyId, kunci publik).
    pub fn create_key(&self) -> Result<(KeyId, Vec<u8>), KeystoreError> {
        let seed = SecretSeed::random();
        let pk = MlDsa65::public_key_from_seed(&seed);
        let key_id = KeyId::from_public_key(&pk);
        let sealed = aead::seal(self.master.bytes(), key_id.as_bytes(), seed.expose())?;
        let w = self.db.begin_write()?;
        {
            w.open_table(SEEDS)?
                .insert(key_id.as_bytes().as_slice(), sealed.as_slice())?;
        }
        w.commit()?;
        Ok((key_id, pk))
    }

    pub fn contains(&self, key_id: &KeyId) -> Result<bool, KeystoreError> {
        let r = self.db.begin_read()?;
        Ok(r.open_table(SEEDS)?
            .get(key_id.as_bytes().as_slice())?
            .is_some())
    }

    fn seed(&self, key_id: &KeyId) -> Result<SecretSeed, KeystoreError> {
        let r = self.db.begin_read()?;
        let t = r.open_table(SEEDS)?;
        let sealed = t
            .get(key_id.as_bytes().as_slice())?
            .ok_or(KeystoreError::UnknownKey)?;
        let pt = aead::open(self.master.bytes(), key_id.as_bytes(), sealed.value())?;
        Ok(SecretSeed::from_slice(&pt)?)
    }

    /// Kunci publik (dibangkitkan ulang dari seed).
    pub fn public_key(&self, key_id: &KeyId) -> Result<Vec<u8>, KeystoreError> {
        Ok(MlDsa65::public_key_from_seed(&self.seed(key_id)?))
    }

    /// Tanda tangan ML-DSA-65 (hedged) dengan kunci `key_id`.
    pub fn sign(&self, key_id: &KeyId, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, KeystoreError> {
        let seed = self.seed(key_id)?;
        Ok(MlDsa65::sign(&seed, msg, ctx)?)
    }

    /// KeyId kunci platform, jika sudah dibuat.
    pub fn platform_key(&self) -> Result<Option<KeyId>, KeystoreError> {
        let r = self.db.begin_read()?;
        let t = r.open_table(META)?;
        Ok(t.get(META_PLATFORM)?.and_then(|v| {
            let arr: [u8; 32] = v.value().try_into().ok()?;
            Some(KeyId(ts_crypto::Hash32(arr)))
        }))
    }

    /// Ambil kunci platform, atau buat jika belum ada.
    /// Mengembalikan (KeyId, kunci publik, baru_dibuat).
    pub fn ensure_platform_key(&self) -> Result<(KeyId, Vec<u8>, bool), KeystoreError> {
        if let Some(k) = self.platform_key()? {
            return Ok((k, self.public_key(&k)?, false));
        }
        let (k, pk) = self.create_key()?;
        let w = self.db.begin_write()?;
        {
            w.open_table(META)?
                .insert(META_PLATFORM, k.as_bytes().as_slice())?;
        }
        w.commit()?;
        Ok((k, pk, true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk() -> MasterKey {
        MasterKey::from_hex(&"11".repeat(32)).unwrap()
    }

    #[test]
    fn buat_tanda_tangani_verifikasi() {
        let dir = tempfile::tempdir().unwrap();
        let ks = Keystore::open(&dir.path().join("k.redb"), mk()).unwrap();
        let (id, pk) = ks.create_key().unwrap();
        assert_eq!(KeyId::from_public_key(&pk), id);
        assert_eq!(ks.public_key(&id).unwrap(), pk);
        let sig = ks.sign(&id, b"m", b"TS/doc/v1").unwrap();
        assert!(MlDsa65::verify(&pk, b"m", b"TS/doc/v1", &sig));
        assert!(matches!(
            ks.sign(&KeyId(ts_crypto::Hash32([0; 32])), b"m", b""),
            Err(KeystoreError::UnknownKey)
        ));
    }

    #[test]
    fn master_key_salah_ditolak() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.redb");
        drop(Keystore::open(&p, mk()).unwrap());
        let other = MasterKey::from_hex(&"22".repeat(32)).unwrap();
        assert!(matches!(
            Keystore::open(&p, other),
            Err(KeystoreError::WrongMasterKey)
        ));
        assert!(Keystore::open(&p, mk()).is_ok());
    }

    #[test]
    fn seed_tidak_tersimpan_polos() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.redb");
        let ks = Keystore::open(&p, mk()).unwrap();
        let (id, _) = ks.create_key().unwrap();
        let seed = ks.seed(&id).unwrap();
        drop(ks);
        let raw = std::fs::read(&p).unwrap();
        assert!(
            !raw.windows(32).any(|w| w == seed.expose()),
            "seed polos ditemukan di berkas"
        );
    }

    #[test]
    fn kunci_platform_dibuat_sekali() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.redb");
        let ks = Keystore::open(&p, mk()).unwrap();
        let (a, _, created) = ks.ensure_platform_key().unwrap();
        assert!(created);
        drop(ks);
        let ks = Keystore::open(&p, mk()).unwrap();
        let (b, _, created) = ks.ensure_platform_key().unwrap();
        assert!(!created);
        assert_eq!(a, b);
    }

    #[test]
    fn master_key_format_salah() {
        assert!(MasterKey::from_hex("abc").is_err());
        assert!(MasterKey::from_hex(&"zz".repeat(32)).is_err());
        assert_eq!(MasterKey::generate_hex().len(), 64);
    }
}
