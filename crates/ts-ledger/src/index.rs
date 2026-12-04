//! Indeks privat `private_index.redb` — TIDAK termasuk ledger dan tidak
//! pernah dipublikasikan atau direplikasi.
//!
//! - `file_hash → DocId`: untuk fitur "unggah berkas untuk verifikasi".
//! - `DocId → salt ∥ file_hash`: untuk menghitung ulang commitment.

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use std::path::Path;
use ts_crypto::Hash32;
use ts_types::DocId;

const FILE_TO_DOC: TableDefinition<&[u8], &[u8]> = TableDefinition::new("file_to_doc");
const DOC_INFO: TableDefinition<&[u8], &[u8]> = TableDefinition::new("doc_info");

#[derive(Debug, thiserror::Error)]
pub enum IndexError {
    #[error("berkas identik sudah pernah dikunci")]
    DuplicateFile,
    #[error("penyimpanan: {0}")]
    Store(#[from] redb::Error),
}

macro_rules! from_redb {
    ($($t:ty),*) => {$(
        impl From<$t> for IndexError {
            fn from(e: $t) -> Self { IndexError::Store(e.into()) }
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

pub struct PrivateIndex {
    db: Database,
}

impl PrivateIndex {
    pub fn open(path: &Path) -> Result<Self, IndexError> {
        let db = Database::create(path)?;
        let w = db.begin_write()?;
        {
            w.open_table(FILE_TO_DOC)?;
            w.open_table(DOC_INFO)?;
        }
        w.commit()?;
        Ok(PrivateIndex { db })
    }

    /// Daftarkan berkas terkunci. Ditolak jika byte berkas yang sama persis
    /// sudah pernah dikunci (satu berkas = satu dokumen).
    pub fn insert(
        &self,
        file_hash: &Hash32,
        doc_id: &DocId,
        salt: &[u8; 32],
    ) -> Result<(), IndexError> {
        let w = self.db.begin_write()?;
        {
            let mut f2d = w.open_table(FILE_TO_DOC)?;
            if f2d.get(file_hash.as_bytes().as_slice())?.is_some() {
                return Err(IndexError::DuplicateFile);
            }
            f2d.insert(
                file_hash.as_bytes().as_slice(),
                doc_id.as_bytes().as_slice(),
            )?;
            let mut info = w.open_table(DOC_INFO)?;
            let mut v = [0u8; 64];
            v[..32].copy_from_slice(salt);
            v[32..].copy_from_slice(file_hash.as_bytes());
            info.insert(doc_id.as_bytes().as_slice(), v.as_slice())?;
        }
        w.commit()?;
        Ok(())
    }

    /// Hapus entri (dipakai jika ledger menolak dokumen setelah indeks ditulis).
    pub fn remove(&self, file_hash: &Hash32, doc_id: &DocId) -> Result<(), IndexError> {
        let w = self.db.begin_write()?;
        {
            w.open_table(FILE_TO_DOC)?
                .remove(file_hash.as_bytes().as_slice())?;
            w.open_table(DOC_INFO)?
                .remove(doc_id.as_bytes().as_slice())?;
        }
        w.commit()?;
        Ok(())
    }

    pub fn doc_for_file(&self, file_hash: &Hash32) -> Result<Option<DocId>, IndexError> {
        let r = self.db.begin_read()?;
        let t = r.open_table(FILE_TO_DOC)?;
        Ok(t.get(file_hash.as_bytes().as_slice())?.map(|v| {
            let mut d = [0u8; 16];
            d.copy_from_slice(v.value());
            DocId(d)
        }))
    }

    /// (salt, file_hash) untuk dokumen.
    pub fn doc_info(&self, doc_id: &DocId) -> Result<Option<([u8; 32], Hash32)>, IndexError> {
        let r = self.db.begin_read()?;
        let t = r.open_table(DOC_INFO)?;
        Ok(t.get(doc_id.as_bytes().as_slice())?.map(|v| {
            let v = v.value();
            let mut salt = [0u8; 32];
            salt.copy_from_slice(&v[..32]);
            let mut fh = [0u8; 32];
            fh.copy_from_slice(&v[32..64]);
            (salt, Hash32(fh))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simpan_cari_hapus() {
        let dir = tempfile::tempdir().unwrap();
        let idx = PrivateIndex::open(&dir.path().join("i.redb")).unwrap();
        let fh = Hash32([1; 32]);
        let d = DocId([2; 16]);
        idx.insert(&fh, &d, &[3; 32]).unwrap();
        assert_eq!(idx.doc_for_file(&fh).unwrap(), Some(d));
        assert_eq!(idx.doc_info(&d).unwrap(), Some(([3; 32], fh)));
        assert!(matches!(
            idx.insert(&fh, &DocId([9; 16]), &[0; 32]),
            Err(IndexError::DuplicateFile)
        ));
        idx.remove(&fh, &d).unwrap();
        assert_eq!(idx.doc_for_file(&fh).unwrap(), None);
    }
}
