//! Penyimpanan persisten `ledger.redb` (embedded, ACID).
//!
//! | Tabel         | Kunci → Nilai                         |
//! |---------------|----------------------------------------|
//! | `blocks`      | tinggi → blok terenkode (sumber kebenaran) |
//! | `pending`     | nomor urut → record terenkode (antrean WAL) |
//! | `checkpoints` | tinggi → checkpoint bertanda tangan    |
//! | `meta`        | nama → nilai u64                       |

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::path::Path;

const BLOCKS: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");
const PENDING: TableDefinition<u64, &[u8]> = TableDefinition::new("pending");
const CHECKPOINTS: TableDefinition<u64, &[u8]> = TableDefinition::new("checkpoints");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");

const META_NEXT_PENDING: &str = "next_pending_id";
const META_SCHEMA: &str = "schema_version";
pub const SCHEMA_VERSION: u64 = 1;

pub type StoreError = redb::Error;

pub struct Store {
    db: Database,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let db = Database::create(path)?;
        let w = db.begin_write()?;
        {
            w.open_table(BLOCKS)?;
            w.open_table(PENDING)?;
            w.open_table(CHECKPOINTS)?;
            let mut meta = w.open_table(META)?;
            if meta.get(META_SCHEMA)?.is_none() {
                meta.insert(META_SCHEMA, SCHEMA_VERSION)?;
            }
        }
        w.commit()?;
        Ok(Store { db })
    }

    pub fn block_count(&self) -> Result<u64, StoreError> {
        let r = self.db.begin_read()?;
        Ok(r.open_table(BLOCKS)?.len()?)
    }

    pub fn get_block(&self, height: u64) -> Result<Option<Vec<u8>>, StoreError> {
        let r = self.db.begin_read()?;
        let t = r.open_table(BLOCKS)?;
        Ok(t.get(height)?.map(|v| v.value().to_vec()))
    }

    /// Semua blok berurutan dari tinggi 0.
    pub fn all_blocks(&self) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        let r = self.db.begin_read()?;
        let t = r.open_table(BLOCKS)?;
        let mut out = Vec::new();
        for item in t.iter()? {
            let (k, v) = item?;
            out.push((k.value(), v.value().to_vec()));
        }
        Ok(out)
    }

    /// Simpan blok baru DAN hapus entri antrean terkait dalam SATU transaksi.
    /// Jika proses mati di tengah, tidak ada blok setengah jadi.
    pub fn append_block(
        &self,
        height: u64,
        block: &[u8],
        consumed_pending: &[u64],
    ) -> Result<(), StoreError> {
        let w = self.db.begin_write()?;
        {
            let mut blocks = w.open_table(BLOCKS)?;
            if blocks.get(height)?.is_some() {
                return Err(redb::Error::Corrupted(format!("blok {height} sudah ada")));
            }
            blocks.insert(height, block)?;
            let mut pending = w.open_table(PENDING)?;
            for id in consumed_pending {
                pending.remove(*id)?;
            }
        }
        w.commit()?;
        Ok(())
    }

    /// Masukkan record ke antrean (WAL). Mengembalikan nomor urutnya.
    pub fn enqueue_pending(&self, record: &[u8]) -> Result<u64, StoreError> {
        let w = self.db.begin_write()?;
        let id;
        {
            let mut meta = w.open_table(META)?;
            id = meta.get(META_NEXT_PENDING)?.map(|v| v.value()).unwrap_or(0);
            meta.insert(META_NEXT_PENDING, id + 1)?;
            let mut pending = w.open_table(PENDING)?;
            pending.insert(id, record)?;
        }
        w.commit()?;
        Ok(id)
    }

    pub fn list_pending(&self) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        let r = self.db.begin_read()?;
        let t = r.open_table(PENDING)?;
        let mut out = Vec::new();
        for item in t.iter()? {
            let (k, v) = item?;
            out.push((k.value(), v.value().to_vec()));
        }
        Ok(out)
    }

    pub fn remove_pending(&self, ids: &[u64]) -> Result<(), StoreError> {
        let w = self.db.begin_write()?;
        {
            let mut pending = w.open_table(PENDING)?;
            for id in ids {
                pending.remove(*id)?;
            }
        }
        w.commit()?;
        Ok(())
    }

    pub fn put_checkpoint(&self, height: u64, bytes: &[u8]) -> Result<(), StoreError> {
        let w = self.db.begin_write()?;
        {
            let mut t = w.open_table(CHECKPOINTS)?;
            t.insert(height, bytes)?;
        }
        w.commit()?;
        Ok(())
    }

    pub fn list_checkpoints(&self) -> Result<Vec<(u64, Vec<u8>)>, StoreError> {
        let r = self.db.begin_read()?;
        let t = r.open_table(CHECKPOINTS)?;
        let mut out = Vec::new();
        for item in t.iter()? {
            let (k, v) = item?;
            out.push((k.value(), v.value().to_vec()));
        }
        Ok(out)
    }

    /// HANYA untuk uji manipulasi: menimpa byte blok secara langsung,
    /// mensimulasikan penyerang yang mengubah berkas database.
    #[doc(hidden)]
    pub fn overwrite_block_for_tamper_test(
        &self,
        height: u64,
        block: &[u8],
    ) -> Result<(), StoreError> {
        let w = self.db.begin_write()?;
        {
            let mut t = w.open_table(BLOCKS)?;
            t.insert(height, block)?;
        }
        w.commit()?;
        Ok(())
    }
}
