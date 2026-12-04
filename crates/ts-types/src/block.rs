//! Header blok, segel, dan blok (lihat `docs/08` §8).

use crate::codec::{DecodeError, Reader, Writer};
use crate::id::KeyId;
use crate::merkle;
use crate::record::{Record, SIGNATURE_LEN_V1};
use ts_crypto::{Hash32, sha3_256};

pub const BLOCK_VERSION: u16 = 1;
/// Panjang header terenkode: 2 + 8 + 32 + 8 + 32 + 4 + 32.
pub const HEADER_LEN: usize = 118;
/// Batas jumlah segel (validator) per blok.
pub const MAX_SEALS: usize = 64;
/// Batas jumlah record per blok.
pub const MAX_RECORDS_PER_BLOCK: usize = 10_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    pub version: u16,
    pub height: u64,
    pub prev_hash: Hash32,
    /// Milidetik UNIX UTC.
    pub timestamp: u64,
    pub records_root: Hash32,
    pub record_count: u32,
    pub proposer: KeyId,
}

impl BlockHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16(self.version)
            .u64(self.height)
            .fixed(self.prev_hash.as_bytes())
            .u64(self.timestamp)
            .fixed(self.records_root.as_bytes())
            .u32(self.record_count)
            .fixed(self.proposer.as_bytes());
        w.finish()
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let version = r.u16()?;
        if version != BLOCK_VERSION {
            return Err(DecodeError::UnsupportedVersion(version));
        }
        Ok(BlockHeader {
            version,
            height: r.u64()?,
            prev_hash: Hash32(r.array()?),
            timestamp: r.u64()?,
            records_root: Hash32(r.array()?),
            record_count: r.u32()?,
            proposer: KeyId(Hash32(r.array()?)),
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let h = Self::read(&mut r)?;
        r.finish()?;
        Ok(h)
    }

    /// `BlockHash = SHA3-256(header terenkode)`.
    pub fn hash(&self) -> Hash32 {
        sha3_256(&self.encode())
    }
}

/// Tanda tangan validator atas `BlockHash` (context `TS/block/v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seal {
    pub key_id: KeyId,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub seals: Vec<Seal>,
    pub records: Vec<Record>,
}

impl Block {
    pub fn hash(&self) -> Hash32 {
        self.header.hash()
    }

    /// Hash daun Merkle untuk setiap record (urutan sesuai blok).
    pub fn leaf_hashes(&self) -> Vec<Hash32> {
        self.records
            .iter()
            .map(|r| merkle::leaf_hash(&r.encode()))
            .collect()
    }

    /// Akar Merkle yang dihitung ulang dari isi record.
    pub fn compute_records_root(&self) -> Hash32 {
        merkle::root(&self.leaf_hashes())
    }

    /// `header ∥ u32 jumlah segel ∥ segel… ∥ u32 jumlah record ∥ (u32 panjang ∥ record)…`
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.fixed(&self.header.encode());
        w.u32(self.seals.len() as u32);
        for s in &self.seals {
            w.fixed(s.key_id.as_bytes()).fixed(&s.signature);
        }
        w.u32(self.records.len() as u32);
        for rec in &self.records {
            w.var(&rec.encode());
        }
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let header = BlockHeader::read(&mut r)?;
        let n_seals = r.u32()? as usize;
        if n_seals > MAX_SEALS {
            return Err(DecodeError::Invalid("terlalu banyak segel"));
        }
        let mut seals = Vec::with_capacity(n_seals);
        for _ in 0..n_seals {
            let key_id = KeyId(Hash32(r.array()?));
            let signature = r.bytes(SIGNATURE_LEN_V1)?.to_vec();
            seals.push(Seal { key_id, signature });
        }
        let n_records = r.u32()? as usize;
        if n_records > MAX_RECORDS_PER_BLOCK {
            return Err(DecodeError::Invalid("terlalu banyak record"));
        }
        if n_records != header.record_count as usize {
            return Err(DecodeError::Invalid(
                "jumlah record tidak sama dengan header",
            ));
        }
        let mut records = Vec::with_capacity(n_records);
        for _ in 0..n_records {
            records.push(Record::decode(r.var()?)?);
        }
        r.finish()?;
        Ok(Block {
            header,
            seals,
            records,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests::sample_records;

    fn sample_block() -> Block {
        let records = sample_records();
        let mut b = Block {
            header: BlockHeader {
                version: BLOCK_VERSION,
                height: 5,
                prev_hash: Hash32([1; 32]),
                timestamp: 1_764_806_400_000,
                records_root: Hash32::ZERO,
                record_count: records.len() as u32,
                proposer: KeyId(Hash32([2; 32])),
            },
            seals: vec![Seal {
                key_id: KeyId(Hash32([2; 32])),
                signature: vec![3; 3309],
            }],
            records,
        };
        b.header.records_root = b.compute_records_root();
        b
    }

    #[test]
    fn header_118_byte() {
        assert_eq!(sample_block().header.encode().len(), HEADER_LEN);
    }

    #[test]
    fn bolak_balik_blok() {
        let b = sample_block();
        let bytes = b.encode();
        let back = Block::decode(&bytes).unwrap();
        assert_eq!(back, b);
        assert_eq!(back.encode(), bytes);
        assert_eq!(back.compute_records_root(), b.header.records_root);
    }

    #[test]
    fn hash_berubah_jika_header_berubah() {
        let b = sample_block();
        let mut h2 = b.header.clone();
        h2.timestamp += 1;
        assert_ne!(b.hash(), h2.hash());
    }

    #[test]
    fn jumlah_record_tidak_cocok_ditolak() {
        let mut b = sample_block();
        b.header.record_count += 1;
        assert!(Block::decode(&b.encode()).is_err());
    }
}
