//! Checkpoint publik harian (lihat `docs/08` §11).
//!
//! Checkpoint mengikat (tinggi blok, BlockHash) dan ditandatangani kunci
//! platform. Setelah dipublikasikan di luar TrustSign, siapa pun bisa
//! membuktikan bahwa blok lama tidak ditulis ulang.

use crate::codec::{DecodeError, Reader, Writer};
use crate::id::KeyId;
use crate::record::SIGNATURE_LEN_V1;
use ts_crypto::Hash32;

pub const CHECKPOINT_VERSION: u16 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub version: u16,
    pub height: u64,
    pub block_hash: Hash32,
    /// Jumlah record kumulatif sampai blok ini.
    pub total_records: u64,
    pub created_at: u64,
    pub signer: KeyId,
}

impl Checkpoint {
    /// Byte yang ditandatangani (context `TS/checkpoint/v1`).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16(self.version)
            .u64(self.height)
            .fixed(self.block_hash.as_bytes())
            .u64(self.total_records)
            .u64(self.created_at)
            .fixed(self.signer.as_bytes());
        w.finish()
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let version = r.u16()?;
        if version != CHECKPOINT_VERSION {
            return Err(DecodeError::UnsupportedVersion(version));
        }
        Ok(Checkpoint {
            version,
            height: r.u64()?,
            block_hash: Hash32(r.array()?),
            total_records: r.u64()?,
            created_at: r.u64()?,
            signer: KeyId(Hash32(r.array()?)),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCheckpoint {
    pub checkpoint: Checkpoint,
    pub signature: Vec<u8>,
}

impl SignedCheckpoint {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.checkpoint.encode();
        b.extend_from_slice(&self.signature);
        b
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let checkpoint = Checkpoint::read(&mut r)?;
        let signature = r.bytes(SIGNATURE_LEN_V1)?.to_vec();
        r.finish()?;
        Ok(SignedCheckpoint {
            checkpoint,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bolak_balik() {
        let sc = SignedCheckpoint {
            checkpoint: Checkpoint {
                version: CHECKPOINT_VERSION,
                height: 10,
                block_hash: Hash32([1; 32]),
                total_records: 99,
                created_at: 5,
                signer: KeyId(Hash32([2; 32])),
            },
            signature: vec![7; 3309],
        };
        assert_eq!(SignedCheckpoint::decode(&sc.encode()).unwrap(), sc);
    }
}
