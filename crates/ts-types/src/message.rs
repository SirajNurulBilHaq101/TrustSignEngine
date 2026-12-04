//! Pesan yang ditandatangani, commitment dokumen, dan context string
//! pemisah domain (lihat `docs/08` §4).

use crate::codec::Writer;
use crate::id::{DocId, KeyId, Pseudonym, SlotId};
use ts_crypto::{Hash32, sha3_256_parts};

/// Context ML-DSA untuk tanda tangan dokumen.
pub const CTX_DOC: &[u8] = b"TS/doc/v1";
/// Context ML-DSA untuk segel blok.
pub const CTX_BLOCK: &[u8] = b"TS/block/v1";
/// Context ML-DSA untuk checkpoint publik.
pub const CTX_CHECKPOINT: &[u8] = b"TS/checkpoint/v1";
/// Awalan hash commitment.
pub const COMMIT_PREFIX: &[u8] = b"TS/commit/v1";

pub const SIGN_MESSAGE_PREFIX: &[u8] = b"TS-SIGN";
pub const SIGN_MESSAGE_VERSION: u8 = 1;

/// `C = SHA3-256("TS/commit/v1" ∥ salt ∥ file_hash)`.
///
/// Hash berkas mentah tidak pernah ditaruh di ledger publik, agar dokumen
/// berformat baku tidak bisa "ditebak ulang" dari hash-nya.
pub fn commitment(salt: &[u8; 32], file_hash: &Hash32) -> Hash32 {
    sha3_256_parts(&[COMMIT_PREFIX, salt, file_hash.as_bytes()])
}

/// Pesan kanonis yang ditandatangani pengguna saat menyetujui satu slot:
/// `"TS-SIGN" ∥ versi ∥ DocId ∥ C ∥ SlotId ∥ KeyId ∥ Pseudonym ∥ approved_at`.
///
/// Mengikat tanda tangan pada isi dokumen (C), posisi QR (SlotId),
/// orang (KeyId + Pseudonym), dan waktu.
pub fn sign_message(
    doc_id: &DocId,
    commitment: &Hash32,
    slot_id: &SlotId,
    key_id: &KeyId,
    signer: &Pseudonym,
    approved_at: u64,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.fixed(SIGN_MESSAGE_PREFIX)
        .u8(SIGN_MESSAGE_VERSION)
        .fixed(doc_id.as_bytes())
        .fixed(commitment.as_bytes())
        .fixed(slot_id.as_bytes())
        .fixed(key_id.as_bytes())
        .fixed(signer.as_bytes())
        .u64(approved_at);
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panjang_pesan_tetap() {
        let m = sign_message(
            &DocId([1; 16]),
            &Hash32([2; 32]),
            &SlotId([3; 16]),
            &KeyId(Hash32([4; 32])),
            &Pseudonym([5; 16]),
            6,
        );
        assert_eq!(m.len(), 7 + 1 + 16 + 32 + 16 + 32 + 16 + 8);
        assert_eq!(&m[..7], b"TS-SIGN");
    }

    #[test]
    fn salt_berbeda_commitment_berbeda() {
        let fh = Hash32([9; 32]);
        assert_ne!(commitment(&[1; 32], &fh), commitment(&[2; 32], &fh));
        assert_eq!(commitment(&[1; 32], &fh), commitment(&[1; 32], &fh));
    }

    #[test]
    fn setiap_field_mengubah_pesan() {
        let base = || {
            (
                DocId([1; 16]),
                Hash32([2; 32]),
                SlotId([3; 16]),
                KeyId(Hash32([4; 32])),
                Pseudonym([5; 16]),
                6u64,
            )
        };
        let (d, c, s, k, p, t) = base();
        let m0 = sign_message(&d, &c, &s, &k, &p, t);
        assert_ne!(m0, sign_message(&DocId([0; 16]), &c, &s, &k, &p, t));
        assert_ne!(m0, sign_message(&d, &Hash32([0; 32]), &s, &k, &p, t));
        assert_ne!(m0, sign_message(&d, &c, &SlotId([0; 16]), &k, &p, t));
        assert_ne!(m0, sign_message(&d, &c, &s, &KeyId(Hash32([0; 32])), &p, t));
        assert_ne!(m0, sign_message(&d, &c, &s, &k, &Pseudonym([0; 16]), t));
        assert_ne!(m0, sign_message(&d, &c, &s, &k, &p, 7));
    }
}
