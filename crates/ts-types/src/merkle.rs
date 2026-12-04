//! Merkle tree gaya RFC 6962 / RFC 9162 dengan SHA3-256.
//!
//! - daun  = SHA3-256(0x00 ∥ data)
//! - simpul = SHA3-256(0x01 ∥ kiri ∥ kanan)
//!
//! Awalan berbeda mencegah serangan *second-preimage* (daun disamarkan
//! sebagai simpul atau sebaliknya).

use ts_crypto::{Hash32, sha3_256, sha3_256_parts};

pub fn leaf_hash(data: &[u8]) -> Hash32 {
    sha3_256_parts(&[&[0x00], data])
}

pub fn node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    sha3_256_parts(&[&[0x01], left.as_bytes(), right.as_bytes()])
}

/// Pangkat dua terbesar yang < n (n ≥ 2).
fn split_point(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// Akar Merkle dari daftar hash daun. Pohon kosong = SHA3-256("").
pub fn root(leaves: &[Hash32]) -> Hash32 {
    match leaves.len() {
        0 => sha3_256(b""),
        1 => leaves[0],
        n => {
            let k = split_point(n);
            node_hash(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// Bukti inklusi untuk daun ke-`index` (RFC 6962 §2.1.1).
pub fn inclusion_proof(leaves: &[Hash32], index: usize) -> Vec<Hash32> {
    assert!(index < leaves.len(), "indeks daun di luar jangkauan");
    let mut path = Vec::new();
    build_path(leaves, index, &mut path);
    path
}

fn build_path(leaves: &[Hash32], index: usize, out: &mut Vec<Hash32>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = split_point(n);
    if index < k {
        build_path(&leaves[..k], index, out);
        out.push(root(&leaves[k..]));
    } else {
        build_path(&leaves[k..], index - k, out);
        out.push(root(&leaves[..k]));
    }
}

/// Verifikasi bukti inklusi (RFC 9162 §2.1.3.2).
pub fn verify_inclusion(
    leaf: &Hash32,
    index: u64,
    tree_size: u64,
    proof: &[Hash32],
    expected_root: &Hash32,
) -> bool {
    if index >= tree_size {
        return false;
    }
    let mut fn_ = index;
    let mut sn = tree_size - 1;
    let mut r = *leaf;
    for p in proof {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && r == *expected_root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Hash32> {
        (0..n)
            .map(|i| leaf_hash(&(i as u32).to_le_bytes()))
            .collect()
    }

    #[test]
    fn semua_bukti_valid_untuk_berbagai_ukuran() {
        for n in 1..=33 {
            let l = leaves(n);
            let r = root(&l);
            for i in 0..n {
                let p = inclusion_proof(&l, i);
                assert!(
                    verify_inclusion(&l[i], i as u64, n as u64, &p, &r),
                    "n={n} i={i}"
                );
            }
        }
    }

    #[test]
    fn bukti_salah_ditolak() {
        let l = leaves(7);
        let r = root(&l);
        let p = inclusion_proof(&l, 3);
        // daun lain
        assert!(!verify_inclusion(&l[4], 3, 7, &p, &r));
        // indeks lain
        assert!(!verify_inclusion(&l[3], 2, 7, &p, &r));
        // ukuran pohon lain dengan bentuk jalur berbeda. Catatan: ukuran pohon
        // selalu diambil dari header blok yang disegel, bukan dari klien.
        assert!(!verify_inclusion(&l[3], 3, 4, &p, &r));
        // bukti dipotong
        assert!(!verify_inclusion(&l[3], 3, 7, &p[..p.len() - 1], &r));
        // akar lain
        assert!(!verify_inclusion(&l[3], 3, 7, &p, &leaf_hash(b"x")));
        // indeks di luar pohon
        assert!(!verify_inclusion(&l[3], 7, 7, &p, &r));
    }

    #[test]
    fn struktur_rfc6962() {
        let l = leaves(3);
        assert_eq!(root(&l), node_hash(&node_hash(&l[0], &l[1]), &l[2]));
        assert_eq!(root(&l[..1]), l[0]);
    }

    #[test]
    fn daun_dan_simpul_terpisah_domain() {
        let a = leaf_hash(b"a");
        let b = leaf_hash(b"b");
        let mut concat = Vec::new();
        concat.extend_from_slice(a.as_bytes());
        concat.extend_from_slice(b.as_bytes());
        assert_ne!(node_hash(&a, &b), leaf_hash(&concat));
    }
}
