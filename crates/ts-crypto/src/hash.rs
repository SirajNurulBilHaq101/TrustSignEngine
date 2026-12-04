//! SHA3-256 dan tipe hash 32 byte.

use sha3::{Digest, Sha3_256};
use std::fmt;

/// Nilai hash 32 byte (SHA3-256).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Hash32(pub [u8; 32]);

impl Hash32 {
    /// Hash berisi nol semua (dipakai sebagai `prev_hash` blok genesis).
    pub const ZERO: Hash32 = Hash32([0u8; 32]);

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        let v = hex::decode(s).ok()?;
        let arr: [u8; 32] = v.try_into().ok()?;
        Some(Hash32(arr))
    }
}

impl fmt::Debug for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash32({})", self.to_hex())
    }
}

impl fmt::Display for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// SHA3-256 atas satu potongan data.
pub fn sha3_256(data: &[u8]) -> Hash32 {
    sha3_256_parts(&[data])
}

/// SHA3-256 atas beberapa potongan data yang disambung (tanpa pemisah).
pub fn sha3_256_parts(parts: &[&[u8]]) -> Hash32 {
    let mut h = Sha3_256::new();
    for p in parts {
        h.update(p);
    }
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    Hash32(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha3_256_vektor_kosong() {
        // Vektor resmi FIPS 202: SHA3-256("")
        assert_eq!(
            sha3_256(b"").to_hex(),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
    }

    #[test]
    fn sha3_256_vektor_abc() {
        assert_eq!(
            sha3_256(b"abc").to_hex(),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
    }

    #[test]
    fn parts_sama_dengan_gabungan() {
        assert_eq!(sha3_256_parts(&[b"ab", b"c"]), sha3_256(b"abc"));
    }

    #[test]
    fn hex_bolak_balik() {
        let h = sha3_256(b"trustsign");
        assert_eq!(Hash32::from_hex(&h.to_hex()), Some(h));
        assert_eq!(Hash32::from_hex("zz"), None);
    }
}
