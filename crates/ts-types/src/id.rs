//! Tipe identitas: `DocId`, `SlotId`, `Pseudonym` (16 byte acak) dan
//! `KeyId` (SHA3-256 dari kunci publik).
//!
//! ID 16 byte ditampilkan dalam **base32 Crockford** (26 karakter, huruf
//! besar, tanpa I/L/O/U) agar mudah dibaca dan aman di URL/QR.

use std::fmt;
use std::str::FromStr;
use ts_crypto::{Hash32, random, sha3_256};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Panjang teks base32 untuk ID 16 byte (128 bit → 26 × 5 bit).
pub const ID_TEXT_LEN: usize = 26;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("ID tidak valid")]
pub struct ParseIdError;

/// Encode 16 byte → 26 karakter. Bit dibaca dari kiri (MSB) dengan
/// 2 bit nol ditambahkan di depan (130 bit = 26 kelompok × 5 bit).
pub fn encode_base32(bytes: &[u8; 16]) -> String {
    let value = u128::from_be_bytes(*bytes);
    let mut out = [0u8; ID_TEXT_LEN];
    for (i, slot) in out.iter_mut().enumerate() {
        let shift = 5 * (ID_TEXT_LEN - 1 - i) as u32;
        let idx = if shift >= 128 {
            0
        } else {
            ((value >> shift) & 0x1f) as usize
        };
        *slot = ALPHABET[idx];
    }
    String::from_utf8(out.to_vec()).expect("alfabet ASCII")
}

/// Decode 26 karakter → 16 byte. Menerima huruf kecil; I/L dibaca 1, O dibaca 0.
pub fn decode_base32(s: &str) -> Result<[u8; 16], ParseIdError> {
    let s = s.as_bytes();
    if s.len() != ID_TEXT_LEN {
        return Err(ParseIdError);
    }
    let mut value: u128 = 0;
    for (i, &c) in s.iter().enumerate() {
        let c = c.to_ascii_uppercase();
        let c = match c {
            b'I' | b'L' => b'1',
            b'O' => b'0',
            other => other,
        };
        let v = ALPHABET.iter().position(|&a| a == c).ok_or(ParseIdError)? as u128;
        if i == 0 && v > 0b111 {
            // Kelompok pertama = 2 bit pengisi (nol) + 3 bit data, jadi maksimal 7
            return Err(ParseIdError);
        }
        value = (value << 5) | v;
    }
    Ok(value.to_be_bytes())
}

macro_rules! id16 {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; 16]);

        impl $name {
            pub const LEN: usize = 16;

            /// ID baru dari generator acak OS (128 bit, tidak bisa ditebak).
            pub fn random() -> Self {
                $name(random::array())
            }
            pub fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&encode_base32(&self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self)
            }
        }

        impl FromStr for $name {
            type Err = ParseIdError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                decode_base32(s).map($name)
            }
        }
    };
}

id16!(
    /// ID dokumen (16 byte acak).
    DocId
);
id16!(
    /// ID slot tanda tangan = isi QR (16 byte acak, sekali pakai).
    SlotId
);
id16!(
    /// Pseudonim pengguna. Peta pseudonim → identitas asli hanya ada di aplikasi.
    Pseudonym
);

impl Pseudonym {
    /// Pemilik kunci platform TrustSign (penyegel blok).
    pub const PLATFORM: Pseudonym = Pseudonym([0xFF; 16]);
}

/// ID kunci = SHA3-256(kunci publik terenkode).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(pub Hash32);

impl KeyId {
    pub fn from_public_key(public_key: &[u8]) -> Self {
        KeyId(sha3_256(public_key))
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.to_hex())
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({})", self.0.to_hex())
    }
}

impl FromStr for KeyId {
    type Err = ParseIdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Hash32::from_hex(s).map(KeyId).ok_or(ParseIdError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_bolak_balik() {
        for _ in 0..200 {
            let id = SlotId::random();
            let s = id.to_string();
            assert_eq!(s.len(), 26);
            assert_eq!(s.parse::<SlotId>().unwrap(), id);
            assert_eq!(s.to_lowercase().parse::<SlotId>().unwrap(), id);
        }
    }

    #[test]
    fn base32_nilai_tepi() {
        assert_eq!(encode_base32(&[0u8; 16]), "00000000000000000000000000");
        assert_eq!(encode_base32(&[0xFF; 16]), "7ZZZZZZZZZZZZZZZZZZZZZZZZZ");
        assert_eq!(
            decode_base32("7ZZZZZZZZZZZZZZZZZZZZZZZZZ").unwrap(),
            [0xFF; 16]
        );
        // karakter pertama > 7 berarti lebih dari 128 bit
        assert!(decode_base32("8ZZZZZZZZZZZZZZZZZZZZZZZZZ").is_err());
    }

    #[test]
    fn base32_karakter_mirip_dinormalisasi() {
        let a = decode_base32("0000000000000000000000000I").unwrap();
        let b = decode_base32("00000000000000000000000001").unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn base32_input_salah_ditolak() {
        assert!(decode_base32("").is_err());
        assert!(decode_base32("0000000000000000000000000U").is_err());
        assert!(decode_base32("000000000000000000000000000").is_err());
    }

    #[test]
    fn key_id_dari_kunci_publik() {
        let k = KeyId::from_public_key(b"pk");
        assert_eq!(k.0, sha3_256(b"pk"));
        assert_eq!(k.to_string().parse::<KeyId>().unwrap(), k);
    }
}
