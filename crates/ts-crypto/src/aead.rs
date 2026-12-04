//! AES-256-GCM untuk data tersimpan (seed kunci di keystore).
//!
//! Format keluaran `seal`: `nonce (12 byte) ∥ ciphertext ∥ tag (16 byte)`.

use crate::{CryptoError, random};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// Enkripsi `plaintext` dengan `aad` (data tambahan yang ikut diautentikasi).
pub fn seal(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new(key.into());
    let nonce_bytes: [u8; NONCE_LEN] = random::array();
    let nonce = Nonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Dekripsi keluaran [`seal`]. Gagal jika kunci, AAD, atau data tidak cocok.
pub fn open(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError::InvalidLength(
            "data terenkripsi terlalu pendek",
        ));
    }
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&sealed[..NONCE_LEN]);
    let nonce = Nonce::from(nonce_bytes);
    let pt = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &sealed[NONCE_LEN..],
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptFailed)?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bolak_balik() {
        let key = [7u8; 32];
        let sealed = seal(&key, b"id-kunci", b"rahasia").unwrap();
        assert_eq!(&*open(&key, b"id-kunci", &sealed).unwrap(), b"rahasia");
    }

    #[test]
    fn aad_berbeda_ditolak() {
        let key = [7u8; 32];
        let sealed = seal(&key, b"kunci-A", b"rahasia").unwrap();
        assert_eq!(
            open(&key, b"kunci-B", &sealed),
            Err(CryptoError::DecryptFailed)
        );
    }

    #[test]
    fn kunci_salah_ditolak() {
        let sealed = seal(&[1u8; 32], b"", b"rahasia").unwrap();
        assert_eq!(
            open(&[2u8; 32], b"", &sealed),
            Err(CryptoError::DecryptFailed)
        );
    }

    #[test]
    fn data_diubah_ditolak() {
        let key = [7u8; 32];
        let mut sealed = seal(&key, b"", b"rahasia").unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        assert_eq!(open(&key, b"", &sealed), Err(CryptoError::DecryptFailed));
    }
}
