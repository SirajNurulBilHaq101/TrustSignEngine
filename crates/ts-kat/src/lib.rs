//! # ts-kat — uji silang dengan implementasi C referensi
//!
//! Membuktikan bahwa `ts-crypto` (Rust) menghasilkan **byte yang identik**
//! dengan kode C resmi pq-crystals untuk:
//! - kunci publik dan kunci privat dari seed yang sama,
//! - tanda tangan dari kunci, pesan, context, dan keacakan yang sama,
//! - verifikasi silang (C memverifikasi tanda tangan Rust dan sebaliknya).
//!
//! Jalankan: `cargo test -p ts-kat` (butuh compiler C dan folder `refrence/`).

#[cfg(ts_kat_ref)]
pub mod reference {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::os::raw::c_int;

    pub const PK_LEN: usize = 1952;
    pub const SK_LEN: usize = 4032;
    pub const SIG_LEN: usize = 3309;

    unsafe extern "C" {
        fn pqcrystals_dilithium3_ref_keypair(pk: *mut u8, sk: *mut u8) -> c_int;
        fn pqcrystals_dilithium3_ref_signature(
            sig: *mut u8,
            siglen: *mut usize,
            m: *const u8,
            mlen: usize,
            ctx: *const u8,
            ctxlen: usize,
            sk: *const u8,
        ) -> c_int;
        fn pqcrystals_dilithium3_ref_verify(
            sig: *const u8,
            siglen: usize,
            m: *const u8,
            mlen: usize,
            ctx: *const u8,
            ctxlen: usize,
            pk: *const u8,
        ) -> c_int;
    }

    thread_local! {
        static RANDOM_QUEUE: RefCell<VecDeque<u8>> = const { RefCell::new(VecDeque::new()) };
    }

    /// Pengganti `randombytes()` milik kode C: mengambil byte dari antrean
    /// yang diisi pengujian, sehingga keacakan C bisa dikendalikan.
    ///
    /// # Safety
    /// Dipanggil oleh kode C dengan `out` yang menunjuk buffer sepanjang `outlen`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn randombytes(out: *mut u8, outlen: usize) {
        RANDOM_QUEUE.with(|q| {
            let mut q = q.borrow_mut();
            if q.len() < outlen {
                eprintln!("ts-kat: antrean keacakan kosong");
                std::process::abort();
            }
            for i in 0..outlen {
                // SAFETY: kode C menyediakan buffer sepanjang `outlen`.
                unsafe { *out.add(i) = q.pop_front().unwrap() };
            }
        });
    }

    fn push_random(bytes: &[u8]) {
        RANDOM_QUEUE.with(|q| q.borrow_mut().extend(bytes.iter().copied()));
    }

    /// Pasangan kunci C dari seed (ξ).
    pub fn keypair_from_seed(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        push_random(seed);
        let mut pk = vec![0u8; PK_LEN];
        let mut sk = vec![0u8; SK_LEN];
        let rc = unsafe { pqcrystals_dilithium3_ref_keypair(pk.as_mut_ptr(), sk.as_mut_ptr()) };
        assert_eq!(rc, 0);
        (pk, sk)
    }

    /// Tanda tangan C dengan keacakan `rnd` yang ditentukan.
    pub fn sign(sk: &[u8], msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
        push_random(rnd);
        let mut sig = vec![0u8; SIG_LEN];
        let mut siglen = 0usize;
        let rc = unsafe {
            pqcrystals_dilithium3_ref_signature(
                sig.as_mut_ptr(),
                &mut siglen,
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                sk.as_ptr(),
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(siglen, SIG_LEN);
        sig
    }

    /// Verifikasi C.
    pub fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        unsafe {
            pqcrystals_dilithium3_ref_verify(
                sig.as_ptr(),
                sig.len(),
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                pk.as_ptr(),
            ) == 0
        }
    }
}

#[cfg(all(test, ts_kat_ref))]
mod tests {
    use super::reference as c;
    use ts_crypto::{MlDsa65, SecretSeed, SignatureScheme, random};

    const RUNS: usize = 40;

    #[test]
    fn kunci_identik_dengan_c_referensi() {
        for _ in 0..RUNS {
            let seed: [u8; 32] = random::array();
            let (c_pk, c_sk) = c::keypair_from_seed(&seed);
            let s = SecretSeed::from_bytes(seed);
            assert_eq!(
                MlDsa65::public_key_from_seed(&s),
                c_pk,
                "kunci publik berbeda"
            );
            assert_eq!(
                MlDsa65::expanded_secret_key_from_seed(&s),
                c_sk,
                "kunci privat berbeda"
            );
        }
    }

    #[test]
    fn tanda_tangan_identik_dengan_c_referensi() {
        for i in 0..RUNS {
            let seed: [u8; 32] = random::array();
            let rnd: [u8; 32] = random::array();
            let msg: Vec<u8> = (0..(i * 37)).map(|x| x as u8).collect();
            let ctx: &[u8] = if i % 2 == 0 { b"TS/doc/v1" } else { b"" };
            let (c_pk, c_sk) = c::keypair_from_seed(&seed);
            let s = SecretSeed::from_bytes(seed);

            let c_sig = c::sign(&c_sk, &msg, ctx, &rnd);
            let rs_sig = MlDsa65::sign_with_rnd(&s, &msg, ctx, &rnd).unwrap();
            assert_eq!(rs_sig, c_sig, "tanda tangan berbeda pada putaran {i}");

            // Verifikasi silang
            assert!(c::verify(&c_pk, &msg, ctx, &rs_sig));
            assert!(MlDsa65::verify(&c_pk, &msg, ctx, &c_sig));
        }
    }

    #[test]
    fn c_menolak_tanda_tangan_rust_yang_rusak() {
        let seed: [u8; 32] = random::array();
        let (c_pk, _) = c::keypair_from_seed(&seed);
        let s = SecretSeed::from_bytes(seed);
        let mut sig = MlDsa65::sign(&s, b"dokumen", b"TS/doc/v1").unwrap();
        assert!(c::verify(&c_pk, b"dokumen", b"TS/doc/v1", &sig));
        assert!(!c::verify(&c_pk, b"dokumen", b"TS/block/v1", &sig));
        assert!(!c::verify(&c_pk, b"dokumeN", b"TS/doc/v1", &sig));
        sig[7] ^= 0x80;
        assert!(!c::verify(&c_pk, b"dokumen", b"TS/doc/v1", &sig));
    }
}
