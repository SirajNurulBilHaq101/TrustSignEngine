//! Mengompilasi kode C referensi Dilithium (mode 3 = ML-DSA-65) langsung dari
//! `TrustSign/refrence/code/dilithium/ref`. Folder itu hanya DIBACA; hasil
//! kompilasi ditulis ke `target/`. `randombytes.c` sengaja tidak dipakai:
//! keacakan disuplai dari Rust agar hasil C dan Rust bisa dibandingkan byte per byte.

use std::path::PathBuf;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(ts_kat_ref)");
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ref_dir = manifest.join("../../../refrence/code/dilithium/ref");
    println!("cargo::rerun-if-changed={}", ref_dir.display());

    if !ref_dir.join("sign.c").exists() {
        println!(
            "cargo::warning=Kode referensi tidak ditemukan di {} — uji silang dilewati",
            ref_dir.display()
        );
        return;
    }

    let files = [
        "sign.c",
        "packing.c",
        "polyvec.c",
        "poly.c",
        "ntt.c",
        "reduce.c",
        "rounding.c",
        "symmetric-shake.c",
        "fips202.c",
    ];
    let mut build = cc::Build::new();
    build
        .include(&ref_dir)
        .define("DILITHIUM_MODE", "3")
        .warnings(false);
    for f in files {
        build.file(ref_dir.join(f));
    }
    build.compile("pqcrystals_dilithium3_ref");
    println!("cargo::rustc-cfg=ts_kat_ref");
}
