//! # ts-api
//!
//! - [`engine::Engine`]: inti layanan. Menggabungkan keystore, ledger, indeks
//!   privat, dan pemrosesan dokumen; menjalankan *block builder* di thread
//!   tersendiri (satu penulis, banyak pembaca — prinsip P5).
//! - [`http`]: dua router: **internal** (hanya untuk aplikasi, wajib token) dan
//!   **publik** (baca-saja: verifikasi, blok, checkpoint).
//!
//! TLS (termasuk pertukaran kunci hybrid X25519MLKEM768) diterminasi oleh
//! reverse proxy di depan engine (`docs/04` §2A).

pub mod dto;
pub mod engine;
pub mod error;
pub mod http;

pub use engine::{Config, Engine};
pub use error::EngineError;
