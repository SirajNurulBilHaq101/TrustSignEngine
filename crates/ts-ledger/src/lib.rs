//! # ts-ledger
//!
//! Ledger TrustSign MVP: satu node, *append-only*, blok berantai dengan akar
//! Merkle dan segel ML-DSA-65 (lihat `docs/08`).
//!
//! Prinsip yang dijaga kode ini:
//! - **P2 deterministik**: aturan di [`state`] tidak membaca jam, acak, atau
//!   urutan hash-map. Waktu hanya dari header blok.
//! - **P3 bisa dibangun ulang**: [`State`] hanyalah turunan dari blok; dibangun
//!   ulang dengan *replay* saat engine dinyalakan, dan diaudit penuh dengan
//!   [`Ledger::audit`].

pub mod chain;
pub mod index;
pub mod ledger;
pub mod state;
pub mod store;
pub mod verify;

pub use chain::ChainError;
pub use index::PrivateIndex;
pub use ledger::{BuildOutcome, Ledger, LedgerError, PlatformSigner, Receipt, ReplayMode, Tip};
pub use state::{DocState, DocStatus, KeyState, RecordLoc, RuleError, SlotState, State};
pub use verify::{DocumentReport, SlotReport, Verdict};

/// Toleransi selisih jam antara waktu di record dan waktu blok (5 menit).
pub const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;
