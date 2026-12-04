//! # ts-types
//!
//! Tipe data inti TrustSign dan **encoding kanonis**-nya. Spesifikasi byte
//! lengkap: `SPEC-encoding.md` di akar workspace. Semua encoding di sini
//! deterministik: data yang sama selalu menghasilkan byte yang sama.

pub mod block;
pub mod checkpoint;
pub mod codec;
pub mod id;
pub mod merkle;
pub mod message;
pub mod record;

pub use block::{Block, BlockHeader, Seal};
pub use checkpoint::{Checkpoint, SignedCheckpoint};
pub use codec::DecodeError;
pub use id::{DocId, KeyId, Pseudonym, SlotId};
pub use record::{
    DocumentLocked, KeyRegistered, NewStatus, Record, SlotAssignment, SlotSigned, StatusChanged,
    StatusTarget,
};
pub use ts_crypto::Hash32;
