//! Shared protocol definitions for FileGuard.
//!
//! * [`abi`] mirrors the C ABI used over the minifilter communication port.
//! * [`paths`] converts between Win32 paths and NT device paths.

pub mod abi;
pub mod paths;

pub use abi::*;
