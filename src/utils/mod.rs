#[cfg(any(feature = "core", feature = "address"))]
pub mod core;
#[cfg(feature = "core")]
pub mod formatters;
#[cfg(feature = "core")]
mod macros;
#[cfg(feature = "core")]
pub(crate) mod slot;
