#[cfg(feature = "core")]
#[macro_use]
extern crate lazy_static;
#[cfg(feature = "core")]
#[macro_use]
extern crate serde_derive;

#[cfg(any(feature = "core", feature = "address"))]
#[macro_use]
pub mod utils;
#[cfg(feature = "core")]
pub mod configuration;
#[cfg(any(feature = "core", feature = "address"))]
pub mod enums;
#[cfg(feature = "core")]
pub mod identities;
#[cfg(feature = "core")]
pub mod transactions;

#[cfg(feature = "core")]
pub use secp256k1::{PublicKey, SecretKey};
