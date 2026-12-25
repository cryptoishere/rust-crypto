extern crate arkecosystem_crypto;
#[cfg(feature = "core")]
extern crate serde;
#[cfg(feature = "core")]
extern crate serde_json;

#[cfg(feature = "core")]
use serde_json::{from_str, Value};
use std::fs::File;
use std::io::prelude::*;

pub mod transactions;

#[cfg(feature = "core")]
pub fn json_transaction(transaction_type: &str, name: &str) -> Value {
    let path = read_fixture(&format!("transactions/{}/{}", transaction_type, name));
    from_str(&path).unwrap()
}

#[cfg(feature = "core")]
fn read_fixture(path: &str) -> String {
    let mut file = File::open(format!("tests/fixtures/{}.json", path)).unwrap();
    let mut content = String::new();
    file.read_to_string(&mut content).unwrap();

    content
}
