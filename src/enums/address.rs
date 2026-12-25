use bs58;
use std::fmt;

#[derive(Debug)]
pub enum SthAddressError {
    Decode(bs58::decode::Error),
    InvalidLength,
    InvalidNetwork,
    InvalidHash,
}

impl fmt::Display for SthAddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(err) => write!(f, "Invalid Base58 address: {err}"),
            Self::InvalidLength => write!(f, "Invalid STH address length"),
            Self::InvalidNetwork => write!(f, "Invalid network"),
            Self::InvalidHash => write!(f, "Invalid hash"),
        }
    }
}

impl std::error::Error for SthAddressError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decode(err) => Some(err),
            _ => None,
        }
    }
}

impl From<bs58::decode::Error> for SthAddressError {
    fn from(err: bs58::decode::Error) -> Self {
        Self::Decode(err)
    }
}
