use bs58;
use std::fmt;
use std::str::FromStr;

use crate::enums::address::SthAddressError;

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SthAddress {
    version: u8,
    hash: [u8; 20],
}

impl fmt::Debug for SthAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self)
    }
}

impl SthAddress {
    pub fn new(version: u8, hash: [u8; 20]) -> Self {
        Self { version, hash }
    }

    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn hash(&self) -> &[u8; 20] {
        &self.hash
    }

    pub fn validate(
        value: &str,
        expected_version: u8,
    ) -> Result<(), SthAddressError> {
        let bytes = bs58::decode(value)
            .with_check(None)
            .into_vec()?;

        if bytes.len() != 21 {
            return Err(SthAddressError::InvalidLength);
        }

        if bytes[0] != expected_version {
            return Err(SthAddressError::InvalidNetwork);
        }

        Ok(())
    }
}

impl FromStr for SthAddress {
    type Err = SthAddressError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let bytes = bs58::decode(value)
            .with_check(None)
            .into_vec()?;

        if bytes.len() != 21 {
            return Err(SthAddressError::InvalidLength);
        }

        let version = bytes[0];

        let hash: [u8; 20] = bytes[1..]
            .try_into()
            .map_err(|_| SthAddressError::InvalidHash)?;

        Ok(Self { version, hash })
    }
}

impl fmt::Display for SthAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut bytes = vec![self.version];
        bytes.extend_from_slice(&self.hash);

        let encoded = bs58::encode(bytes)
            .with_check()
            .into_string();

        f.write_str(&encoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_ADDRESS: &str = "SbJt3QEb6ektYMwqDtCr6NXZSU5jFcZrAe";
    const EXPECTED_VERSION: u8 = 63;

    #[test]
    fn test_parse_address() {
        let address = SthAddress::from_str(TEST_ADDRESS).unwrap();

        assert_eq!(address.version(), EXPECTED_VERSION);
        assert_eq!(address.hash().len(), 20);
        assert_eq!(address.to_string(), TEST_ADDRESS);
    }

    #[test]
    fn test_validate_address() {
        assert!(SthAddress::validate(TEST_ADDRESS, EXPECTED_VERSION).is_ok());
    }

    #[test]
    fn test_validate_wrong_network() {
        assert!(matches!(
            SthAddress::validate(TEST_ADDRESS, 0),
            Err(SthAddressError::InvalidNetwork)
        ));
    }

    #[test]
    fn test_invalid_address() {
        assert!(SthAddress::from_str("invalid").is_err());
    }
}
