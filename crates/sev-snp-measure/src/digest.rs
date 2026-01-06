//! Launch digest computation.
//!
//! The SEV-SNP launch digest is a SHA-384 hash that forms the `MEASUREMENT`
//! field in attestation reports.

use sha2::{Digest, Sha384};
use std::fmt;

/// SHA-384 digest size in bytes.
pub const DIGEST_SIZE: usize = 48;

/// The launch digest (measurement) - a 384-bit SHA-384 hash.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LaunchDigest([u8; DIGEST_SIZE]);

impl LaunchDigest {
    /// Create a launch digest from bytes.
    pub fn from_bytes(bytes: [u8; DIGEST_SIZE]) -> Self {
        Self(bytes)
    }

    /// Create a launch digest from a hex string.
    pub fn from_hex(s: &str) -> Result<Self, hex::FromHexError> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let bytes = hex::decode(s)?;
        if bytes.len() != DIGEST_SIZE {
            return Err(hex::FromHexError::InvalidStringLength);
        }
        let mut arr = [0u8; DIGEST_SIZE];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    /// Get the raw bytes of the digest.
    pub fn as_bytes(&self) -> &[u8; DIGEST_SIZE] {
        &self.0
    }

    /// Convert to hex string.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Convert to hex string with 0x prefix.
    pub fn to_hex_prefixed(&self) -> String {
        format!("0x{}", self.to_hex())
    }
}

impl fmt::Debug for LaunchDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LaunchDigest({})", self.to_hex())
    }
}

impl fmt::Display for LaunchDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl AsRef<[u8]> for LaunchDigest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Builder for computing the launch digest incrementally.
///
/// The digest is computed as:
/// ```text
/// SHA384(page_data_1 || page_info_1 || page_data_2 || page_info_2 || ...)
/// ```
///
/// For SNP, each page update includes:
/// - The page data (or zeros for unmeasured pages)
/// - A page info structure describing the page
pub struct DigestBuilder {
    hasher: Sha384,
}

impl DigestBuilder {
    /// Create a new digest builder.
    pub fn new() -> Self {
        Self {
            hasher: Sha384::new(),
        }
    }

    /// Update the digest with raw data.
    pub fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    /// Update the digest with a page of data and its info.
    ///
    /// This follows the SNP launch update protocol where each page
    /// contributes both its data and metadata to the measurement.
    pub fn update_page(&mut self, page_data: &[u8], page_info: &[u8]) {
        self.hasher.update(page_data);
        self.hasher.update(page_info);
    }

    /// Finalize the digest computation.
    pub fn finalize(self) -> LaunchDigest {
        let result = self.hasher.finalize();
        let mut bytes = [0u8; DIGEST_SIZE];
        bytes.copy_from_slice(&result);
        LaunchDigest(bytes)
    }
}

impl Default for DigestBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute SHA-384 hash of data.
pub fn sha384(data: &[u8]) -> [u8; DIGEST_SIZE] {
    let result = Sha384::digest(data);
    let mut bytes = [0u8; DIGEST_SIZE];
    bytes.copy_from_slice(&result);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_launch_digest_hex_roundtrip() {
        let bytes = [0xab; DIGEST_SIZE];
        let digest = LaunchDigest::from_bytes(bytes);
        let hex = digest.to_hex();
        let parsed = LaunchDigest::from_hex(&hex).unwrap();
        assert_eq!(digest, parsed);
    }

    #[test]
    fn test_launch_digest_hex_prefix() {
        let bytes = [0x12; DIGEST_SIZE];
        let digest = LaunchDigest::from_bytes(bytes);
        let hex_prefixed = digest.to_hex_prefixed();
        assert!(hex_prefixed.starts_with("0x"));
        let parsed = LaunchDigest::from_hex(&hex_prefixed).unwrap();
        assert_eq!(digest, parsed);
    }

    #[test]
    fn test_sha384_known_value() {
        // SHA-384 of empty string
        let hash = sha384(b"");
        let expected = "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b";
        assert_eq!(hex::encode(hash), expected);
    }
}
