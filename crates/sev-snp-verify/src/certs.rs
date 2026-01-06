//! Certificate chain handling for SEV-SNP verification.
//!
//! AMD SEV-SNP uses a certificate chain to verify attestation reports:
//! - ARK (AMD Root Key) - Self-signed root certificate
//! - ASK (AMD SEV Signing Key) - Signed by ARK
//! - VCEK (Versioned Chip Endorsement Key) - Signed by ASK, unique per chip
//!
//! The attestation report is signed by the VCEK.

use crate::error::VerifyError;

/// AMD Key Distribution Service (KDS) base URL.
pub const AMD_KDS_URL: &str = "https://kdsintf.amd.com";

/// Certificate chain for SEV-SNP verification.
#[derive(Debug, Clone)]
pub struct CertificateChain {
    /// AMD Root Key certificate (DER-encoded).
    pub ark: Vec<u8>,
    /// AMD SEV Signing Key certificate (DER-encoded).
    pub ask: Vec<u8>,
    /// Versioned Chip Endorsement Key certificate (DER-encoded).
    pub vcek: Vec<u8>,
}

impl CertificateChain {
    /// Create a new certificate chain from DER-encoded certificates.
    pub fn new(ark: Vec<u8>, ask: Vec<u8>, vcek: Vec<u8>) -> Self {
        Self { ark, ask, vcek }
    }

    /// Verify the certificate chain.
    ///
    /// This verifies:
    /// 1. ARK is self-signed
    /// 2. ASK is signed by ARK
    /// 3. VCEK is signed by ASK
    pub fn verify(&self) -> Result<(), VerifyError> {
        // TODO: Implement certificate chain verification
        // This requires parsing X.509 certificates and verifying signatures
        // For now, this is a placeholder

        if self.ark.is_empty() || self.ask.is_empty() || self.vcek.is_empty() {
            return Err(VerifyError::CertificateError(
                "empty certificate in chain".to_string(),
            ));
        }

        Ok(())
    }

    /// Get the URL to fetch VCEK certificate from AMD KDS.
    ///
    /// # Arguments
    /// * `chip_id` - The 64-byte chip ID from the attestation report
    /// * `tcb` - The TCB version from the attestation report
    /// * `processor` - The processor type (e.g., "Milan", "Genoa")
    pub fn vcek_url(chip_id: &[u8; 64], tcb: u64, processor: &str) -> String {
        format!(
            "{}/vcek/v1/{}/{}?tcbVersion={:016x}",
            AMD_KDS_URL,
            processor,
            hex::encode(chip_id),
            tcb
        )
    }

    /// Get the URL to fetch the certificate chain (ARK + ASK) from AMD KDS.
    pub fn cert_chain_url(processor: &str) -> String {
        format!("{}/vcek/v1/{}/cert_chain", AMD_KDS_URL, processor)
    }
}

/// Processor types supported by AMD SEV-SNP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Processor {
    /// AMD EPYC Milan (3rd gen, Zen 3).
    Milan,
    /// AMD EPYC Genoa (4th gen, Zen 4).
    Genoa,
}

impl Processor {
    /// Get the processor name as used in AMD KDS URLs.
    pub fn kds_name(&self) -> &'static str {
        match self {
            Processor::Milan => "Milan",
            Processor::Genoa => "Genoa",
        }
    }
}

impl std::fmt::Display for Processor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.kds_name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vcek_url() {
        let chip_id = [0u8; 64];
        let tcb = 0x0000000100000001u64;
        let url = CertificateChain::vcek_url(&chip_id, tcb, "Milan");
        assert!(url.starts_with(AMD_KDS_URL));
        assert!(url.contains("Milan"));
    }

    #[test]
    fn test_cert_chain_url() {
        let url = CertificateChain::cert_chain_url("Genoa");
        assert!(url.contains("cert_chain"));
        assert!(url.contains("Genoa"));
    }

    #[test]
    fn test_processor_kds_name() {
        assert_eq!(Processor::Milan.kds_name(), "Milan");
        assert_eq!(Processor::Genoa.kds_name(), "Genoa");
    }
}
