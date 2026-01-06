//! Library for parsing and verifying AMD SEV-SNP attestation reports.
//!
//! This crate provides functionality to:
//! - Parse SEV-SNP attestation reports
//! - Verify the certificate chain (AMD Root → ARK → ASK → VCEK)
//! - Verify report signatures
//! - Compare measurements against expected values
//!
//! # Example
//!
//! ```no_run
//! use sev_snp_verify::{AttestationReport, verify_measurement};
//!
//! // Parse attestation report from bytes
//! let report = AttestationReport::from_bytes(&report_bytes).unwrap();
//!
//! // Get the measurement
//! println!("Measurement: {}", report.measurement_hex());
//!
//! // Verify against expected measurement
//! let expected = hex::decode("...").unwrap();
//! assert!(verify_measurement(&report, &expected));
//! ```

pub mod certs;
pub mod error;
pub mod report;

pub use error::VerifyError;
pub use report::AttestationReport;

/// Verify that the report's measurement matches the expected value.
pub fn verify_measurement(report: &AttestationReport, expected: &[u8]) -> bool {
    report.measurement() == expected
}

/// Result type for verification operations.
pub type Result<T> = std::result::Result<T, VerifyError>;
