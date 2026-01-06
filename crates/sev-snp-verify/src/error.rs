//! Error types for verification operations.

use thiserror::Error;

/// Errors that can occur during verification.
#[derive(Debug, Error)]
pub enum VerifyError {
    /// Report data is too small.
    #[error("report data too small: expected at least {expected} bytes, got {actual}")]
    ReportTooSmall { expected: usize, actual: usize },

    /// Invalid report version.
    #[error("invalid report version: {0}")]
    InvalidVersion(u32),

    /// Invalid signature algorithm.
    #[error("invalid signature algorithm: {0}")]
    InvalidSignatureAlgorithm(u32),

    /// Failed to parse report structure.
    #[error("failed to parse report: {0}")]
    ParseError(String),

    /// Measurement mismatch.
    #[error("measurement mismatch: expected {expected}, got {actual}")]
    MeasurementMismatch { expected: String, actual: String },

    /// Invalid hex string.
    #[error("invalid hex string: {0}")]
    InvalidHex(#[from] hex::FromHexError),

    /// Certificate verification failed.
    #[error("certificate verification failed: {0}")]
    CertificateError(String),

    /// Signature verification failed.
    #[error("signature verification failed: {0}")]
    SignatureError(String),

    /// IO error.
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
}
