//! Error types for measurement calculation.

use std::path::PathBuf;
use thiserror::Error;

/// Errors that can occur during measurement calculation.
#[derive(Debug, Error)]
pub enum MeasureError {
    /// Failed to read OVMF firmware file.
    #[error("failed to read OVMF firmware from {path}: {source}")]
    OvmfReadError {
        path: PathBuf,
        source: std::io::Error,
    },

    /// Invalid OVMF firmware format.
    #[error("invalid OVMF firmware format: {0}")]
    InvalidOvmfFormat(String),

    /// Failed to read kernel image.
    #[error("failed to read kernel image from {path}: {source}")]
    KernelReadError {
        path: PathBuf,
        source: std::io::Error,
    },

    /// Failed to read initrd image.
    #[error("failed to read initrd image from {path}: {source}")]
    InitrdReadError {
        path: PathBuf,
        source: std::io::Error,
    },

    /// Invalid VMSA configuration.
    #[error("invalid VMSA configuration: {0}")]
    InvalidVmsaConfig(String),

    /// Invalid guest features value.
    #[error("invalid guest features value: {0}")]
    InvalidGuestFeatures(String),

    /// Invalid hex string.
    #[error("invalid hex string: {0}")]
    InvalidHex(String),
}

impl MeasureError {
    /// Create an OVMF read error.
    pub fn ovmf_read(path: PathBuf, source: std::io::Error) -> Self {
        Self::OvmfReadError { path, source }
    }

    /// Create a kernel read error.
    pub fn kernel_read(path: PathBuf, source: std::io::Error) -> Self {
        Self::KernelReadError { path, source }
    }

    /// Create an initrd read error.
    pub fn initrd_read(path: PathBuf, source: std::io::Error) -> Self {
        Self::InitrdReadError { path, source }
    }
}
