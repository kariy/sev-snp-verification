//! Core library for calculating AMD SEV-SNP launch measurements.
//!
//! This crate provides functionality to pre-compute the expected `MEASUREMENT`
//! field that will appear in an SEV-SNP attestation report. The measurement is
//! calculated from:
//!
//! - OVMF firmware
//! - Kernel image (optional)
//! - Initial ramdisk (optional)
//! - Kernel command line (optional)
//! - vCPU configuration
//!
//! # Example
//!
//! ```no_run
//! use sev_snp_measure::{MeasureConfig, VcpuType, calculate_measurement};
//! use std::path::PathBuf;
//!
//! let config = MeasureConfig {
//!     ovmf_path: PathBuf::from("OVMF.fd"),
//!     kernel_path: Some(PathBuf::from("vmlinuz")),
//!     initrd_path: Some(PathBuf::from("initrd.img")),
//!     cmdline: Some("console=ttyS0".to_string()),
//!     vcpus: 4,
//!     vcpu_type: VcpuType::EpycV4,
//!     guest_features: 0x1,
//! };
//!
//! let measurement = calculate_measurement(&config).unwrap();
//! println!("Expected measurement: {}", measurement.to_hex());
//! ```

pub mod algorithm;
pub mod digest;
pub mod error;
pub mod kernel;
pub mod ovmf;
pub mod vcpu;
pub mod vmsa;

pub use algorithm::calculate_measurement;
pub use digest::LaunchDigest;
pub use error::MeasureError;
pub use vcpu::VcpuType;

use std::path::PathBuf;

/// Configuration for measurement calculation.
#[derive(Debug, Clone)]
pub struct MeasureConfig {
    /// Path to OVMF firmware file.
    pub ovmf_path: PathBuf,
    /// Path to kernel image (optional).
    pub kernel_path: Option<PathBuf>,
    /// Path to initrd image (optional).
    pub initrd_path: Option<PathBuf>,
    /// Kernel command line parameters (optional).
    pub cmdline: Option<String>,
    /// Number of vCPUs.
    pub vcpus: u32,
    /// vCPU type (affects CPU signature in measurement).
    pub vcpu_type: VcpuType,
    /// Guest features (SEV features, default 0x1 = SNPActive).
    pub guest_features: u64,
}

impl Default for MeasureConfig {
    fn default() -> Self {
        Self {
            ovmf_path: PathBuf::new(),
            kernel_path: None,
            initrd_path: None,
            cmdline: None,
            vcpus: 1,
            vcpu_type: VcpuType::EpycV4,
            guest_features: 0x1,
        }
    }
}

impl MeasureConfig {
    /// Check if kernel components are provided.
    pub fn has_kernel_components(&self) -> bool {
        self.kernel_path.is_some() || self.initrd_path.is_some() || self.cmdline.is_some()
    }
}
