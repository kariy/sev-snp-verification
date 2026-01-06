//! Core measurement calculation algorithm.
//!
//! The SEV-SNP launch measurement is calculated as:
//!
//! ```text
//! MEASUREMENT = SHA384(firmware_pages || kernel_hashes || vmsa_pages)
//! ```
//!
//! This follows the SNP launch protocol where:
//! 1. Firmware (OVMF) pages are measured
//! 2. Kernel hash table is measured (if present)
//! 3. VMSA for each vCPU is measured

use crate::digest::{sha384, LaunchDigest, DIGEST_SIZE};
use crate::error::MeasureError;
use crate::kernel::{calculate_kernel_hashes, SEV_HASH_TABLE_SIZE};
use crate::ovmf::parse_ovmf;
use crate::vmsa::{VmsaBuilder, PAGE_SIZE};
use crate::MeasureConfig;

/// SNP page types for measurement.
#[repr(u8)]
#[derive(Debug, Clone, Copy)]
pub enum SnpPageType {
    /// Normal page.
    Normal = 0x01,
    /// VMSA page.
    Vmsa = 0x02,
    /// Zero page.
    Zero = 0x03,
    /// Unmeasured page.
    Unmeasured = 0x04,
    /// Secrets page.
    Secrets = 0x05,
    /// CPUID page.
    Cpuid = 0x06,
}

/// SNP page info structure (0x70 bytes).
///
/// This structure is part of what gets hashed for each page update.
#[derive(Debug)]
struct SnpPageInfo {
    /// Current digest so far.
    digest_cur: [u8; DIGEST_SIZE],
    /// Page content hash or zeros.
    contents: [u8; DIGEST_SIZE],
    /// Guest physical address.
    gpa: u64,
    /// Validation (set to 1 for valid).
    validation: u8,
    /// Page type.
    page_type: SnpPageType,
    /// Page size (0 for 4K).
    page_size: u8,
    /// Reserved (should be 0).
    _reserved: u8,
    /// VMPL permissions mask.
    vmpl1_perms: u8,
    vmpl2_perms: u8,
    vmpl3_perms: u8,
    _reserved2: u8,
}

impl SnpPageInfo {
    fn new(digest_cur: [u8; DIGEST_SIZE], gpa: u64, page_type: SnpPageType) -> Self {
        Self {
            digest_cur,
            contents: [0; DIGEST_SIZE],
            gpa,
            validation: 1,
            page_type,
            page_size: 0,
            _reserved: 0,
            vmpl1_perms: 0,
            vmpl2_perms: 0,
            vmpl3_perms: 0,
            _reserved2: 0,
        }
    }

    fn with_contents(mut self, contents: [u8; DIGEST_SIZE]) -> Self {
        self.contents = contents;
        self
    }

    fn to_bytes(&self) -> [u8; 0x70] {
        let mut buf = [0u8; 0x70];

        // Copy digest_cur (0x00-0x30)
        buf[0x00..0x30].copy_from_slice(&self.digest_cur);

        // Copy contents (0x30-0x60)
        buf[0x30..0x60].copy_from_slice(&self.contents);

        // Copy remaining fields
        buf[0x60..0x68].copy_from_slice(&self.gpa.to_le_bytes());
        buf[0x68] = self.validation;
        buf[0x69] = self.page_type as u8;
        buf[0x6A] = self.page_size;
        buf[0x6B] = self._reserved;
        buf[0x6C] = self.vmpl1_perms;
        buf[0x6D] = self.vmpl2_perms;
        buf[0x6E] = self.vmpl3_perms;
        buf[0x6F] = self._reserved2;

        buf
    }
}

/// Calculate the launch measurement from configuration.
///
/// This is the main entry point for measurement calculation.
pub fn calculate_measurement(config: &MeasureConfig) -> Result<LaunchDigest, MeasureError> {
    // Parse OVMF firmware
    let ovmf_info = parse_ovmf(&config.ovmf_path)?;

    // Start with zero digest
    let mut current_digest = [0u8; DIGEST_SIZE];

    // Step 1: Measure firmware pages
    // For simplicity, we measure the entire firmware as a single blob
    // In a full implementation, this would page-by-page following SNP launch protocol
    let firmware_hash = sha384(&ovmf_info.data);
    let page_info = SnpPageInfo::new(current_digest, 0, SnpPageType::Normal)
        .with_contents(firmware_hash);
    current_digest = sha384(&page_info.to_bytes());

    // Step 2: Measure kernel hash table if present
    if config.has_kernel_components() {
        let kernel_hashes = calculate_kernel_hashes(
            config.kernel_path.as_deref(),
            config.initrd_path.as_deref(),
            config.cmdline.as_deref(),
        )?;

        if !kernel_hashes.is_empty() {
            let hash_table = kernel_hashes.to_padded_table();
            let table_hash = sha384(&hash_table);

            // Kernel hash table GPA from OVMF metadata
            let gpa = ovmf_info.hash_table_gpa.unwrap_or(0);

            let page_info = SnpPageInfo::new(current_digest, gpa, SnpPageType::Normal)
                .with_contents(table_hash);
            current_digest = sha384(&page_info.to_bytes());
        }
    }

    // Step 3: Measure VMSA for each vCPU
    let vmsa_builder = VmsaBuilder::new(config.vcpu_type);
    for vcpu_id in 0..config.vcpus {
        let vmsa = vmsa_builder.build(vcpu_id, config.guest_features, ovmf_info.reset_addr);
        let vmsa_hash = sha384(&vmsa);

        // VMSA pages are at high addresses (implementation dependent)
        // Using a placeholder GPA for VMSA
        let gpa = 0xFFFF_FFFE_0000_0000 + (vcpu_id as u64 * PAGE_SIZE as u64);

        let page_info = SnpPageInfo::new(current_digest, gpa, SnpPageType::Vmsa)
            .with_contents(vmsa_hash);
        current_digest = sha384(&page_info.to_bytes());
    }

    Ok(LaunchDigest::from_bytes(current_digest))
}

/// Calculate measurement with pre-computed OVMF hash.
///
/// This is useful when you have already computed the OVMF hash
/// and don't want to read the file again.
pub fn calculate_measurement_with_ovmf_hash(
    ovmf_hash: [u8; DIGEST_SIZE],
    kernel_hashes: Option<&[u8; SEV_HASH_TABLE_SIZE]>,
    vcpus: u32,
    vcpu_type: crate::VcpuType,
    guest_features: u64,
    reset_addr: Option<u64>,
    hash_table_gpa: Option<u64>,
) -> LaunchDigest {
    let mut current_digest = [0u8; DIGEST_SIZE];

    // Step 1: Measure firmware
    let page_info = SnpPageInfo::new(current_digest, 0, SnpPageType::Normal)
        .with_contents(ovmf_hash);
    current_digest = sha384(&page_info.to_bytes());

    // Step 2: Measure kernel hash table if present
    if let Some(table) = kernel_hashes {
        let table_hash = sha384(table);
        let gpa = hash_table_gpa.unwrap_or(0);

        let page_info = SnpPageInfo::new(current_digest, gpa, SnpPageType::Normal)
            .with_contents(table_hash);
        current_digest = sha384(&page_info.to_bytes());
    }

    // Step 3: Measure VMSAs
    let vmsa_builder = VmsaBuilder::new(vcpu_type);
    for vcpu_id in 0..vcpus {
        let vmsa = vmsa_builder.build(vcpu_id, guest_features, reset_addr);
        let vmsa_hash = sha384(&vmsa);
        let gpa = 0xFFFF_FFFE_0000_0000 + (vcpu_id as u64 * PAGE_SIZE as u64);

        let page_info = SnpPageInfo::new(current_digest, gpa, SnpPageType::Vmsa)
            .with_contents(vmsa_hash);
        current_digest = sha384(&page_info.to_bytes());
    }

    LaunchDigest::from_bytes(current_digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snp_page_info_size() {
        let page_info = SnpPageInfo::new([0; DIGEST_SIZE], 0, SnpPageType::Normal);
        let bytes = page_info.to_bytes();
        assert_eq!(bytes.len(), 0x70);
    }

    #[test]
    fn test_snp_page_type_values() {
        assert_eq!(SnpPageType::Normal as u8, 0x01);
        assert_eq!(SnpPageType::Vmsa as u8, 0x02);
        assert_eq!(SnpPageType::Zero as u8, 0x03);
    }
}
