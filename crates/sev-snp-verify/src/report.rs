//! SEV-SNP Attestation Report parsing.
//!
//! The attestation report structure is defined in the AMD SEV-SNP ABI Specification.
//! Reference: AMD SEV-SNP ABI Spec, Table 22: ATTESTATION_REPORT Structure

use crate::error::VerifyError;
use byteorder::{LittleEndian, ReadBytesExt};
use std::io::Cursor;

/// Size of the attestation report in bytes.
pub const REPORT_SIZE: usize = 1184;

/// Size of the measurement field (SHA-384 hash).
pub const MEASUREMENT_SIZE: usize = 48;

/// Size of the signature field.
pub const SIGNATURE_SIZE: usize = 512;

/// Offset of the measurement field in the report.
pub const MEASUREMENT_OFFSET: usize = 0x90;

/// Signature algorithm: ECDSA P-384 with SHA-384.
pub const SIG_ALGO_ECDSA_P384_SHA384: u32 = 1;

/// SEV-SNP Attestation Report.
///
/// This structure matches the AMD SEV-SNP ABI specification.
#[derive(Debug, Clone)]
pub struct AttestationReport {
    /// Report version (currently 2).
    pub version: u32,
    /// Guest SVN (Security Version Number).
    pub guest_svn: u32,
    /// Guest policy.
    pub policy: u64,
    /// Family ID (set by guest).
    pub family_id: [u8; 16],
    /// Image ID (set by guest).
    pub image_id: [u8; 16],
    /// VMPL (Virtual Machine Privilege Level).
    pub vmpl: u32,
    /// Signature algorithm (1 = ECDSA P-384 with SHA-384).
    pub signature_algo: u32,
    /// Platform version (TCB).
    pub platform_version: TcbVersion,
    /// Platform info flags.
    pub platform_info: u64,
    /// Author key enabled flag.
    pub author_key_en: u32,
    /// Report data (64 bytes, user-provided).
    pub report_data: [u8; 64],
    /// Launch measurement (384-bit SHA-384 hash).
    measurement: [u8; MEASUREMENT_SIZE],
    /// Host data (32 bytes).
    pub host_data: [u8; 32],
    /// ID key digest.
    pub id_key_digest: [u8; 48],
    /// Author key digest.
    pub author_key_digest: [u8; 48],
    /// Report ID.
    pub report_id: [u8; 32],
    /// Report ID MA (Migration Agent).
    pub report_id_ma: [u8; 32],
    /// Reported TCB version.
    pub reported_tcb: TcbVersion,
    /// Chip ID (unique per chip).
    pub chip_id: [u8; 64],
    /// Committed TCB version.
    pub committed_tcb: TcbVersion,
    /// Current firmware build number.
    pub current_build: u8,
    /// Current firmware minor version.
    pub current_minor: u8,
    /// Current firmware major version.
    pub current_major: u8,
    /// Committed firmware build number.
    pub committed_build: u8,
    /// Committed firmware minor version.
    pub committed_minor: u8,
    /// Committed firmware major version.
    pub committed_major: u8,
    /// Launch TCB version.
    pub launch_tcb: TcbVersion,
    /// ECDSA signature (R || S, each 48 bytes for P-384).
    pub signature: [u8; SIGNATURE_SIZE],
}

/// TCB (Trusted Computing Base) version structure.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcbVersion {
    /// Boot loader SVN.
    pub boot_loader: u8,
    /// TEE SVN.
    pub tee: u8,
    /// Reserved.
    pub reserved: [u8; 4],
    /// SNP firmware SVN.
    pub snp: u8,
    /// Microcode SVN.
    pub microcode: u8,
}

impl TcbVersion {
    /// Parse TCB version from 8 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            boot_loader: bytes[0],
            tee: bytes[1],
            reserved: [bytes[2], bytes[3], bytes[4], bytes[5]],
            snp: bytes[6],
            microcode: bytes[7],
        }
    }

    /// Convert to u64 representation.
    pub fn to_u64(&self) -> u64 {
        let mut buf = [0u8; 8];
        buf[0] = self.boot_loader;
        buf[1] = self.tee;
        buf[2..6].copy_from_slice(&self.reserved);
        buf[6] = self.snp;
        buf[7] = self.microcode;
        u64::from_le_bytes(buf)
    }
}

impl AttestationReport {
    /// Parse attestation report from bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, VerifyError> {
        // Strip 0x prefix if present
        let data = if data.len() >= 2 && data[0] == b'0' && data[1] == b'x' {
            &data[2..]
        } else {
            data
        };

        if data.len() < REPORT_SIZE {
            return Err(VerifyError::ReportTooSmall {
                expected: REPORT_SIZE,
                actual: data.len(),
            });
        }

        let mut cursor = Cursor::new(data);

        // Version (offset 0x00)
        let version = cursor.read_u32::<LittleEndian>()?;

        // Guest SVN (offset 0x04)
        let guest_svn = cursor.read_u32::<LittleEndian>()?;

        // Policy (offset 0x08)
        let policy = cursor.read_u64::<LittleEndian>()?;

        // Family ID (offset 0x10)
        let mut family_id = [0u8; 16];
        std::io::Read::read_exact(&mut cursor, &mut family_id)?;

        // Image ID (offset 0x20)
        let mut image_id = [0u8; 16];
        std::io::Read::read_exact(&mut cursor, &mut image_id)?;

        // VMPL (offset 0x30)
        let vmpl = cursor.read_u32::<LittleEndian>()?;

        // Signature algorithm (offset 0x34)
        let signature_algo = cursor.read_u32::<LittleEndian>()?;

        // Platform version (offset 0x38)
        let mut platform_version_bytes = [0u8; 8];
        std::io::Read::read_exact(&mut cursor, &mut platform_version_bytes)?;
        let platform_version = TcbVersion::from_bytes(&platform_version_bytes);

        // Platform info (offset 0x40)
        let platform_info = cursor.read_u64::<LittleEndian>()?;

        // Author key enable (offset 0x48)
        let author_key_en = cursor.read_u32::<LittleEndian>()?;

        // Reserved (offset 0x4C)
        let _reserved1 = cursor.read_u32::<LittleEndian>()?;

        // Report data (offset 0x50)
        let mut report_data = [0u8; 64];
        std::io::Read::read_exact(&mut cursor, &mut report_data)?;

        // Measurement (offset 0x90)
        let mut measurement = [0u8; MEASUREMENT_SIZE];
        std::io::Read::read_exact(&mut cursor, &mut measurement)?;

        // Host data (offset 0xC0)
        let mut host_data = [0u8; 32];
        std::io::Read::read_exact(&mut cursor, &mut host_data)?;

        // ID key digest (offset 0xE0)
        let mut id_key_digest = [0u8; 48];
        std::io::Read::read_exact(&mut cursor, &mut id_key_digest)?;

        // Author key digest (offset 0x110)
        let mut author_key_digest = [0u8; 48];
        std::io::Read::read_exact(&mut cursor, &mut author_key_digest)?;

        // Report ID (offset 0x140)
        let mut report_id = [0u8; 32];
        std::io::Read::read_exact(&mut cursor, &mut report_id)?;

        // Report ID MA (offset 0x160)
        let mut report_id_ma = [0u8; 32];
        std::io::Read::read_exact(&mut cursor, &mut report_id_ma)?;

        // Reported TCB (offset 0x180)
        let mut reported_tcb_bytes = [0u8; 8];
        std::io::Read::read_exact(&mut cursor, &mut reported_tcb_bytes)?;
        let reported_tcb = TcbVersion::from_bytes(&reported_tcb_bytes);

        // Reserved (offset 0x188)
        let mut _reserved2 = [0u8; 24];
        std::io::Read::read_exact(&mut cursor, &mut _reserved2)?;

        // Chip ID (offset 0x1A0)
        let mut chip_id = [0u8; 64];
        std::io::Read::read_exact(&mut cursor, &mut chip_id)?;

        // Committed TCB (offset 0x1E0)
        let mut committed_tcb_bytes = [0u8; 8];
        std::io::Read::read_exact(&mut cursor, &mut committed_tcb_bytes)?;
        let committed_tcb = TcbVersion::from_bytes(&committed_tcb_bytes);

        // Current build (offset 0x1E8)
        let current_build = cursor.read_u8()?;
        let current_minor = cursor.read_u8()?;
        let current_major = cursor.read_u8()?;
        let _reserved3 = cursor.read_u8()?;

        // Committed build (offset 0x1EC)
        let committed_build = cursor.read_u8()?;
        let committed_minor = cursor.read_u8()?;
        let committed_major = cursor.read_u8()?;
        let _reserved4 = cursor.read_u8()?;

        // Launch TCB (offset 0x1F0)
        let mut launch_tcb_bytes = [0u8; 8];
        std::io::Read::read_exact(&mut cursor, &mut launch_tcb_bytes)?;
        let launch_tcb = TcbVersion::from_bytes(&launch_tcb_bytes);

        // Reserved (offset 0x1F8)
        let mut _reserved5 = [0u8; 168];
        std::io::Read::read_exact(&mut cursor, &mut _reserved5)?;

        // Signature (offset 0x2A0)
        let mut signature = [0u8; SIGNATURE_SIZE];
        std::io::Read::read_exact(&mut cursor, &mut signature)?;

        Ok(Self {
            version,
            guest_svn,
            policy,
            family_id,
            image_id,
            vmpl,
            signature_algo,
            platform_version,
            platform_info,
            author_key_en,
            report_data,
            measurement,
            host_data,
            id_key_digest,
            author_key_digest,
            report_id,
            report_id_ma,
            reported_tcb,
            chip_id,
            committed_tcb,
            current_build,
            current_minor,
            current_major,
            committed_build,
            committed_minor,
            committed_major,
            launch_tcb,
            signature,
        })
    }

    /// Parse attestation report from hex string.
    pub fn from_hex(hex_str: &str) -> Result<Self, VerifyError> {
        let hex_str = hex_str.strip_prefix("0x").unwrap_or(hex_str);
        let bytes = hex::decode(hex_str)?;
        Self::from_bytes(&bytes)
    }

    /// Get the measurement bytes.
    pub fn measurement(&self) -> &[u8; MEASUREMENT_SIZE] {
        &self.measurement
    }

    /// Get the measurement as a hex string.
    pub fn measurement_hex(&self) -> String {
        hex::encode(&self.measurement)
    }

    /// Get the chip ID as a hex string.
    pub fn chip_id_hex(&self) -> String {
        hex::encode(&self.chip_id)
    }

    /// Get the report data as a hex string.
    pub fn report_data_hex(&self) -> String {
        hex::encode(&self.report_data)
    }

    /// Check if the measurement matches the expected value.
    pub fn verify_measurement(&self, expected: &[u8]) -> bool {
        self.measurement.as_slice() == expected
    }

    /// Check if the measurement matches the expected hex string.
    pub fn verify_measurement_hex(&self, expected_hex: &str) -> Result<bool, VerifyError> {
        let expected_hex = expected_hex.strip_prefix("0x").unwrap_or(expected_hex);
        let expected = hex::decode(expected_hex)?;
        Ok(self.verify_measurement(&expected))
    }
}

impl std::fmt::Display for AttestationReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "SEV-SNP Attestation Report")?;
        writeln!(f, "  Version: {}", self.version)?;
        writeln!(f, "  Guest SVN: {}", self.guest_svn)?;
        writeln!(f, "  Policy: 0x{:016x}", self.policy)?;
        writeln!(f, "  VMPL: {}", self.vmpl)?;
        writeln!(f, "  Signature Algorithm: {}", self.signature_algo)?;
        writeln!(f, "  Measurement: {}", self.measurement_hex())?;
        writeln!(f, "  Chip ID: {}", self.chip_id_hex())?;
        writeln!(
            f,
            "  Current Version: {}.{}.{}",
            self.current_major, self.current_minor, self.current_build
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tcb_version_from_bytes() {
        let bytes = [0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x03, 0x04];
        let tcb = TcbVersion::from_bytes(&bytes);
        assert_eq!(tcb.boot_loader, 0x01);
        assert_eq!(tcb.tee, 0x02);
        assert_eq!(tcb.snp, 0x03);
        assert_eq!(tcb.microcode, 0x04);
    }

    #[test]
    fn test_report_size() {
        assert_eq!(REPORT_SIZE, 1184);
    }

    #[test]
    fn test_measurement_offset() {
        assert_eq!(MEASUREMENT_OFFSET, 0x90);
    }
}
