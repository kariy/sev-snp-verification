//! OVMF firmware parsing and hash calculation.
//!
//! OVMF (Open Virtual Machine Firmware) is the UEFI firmware used by virtual machines.
//! For SEV-SNP, the firmware contains metadata about SEV-specific memory regions.
//!
//! The OVMF footer table is located 32 bytes before the end of the firmware and
//! contains GUIDs pointing to various metadata sections.

use crate::digest::{sha384, DIGEST_SIZE};
use crate::error::MeasureError;
use byteorder::{LittleEndian, ReadBytesExt};
use std::io::Cursor;
use std::path::Path;

/// OVMF footer table offset from end of firmware.
const OVMF_FOOTER_OFFSET: usize = 32;

/// Size of a GUID in bytes.
const GUID_SIZE: usize = 16;

/// OVMF table footer structure size.
const FOOTER_SIZE: usize = 16 + 2; // GUID + size

/// Known GUIDs for OVMF metadata sections.
pub mod guids {
    /// SEV hash table GUID.
    pub const SEV_HASH_TABLE: [u8; 16] = [
        0x1f, 0x37, 0x55, 0x72, 0x3b, 0x3a, 0x05, 0x4b, 0xb2, 0x0c, 0xf7, 0x5d, 0x93, 0xde, 0xbe,
        0xcd,
    ];

    /// SEV-ES reset block GUID.
    pub const SEV_ES_RESET_BLOCK: [u8; 16] = [
        0xde, 0x71, 0xf7, 0x00, 0x7e, 0x1a, 0xcb, 0x4f, 0x89, 0x0e, 0x68, 0xc7, 0x7e, 0x2f, 0xb4,
        0x4e,
    ];

    /// SEV metadata GUID.
    pub const SEV_METADATA: [u8; 16] = [
        0x66, 0x65, 0x88, 0xdc, 0x4a, 0x98, 0x98, 0x47, 0xa7, 0x5e, 0x55, 0x85, 0xa7, 0xbf, 0x67,
        0xcc,
    ];

    /// OVMF table footer GUID.
    pub const OVMF_TABLE_FOOTER: [u8; 16] = [
        0x31, 0x7b, 0x9c, 0x96, 0xf0, 0xc0, 0x8d, 0x42, 0x9d, 0xa4, 0xa4, 0x87, 0x7f, 0x8e, 0x0e,
        0x15,
    ];
}

/// SEV section types found in OVMF metadata.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SevSectionType {
    /// SNP secrets page.
    SnpSecMem = 1,
    /// SNP secrets.
    SnpSecrets = 2,
    /// CPUID page.
    Cpuid = 3,
    /// SVSM CAA.
    SvsmCaa = 4,
    /// SNP kernel hashes.
    SnpKernelHashes = 0x10,
}

impl TryFrom<u32> for SevSectionType {
    type Error = u32;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::SnpSecMem),
            2 => Ok(Self::SnpSecrets),
            3 => Ok(Self::Cpuid),
            4 => Ok(Self::SvsmCaa),
            0x10 => Ok(Self::SnpKernelHashes),
            _ => Err(value),
        }
    }
}

/// SEV metadata section descriptor.
#[derive(Debug, Clone)]
pub struct SevMetadataSection {
    /// Guest physical address.
    pub gpa: u64,
    /// Size in bytes.
    pub size: u32,
    /// Section type.
    pub section_type: u32,
}

/// SEV metadata from OVMF firmware.
#[derive(Debug, Clone, Default)]
pub struct SevMetadata {
    /// Metadata sections.
    pub sections: Vec<SevMetadataSection>,
}

/// Parsed OVMF information.
#[derive(Debug)]
pub struct OvmfInfo {
    /// Raw firmware data.
    pub data: Vec<u8>,
    /// SEV-ES reset address (entry point).
    pub reset_addr: Option<u64>,
    /// Kernel hash table GPA.
    pub hash_table_gpa: Option<u64>,
    /// SEV metadata.
    pub metadata: Option<SevMetadata>,
}

/// Footer table entry.
#[derive(Debug)]
struct FooterEntry {
    guid: [u8; GUID_SIZE],
    offset: usize,
    size: u16,
}

/// Parse OVMF firmware from a file.
pub fn parse_ovmf(path: &Path) -> Result<OvmfInfo, MeasureError> {
    let data =
        std::fs::read(path).map_err(|e| MeasureError::ovmf_read(path.to_path_buf(), e))?;
    parse_ovmf_from_bytes(data)
}

/// Parse OVMF firmware from bytes.
pub fn parse_ovmf_from_bytes(data: Vec<u8>) -> Result<OvmfInfo, MeasureError> {
    if data.len() < OVMF_FOOTER_OFFSET + FOOTER_SIZE {
        return Err(MeasureError::InvalidOvmfFormat(
            "firmware too small".to_string(),
        ));
    }

    let mut info = OvmfInfo {
        data,
        reset_addr: None,
        hash_table_gpa: None,
        metadata: None,
    };

    // Parse footer table if present
    if let Some(entries) = parse_footer_table(&info.data) {
        for entry in entries {
            if entry.guid == guids::SEV_ES_RESET_BLOCK {
                info.reset_addr = parse_reset_block(&info.data, entry.offset, entry.size as usize);
            } else if entry.guid == guids::SEV_METADATA {
                info.metadata = parse_sev_metadata(&info.data, entry.offset, entry.size as usize);
            }
        }
    }

    // Find kernel hash table GPA from metadata
    if let Some(ref metadata) = info.metadata {
        for section in &metadata.sections {
            if section.section_type == SevSectionType::SnpKernelHashes as u32 {
                info.hash_table_gpa = Some(section.gpa);
                break;
            }
        }
    }

    Ok(info)
}

/// Parse the OVMF footer table.
fn parse_footer_table(data: &[u8]) -> Option<Vec<FooterEntry>> {
    let footer_start = data.len().checked_sub(OVMF_FOOTER_OFFSET)?;
    let footer = &data[footer_start..];

    // Check for OVMF table footer GUID
    if footer.len() < FOOTER_SIZE {
        return None;
    }

    let guid = &footer[..GUID_SIZE];
    if guid != guids::OVMF_TABLE_FOOTER {
        return None;
    }

    let mut cursor = Cursor::new(&footer[GUID_SIZE..]);
    let table_size = cursor.read_u16::<LittleEndian>().ok()? as usize;

    // Parse entries
    let mut entries = Vec::new();
    let table_start = data.len().checked_sub(table_size)?;
    let table_data = &data[table_start..footer_start];

    let mut pos = 0;
    while pos + FOOTER_SIZE <= table_data.len() {
        let entry_guid: [u8; GUID_SIZE] = table_data[pos..pos + GUID_SIZE].try_into().ok()?;
        let mut cursor = Cursor::new(&table_data[pos + GUID_SIZE..]);
        let size = cursor.read_u16::<LittleEndian>().ok()?;

        entries.push(FooterEntry {
            guid: entry_guid,
            offset: table_start + pos,
            size,
        });

        pos += GUID_SIZE + 2 + size as usize;
    }

    Some(entries)
}

/// Parse SEV-ES reset block to get reset address.
fn parse_reset_block(data: &[u8], offset: usize, size: usize) -> Option<u64> {
    if size < 22 || offset + size > data.len() {
        return None;
    }

    let block = &data[offset..offset + size];
    // Reset address is at offset 0 in the block (little-endian u32)
    let mut cursor = Cursor::new(block);
    let addr = cursor.read_u32::<LittleEndian>().ok()?;

    Some(addr as u64)
}

/// Parse SEV metadata.
fn parse_sev_metadata(data: &[u8], offset: usize, _size: usize) -> Option<SevMetadata> {
    if offset + 16 > data.len() {
        return None;
    }

    let header = &data[offset..];
    let mut cursor = Cursor::new(header);

    // Header: signature (4) + length (4) + version (4) + section_count (4)
    let signature = cursor.read_u32::<LittleEndian>().ok()?;
    if signature != 0x56455341 {
        // "ASEV" in little-endian
        return None;
    }

    let _length = cursor.read_u32::<LittleEndian>().ok()?;
    let _version = cursor.read_u32::<LittleEndian>().ok()?;
    let section_count = cursor.read_u32::<LittleEndian>().ok()?;

    let mut sections = Vec::new();
    for _ in 0..section_count {
        let gpa = cursor.read_u64::<LittleEndian>().ok()?;
        let size = cursor.read_u32::<LittleEndian>().ok()?;
        let section_type = cursor.read_u32::<LittleEndian>().ok()?;

        sections.push(SevMetadataSection {
            gpa,
            size,
            section_type,
        });
    }

    Some(SevMetadata { sections })
}

/// Calculate the OVMF firmware hash.
///
/// This computes SHA-384 of the firmware data.
pub fn calculate_ovmf_hash(path: &Path) -> Result<[u8; DIGEST_SIZE], MeasureError> {
    let data =
        std::fs::read(path).map_err(|e| MeasureError::ovmf_read(path.to_path_buf(), e))?;
    Ok(sha384(&data))
}

/// Calculate OVMF hash from bytes.
pub fn calculate_ovmf_hash_from_bytes(data: &[u8]) -> [u8; DIGEST_SIZE] {
    sha384(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sev_section_type_conversion() {
        assert_eq!(SevSectionType::try_from(1), Ok(SevSectionType::SnpSecMem));
        assert_eq!(SevSectionType::try_from(2), Ok(SevSectionType::SnpSecrets));
        assert_eq!(SevSectionType::try_from(3), Ok(SevSectionType::Cpuid));
        assert_eq!(SevSectionType::try_from(0x10), Ok(SevSectionType::SnpKernelHashes));
        assert_eq!(SevSectionType::try_from(0xFF), Err(0xFF));
    }
}
