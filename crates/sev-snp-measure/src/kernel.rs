//! Kernel, initrd, and command line hashing.
//!
//! For SEV-SNP, kernel components are hashed and placed in a kernel hash table
//! that is measured as part of the launch process. The hash table follows a
//! specific format (PaddedSevHashTable) defined by OVMF.

use crate::digest::{sha384, DIGEST_SIZE};
use crate::error::MeasureError;
use byteorder::{LittleEndian, WriteBytesExt};
use std::io::Cursor;
use std::path::Path;

/// Size of the padded SEV hash table.
pub const SEV_HASH_TABLE_SIZE: usize = 644;

/// GUID for SEV hash table header.
const SEV_HASH_TABLE_GUID: [u8; 16] = [
    0xc2, 0x01, 0x54, 0x9b, 0xda, 0xa6, 0xbe, 0x4d, 0xaf, 0x49, 0x7f, 0xca, 0xc3, 0x54, 0xa5, 0x11,
];

/// Hash entry type for kernel.
const HASH_ENTRY_TYPE_KERNEL: u16 = 0x1;
/// Hash entry type for initrd.
const HASH_ENTRY_TYPE_INITRD: u16 = 0x2;
/// Hash entry type for cmdline.
const HASH_ENTRY_TYPE_CMDLINE: u16 = 0x3;

/// Size of hash entry header (type + size).
const HASH_ENTRY_HEADER_SIZE: usize = 4;

/// Kernel hashes for the hash table.
#[derive(Debug, Clone, Default)]
pub struct KernelHashes {
    /// SHA-384 hash of kernel image.
    pub kernel_hash: Option<[u8; DIGEST_SIZE]>,
    /// SHA-384 hash of initrd.
    pub initrd_hash: Option<[u8; DIGEST_SIZE]>,
    /// SHA-384 hash of command line.
    pub cmdline_hash: Option<[u8; DIGEST_SIZE]>,
}

impl KernelHashes {
    /// Create new kernel hashes from file paths.
    pub fn from_paths(
        kernel_path: Option<&Path>,
        initrd_path: Option<&Path>,
        cmdline: Option<&str>,
    ) -> Result<Self, MeasureError> {
        let kernel_hash = if let Some(path) = kernel_path {
            let data = std::fs::read(path)
                .map_err(|e| MeasureError::kernel_read(path.to_path_buf(), e))?;
            Some(sha384(&data))
        } else {
            None
        };

        let initrd_hash = if let Some(path) = initrd_path {
            let data = std::fs::read(path)
                .map_err(|e| MeasureError::initrd_read(path.to_path_buf(), e))?;
            Some(sha384(&data))
        } else {
            None
        };

        let cmdline_hash = cmdline.map(|s| sha384(s.as_bytes()));

        Ok(Self {
            kernel_hash,
            initrd_hash,
            cmdline_hash,
        })
    }

    /// Check if any hashes are present.
    pub fn is_empty(&self) -> bool {
        self.kernel_hash.is_none() && self.initrd_hash.is_none() && self.cmdline_hash.is_none()
    }

    /// Build the padded SEV hash table.
    ///
    /// The table format is:
    /// ```text
    /// +---------------------------+
    /// | GUID (16 bytes)           |
    /// +---------------------------+
    /// | Length (2 bytes)          |
    /// +---------------------------+
    /// | Kernel entry (optional)   |
    /// | - type (2 bytes)          |
    /// | - size (2 bytes)          |
    /// | - hash (48 bytes)         |
    /// +---------------------------+
    /// | Initrd entry (optional)   |
    /// +---------------------------+
    /// | Cmdline entry (optional)  |
    /// +---------------------------+
    /// | Padding (zeros)           |
    /// +---------------------------+
    /// ```
    pub fn to_padded_table(&self) -> [u8; SEV_HASH_TABLE_SIZE] {
        let mut table = [0u8; SEV_HASH_TABLE_SIZE];
        let mut cursor = Cursor::new(&mut table[..]);

        // Write GUID
        cursor.write_all(&SEV_HASH_TABLE_GUID).unwrap();

        // Calculate table length
        let mut entries_size = 0;
        if self.kernel_hash.is_some() {
            entries_size += HASH_ENTRY_HEADER_SIZE + DIGEST_SIZE;
        }
        if self.initrd_hash.is_some() {
            entries_size += HASH_ENTRY_HEADER_SIZE + DIGEST_SIZE;
        }
        if self.cmdline_hash.is_some() {
            entries_size += HASH_ENTRY_HEADER_SIZE + DIGEST_SIZE;
        }

        // Write length (GUID size + length field size + entries)
        let length = 16 + 2 + entries_size;
        cursor.write_u16::<LittleEndian>(length as u16).unwrap();

        // Write entries
        if let Some(hash) = &self.kernel_hash {
            self.write_entry(&mut cursor, HASH_ENTRY_TYPE_KERNEL, hash);
        }
        if let Some(hash) = &self.initrd_hash {
            self.write_entry(&mut cursor, HASH_ENTRY_TYPE_INITRD, hash);
        }
        if let Some(hash) = &self.cmdline_hash {
            self.write_entry(&mut cursor, HASH_ENTRY_TYPE_CMDLINE, hash);
        }

        // Rest is already zero-padded
        table
    }

    /// Write a hash entry to the cursor.
    fn write_entry(&self, cursor: &mut Cursor<&mut [u8]>, entry_type: u16, hash: &[u8; DIGEST_SIZE]) {
        // Entry type
        cursor.write_u16::<LittleEndian>(entry_type).unwrap();
        // Entry size (type + size + hash)
        let entry_size = HASH_ENTRY_HEADER_SIZE + DIGEST_SIZE;
        cursor.write_u16::<LittleEndian>(entry_size as u16).unwrap();
        // Hash
        cursor.write_all(hash).unwrap();
    }
}

/// Calculate hashes for kernel components.
pub fn calculate_kernel_hashes(
    kernel_path: Option<&Path>,
    initrd_path: Option<&Path>,
    cmdline: Option<&str>,
) -> Result<KernelHashes, MeasureError> {
    KernelHashes::from_paths(kernel_path, initrd_path, cmdline)
}

use std::io::Write;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_hashes() {
        let hashes = KernelHashes::default();
        assert!(hashes.is_empty());
    }

    #[test]
    fn test_cmdline_hash() {
        let hashes = KernelHashes {
            kernel_hash: None,
            initrd_hash: None,
            cmdline_hash: Some(sha384(b"console=ttyS0")),
        };
        assert!(!hashes.is_empty());
    }

    #[test]
    fn test_padded_table_guid() {
        let hashes = KernelHashes::default();
        let table = hashes.to_padded_table();

        // Check GUID at start
        assert_eq!(&table[0..16], &SEV_HASH_TABLE_GUID);
    }

    #[test]
    fn test_padded_table_size() {
        let hashes = KernelHashes::default();
        let table = hashes.to_padded_table();
        assert_eq!(table.len(), SEV_HASH_TABLE_SIZE);
    }

    #[test]
    fn test_padded_table_with_cmdline() {
        let hashes = KernelHashes {
            kernel_hash: None,
            initrd_hash: None,
            cmdline_hash: Some(sha384(b"test")),
        };
        let table = hashes.to_padded_table();

        // Length should be GUID(16) + length(2) + entry(4 + 48) = 70
        let length = u16::from_le_bytes([table[16], table[17]]);
        assert_eq!(length, 70);
    }
}
