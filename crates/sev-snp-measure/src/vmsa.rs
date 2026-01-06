//! VMSA (Virtual Machine Save Area) handling.
//!
//! The VMSA is a 4096-byte structure that captures the initial state of a vCPU
//! at launch time. It includes segment registers, control registers, and other
//! CPU state that affects the measurement.
//!
//! Reference: AMD APM Volume 2, Table B-2: VMCB Layout, State Save Area

use crate::vcpu::VcpuType;
use byteorder::{LittleEndian, WriteBytesExt};
use std::io::Cursor;

/// VMSA size in bytes.
pub const VMSA_SIZE: usize = 4096;

/// Page size.
pub const PAGE_SIZE: usize = 4096;

/// Segment register structure (16 bytes).
#[derive(Debug, Clone, Copy, Default)]
pub struct SegmentRegister {
    /// Segment selector.
    pub selector: u16,
    /// Segment attributes.
    pub attrib: u16,
    /// Segment limit.
    pub limit: u32,
    /// Segment base address.
    pub base: u64,
}

impl SegmentRegister {
    /// Create a new segment register with given values.
    pub const fn new(selector: u16, attrib: u16, limit: u32, base: u64) -> Self {
        Self {
            selector,
            attrib,
            limit,
            base,
        }
    }

    /// Write segment register to buffer.
    pub fn write_to(&self, buf: &mut [u8]) {
        let mut cursor = Cursor::new(buf);
        cursor.write_u16::<LittleEndian>(self.selector).unwrap();
        cursor.write_u16::<LittleEndian>(self.attrib).unwrap();
        cursor.write_u32::<LittleEndian>(self.limit).unwrap();
        cursor.write_u64::<LittleEndian>(self.base).unwrap();
    }
}

/// Default code segment for real mode.
const CS_REAL_ATTRIB: u16 = 0x009b;
/// Default data segment for real mode.
const DS_REAL_ATTRIB: u16 = 0x0093;

/// VMSA builder for constructing the initial vCPU state.
#[derive(Debug)]
pub struct VmsaBuilder {
    vcpu_type: VcpuType,
}

impl VmsaBuilder {
    /// Create a new VMSA builder.
    pub fn new(vcpu_type: VcpuType) -> Self {
        Self { vcpu_type }
    }

    /// Build a VMSA for the given vCPU ID.
    ///
    /// The VMSA captures the initial CPU state at VM launch:
    /// - In real mode (16-bit) at reset vector
    /// - With SEV features enabled
    pub fn build(&self, vcpu_id: u32, guest_features: u64, reset_addr: Option<u64>) -> [u8; VMSA_SIZE] {
        let mut vmsa = [0u8; VMSA_SIZE];

        // Determine initial RIP based on reset address
        let rip = reset_addr.unwrap_or(0xFFFFFFF0);

        // Set segment registers
        // The initial state is based on x86 reset state
        self.write_segment_registers(&mut vmsa, rip);

        // Set control registers
        self.write_control_registers(&mut vmsa);

        // Set CPU signature in EAX (after CPUID) and family/model in EDX
        self.write_cpu_signature(&mut vmsa);

        // Set SEV features
        self.write_sev_features(&mut vmsa, guest_features, vcpu_id);

        vmsa
    }

    /// Write segment registers to VMSA.
    fn write_segment_registers(&self, vmsa: &mut [u8], rip: u64) {
        // ES at offset 0x000
        let es = SegmentRegister::new(0, DS_REAL_ATTRIB, 0xFFFF, 0);
        es.write_to(&mut vmsa[0x000..0x010]);

        // CS at offset 0x010 - points to reset vector
        // Base is set so that CS:IP = reset address
        let cs_base = rip & 0xFFFF0000;
        let cs = SegmentRegister::new(
            (cs_base >> 4) as u16,
            CS_REAL_ATTRIB,
            0xFFFF,
            cs_base,
        );
        cs.write_to(&mut vmsa[0x010..0x020]);

        // SS at offset 0x020
        let ss = SegmentRegister::new(0, DS_REAL_ATTRIB, 0xFFFF, 0);
        ss.write_to(&mut vmsa[0x020..0x030]);

        // DS at offset 0x030
        let ds = SegmentRegister::new(0, DS_REAL_ATTRIB, 0xFFFF, 0);
        ds.write_to(&mut vmsa[0x030..0x040]);

        // FS at offset 0x040
        let fs = SegmentRegister::new(0, DS_REAL_ATTRIB, 0xFFFF, 0);
        fs.write_to(&mut vmsa[0x040..0x050]);

        // GS at offset 0x050
        let gs = SegmentRegister::new(0, DS_REAL_ATTRIB, 0xFFFF, 0);
        gs.write_to(&mut vmsa[0x050..0x060]);

        // GDTR at offset 0x060 (limit:base format, no selector/attrib)
        // Limit (2 bytes) + Reserved (2 bytes) + Reserved (4 bytes) + Base (8 bytes)
        let mut cursor = Cursor::new(&mut vmsa[0x060..0x070]);
        cursor.write_u16::<LittleEndian>(0xFFFF).unwrap(); // Limit
        cursor.write_u16::<LittleEndian>(0).unwrap(); // Reserved
        cursor.write_u32::<LittleEndian>(0).unwrap(); // Reserved
        cursor.write_u64::<LittleEndian>(0).unwrap(); // Base

        // LDTR at offset 0x070
        let ldtr = SegmentRegister::new(0, 0x0082, 0xFFFF, 0);
        ldtr.write_to(&mut vmsa[0x070..0x080]);

        // IDTR at offset 0x080
        let mut cursor = Cursor::new(&mut vmsa[0x080..0x090]);
        cursor.write_u16::<LittleEndian>(0x3FF).unwrap(); // Limit
        cursor.write_u16::<LittleEndian>(0).unwrap(); // Reserved
        cursor.write_u32::<LittleEndian>(0).unwrap(); // Reserved
        cursor.write_u64::<LittleEndian>(0).unwrap(); // Base

        // TR at offset 0x090
        let tr = SegmentRegister::new(0, 0x008b, 0xFFFF, 0);
        tr.write_to(&mut vmsa[0x090..0x0A0]);

        // RIP at offset 0x178
        let mut cursor = Cursor::new(&mut vmsa[0x178..0x180]);
        cursor.write_u64::<LittleEndian>(rip & 0xFFFF).unwrap();
    }

    /// Write control registers to VMSA.
    fn write_control_registers(&self, vmsa: &mut [u8]) {
        // CR0 at offset 0x148 - PE=0 (real mode), ET=1
        let cr0: u64 = 0x0000000000000010; // ET bit set
        let mut cursor = Cursor::new(&mut vmsa[0x148..0x150]);
        cursor.write_u64::<LittleEndian>(cr0).unwrap();

        // CR3 at offset 0x150
        let mut cursor = Cursor::new(&mut vmsa[0x150..0x158]);
        cursor.write_u64::<LittleEndian>(0).unwrap();

        // CR4 at offset 0x158
        let mut cursor = Cursor::new(&mut vmsa[0x158..0x160]);
        cursor.write_u64::<LittleEndian>(0).unwrap();

        // EFER at offset 0x170 - SVME bit set for SEV
        let efer: u64 = 0x1000; // SVME
        let mut cursor = Cursor::new(&mut vmsa[0x170..0x178]);
        cursor.write_u64::<LittleEndian>(efer).unwrap();

        // DR6 at offset 0x160
        let dr6: u64 = 0xFFFF0FF0;
        let mut cursor = Cursor::new(&mut vmsa[0x160..0x168]);
        cursor.write_u64::<LittleEndian>(dr6).unwrap();

        // DR7 at offset 0x168
        let dr7: u64 = 0x0400;
        let mut cursor = Cursor::new(&mut vmsa[0x168..0x170]);
        cursor.write_u64::<LittleEndian>(dr7).unwrap();

        // RFLAGS at offset 0x1D0
        let rflags: u64 = 0x2; // Reserved bit 1 always set
        let mut cursor = Cursor::new(&mut vmsa[0x1D0..0x1D8]);
        cursor.write_u64::<LittleEndian>(rflags).unwrap();

        // RSP at offset 0x1D8
        let mut cursor = Cursor::new(&mut vmsa[0x1D8..0x1E0]);
        cursor.write_u64::<LittleEndian>(0).unwrap();

        // XCR0 at offset 0x2E0
        let xcr0: u64 = 0x1; // X87 state
        let mut cursor = Cursor::new(&mut vmsa[0x2E0..0x2E8]);
        cursor.write_u64::<LittleEndian>(xcr0).unwrap();

        // MXCSR at offset 0x2F0
        let mxcsr: u32 = 0x1F80;
        let mut cursor = Cursor::new(&mut vmsa[0x2F0..0x2F4]);
        cursor.write_u32::<LittleEndian>(mxcsr).unwrap();

        // x87 FPU control word at offset 0x2F4
        let fcw: u16 = 0x037F;
        let mut cursor = Cursor::new(&mut vmsa[0x2F4..0x2F6]);
        cursor.write_u16::<LittleEndian>(fcw).unwrap();

        // x87 FPU tag word at offset 0x2F6
        let ftw: u16 = 0xFFFF;
        let mut cursor = Cursor::new(&mut vmsa[0x2F6..0x2F8]);
        cursor.write_u16::<LittleEndian>(ftw).unwrap();
    }

    /// Write CPU signature to VMSA.
    fn write_cpu_signature(&self, vmsa: &mut [u8]) {
        // After reset, EDX contains CPU signature
        // EDX is at offset 0x1B8 in VMSA
        let edx = self.vcpu_type.edx_value();
        let mut cursor = Cursor::new(&mut vmsa[0x1B8..0x1BC]);
        cursor.write_u32::<LittleEndian>(edx).unwrap();
    }

    /// Write SEV features to VMSA.
    fn write_sev_features(&self, vmsa: &mut [u8], guest_features: u64, _vcpu_id: u32) {
        // SEV features at offset 0x3F0
        let mut cursor = Cursor::new(&mut vmsa[0x3F0..0x3F8]);
        cursor.write_u64::<LittleEndian>(guest_features).unwrap();

        // VMPL at offset 0x3E8 (set to 0 for VMPL0)
        let mut cursor = Cursor::new(&mut vmsa[0x3E8..0x3E9]);
        cursor.write_u8(0).unwrap();

        // Virtual TOM at offset 0x3F8 (not used, set to 0)
        let mut cursor = Cursor::new(&mut vmsa[0x3F8..0x400]);
        cursor.write_u64::<LittleEndian>(0).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vmsa_size() {
        let builder = VmsaBuilder::new(VcpuType::EpycV4);
        let vmsa = builder.build(0, 0x1, None);
        assert_eq!(vmsa.len(), VMSA_SIZE);
    }

    #[test]
    fn test_vmsa_cpu_signature() {
        let builder = VmsaBuilder::new(VcpuType::EpycV4);
        let vmsa = builder.build(0, 0x1, None);

        // Read EDX from offset 0x1B8
        let edx = u32::from_le_bytes([vmsa[0x1B8], vmsa[0x1B9], vmsa[0x1BA], vmsa[0x1BB]]);
        assert_eq!(edx, VcpuType::EpycV4.edx_value());
    }

    #[test]
    fn test_segment_register_write() {
        let seg = SegmentRegister::new(0x1234, 0x00AB, 0xFFFFFFFF, 0xDEADBEEF);
        let mut buf = [0u8; 16];
        seg.write_to(&mut buf);

        assert_eq!(&buf[0..2], &0x1234u16.to_le_bytes());
        assert_eq!(&buf[2..4], &0x00ABu16.to_le_bytes());
        assert_eq!(&buf[4..8], &0xFFFFFFFFu32.to_le_bytes());
        assert_eq!(&buf[8..16], &0xDEADBEEFu64.to_le_bytes());
    }
}
