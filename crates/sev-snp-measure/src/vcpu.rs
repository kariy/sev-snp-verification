//! vCPU type definitions and CPU signature handling.
//!
//! Different AMD EPYC processor generations have different CPU signatures
//! which affect the measurement calculation. The CPU signature is stored
//! in the EDX register of the VMSA.

use std::fmt;

/// vCPU types matching AMD EPYC processor families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VcpuType {
    /// Naples (Zen 1) - First generation EPYC.
    Epyc,
    /// Naples variant.
    EpycV1,
    /// Rome (Zen 2) - Second generation EPYC.
    EpycV2,
    /// Milan (Zen 3) - Third generation EPYC.
    EpycV3,
    /// Genoa (Zen 4) - Fourth generation EPYC.
    #[default]
    EpycV4,
    /// Alias for Milan.
    EpycMilan,
    /// Alias for Genoa.
    EpycGenoa,
}

impl VcpuType {
    /// Parse vCPU type from string.
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "epyc" => Some(Self::Epyc),
            "epyc-v1" | "epycv1" => Some(Self::EpycV1),
            "epyc-v2" | "epycv2" => Some(Self::EpycV2),
            "epyc-v3" | "epycv3" => Some(Self::EpycV3),
            "epyc-v4" | "epycv4" => Some(Self::EpycV4),
            "epyc-milan" | "epycmilan" | "milan" => Some(Self::EpycMilan),
            "epyc-genoa" | "epycgenoa" | "genoa" => Some(Self::EpycGenoa),
            _ => None,
        }
    }

    /// Get the CPU signature for this vCPU type.
    pub fn signature(&self) -> CpuSignature {
        match self {
            // Naples (Zen 1): Family 0x17, Model 0x01, Stepping 0x02
            Self::Epyc | Self::EpycV1 => CpuSignature::new(0x17, 0x01, 0x02),
            // Rome (Zen 2): Family 0x17, Model 0x31, Stepping 0x00
            Self::EpycV2 => CpuSignature::new(0x17, 0x31, 0x00),
            // Milan (Zen 3): Family 0x19, Model 0x01, Stepping 0x01
            Self::EpycV3 | Self::EpycMilan => CpuSignature::new(0x19, 0x01, 0x01),
            // Genoa (Zen 4): Family 0x19, Model 0xA0, Stepping 0x01
            Self::EpycV4 | Self::EpycGenoa => CpuSignature::new(0x19, 0xA0, 0x01),
        }
    }

    /// Get the EDX value containing the CPU signature.
    ///
    /// The EDX value format for CPUID instruction result:
    /// - Bits 0-3: Stepping
    /// - Bits 4-7: Base Model
    /// - Bits 8-11: Base Family
    /// - Bits 16-19: Extended Model
    /// - Bits 20-27: Extended Family
    pub fn edx_value(&self) -> u32 {
        self.signature().to_edx()
    }
}

impl fmt::Display for VcpuType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Epyc => write!(f, "EPYC"),
            Self::EpycV1 => write!(f, "EPYC-v1"),
            Self::EpycV2 => write!(f, "EPYC-v2"),
            Self::EpycV3 => write!(f, "EPYC-v3"),
            Self::EpycV4 => write!(f, "EPYC-v4"),
            Self::EpycMilan => write!(f, "EPYC-Milan"),
            Self::EpycGenoa => write!(f, "EPYC-Genoa"),
        }
    }
}

/// CPU signature containing family, model, and stepping information.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuSignature {
    /// CPU family (extended + base).
    pub family: u8,
    /// CPU model (extended + base).
    pub model: u8,
    /// CPU stepping.
    pub stepping: u8,
}

impl CpuSignature {
    /// Create a new CPU signature.
    pub const fn new(family: u8, model: u8, stepping: u8) -> Self {
        Self {
            family,
            model,
            stepping,
        }
    }

    /// Convert to EDX register value as returned by CPUID instruction.
    ///
    /// Format:
    /// - Bits 0-3: Stepping
    /// - Bits 4-7: Base Model (lower 4 bits of model)
    /// - Bits 8-11: Base Family (lower 4 bits of family, or 0xF if family >= 0xF)
    /// - Bits 12-15: Reserved (0)
    /// - Bits 16-19: Extended Model (upper 4 bits of model)
    /// - Bits 20-27: Extended Family (family - 0xF if family >= 0xF, else 0)
    pub fn to_edx(&self) -> u32 {
        let stepping = (self.stepping & 0xF) as u32;
        let base_model = ((self.model & 0xF) as u32) << 4;
        let extended_model = (((self.model >> 4) & 0xF) as u32) << 16;

        let (base_family, extended_family) = if self.family >= 0xF {
            (0xF_u32 << 8, ((self.family - 0xF) as u32) << 20)
        } else {
            ((self.family as u32) << 8, 0)
        };

        stepping | base_model | base_family | extended_model | extended_family
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_epyc_v4_signature() {
        let vcpu = VcpuType::EpycV4;
        let sig = vcpu.signature();
        assert_eq!(sig.family, 0x19);
        assert_eq!(sig.model, 0xA0);
        assert_eq!(sig.stepping, 0x01);
    }

    #[test]
    fn test_epyc_v4_edx() {
        let vcpu = VcpuType::EpycV4;
        // Family 0x19: base = 0xF, extended = 0x19 - 0xF = 0xA
        // Model 0xA0: base = 0x0, extended = 0xA
        // Stepping = 0x1
        // EDX = 0x1 | (0x0 << 4) | (0xF << 8) | (0xA << 16) | (0xA << 20)
        //     = 0x1 | 0x0 | 0xF00 | 0xA0000 | 0xA00000
        //     = 0xAA0F01
        assert_eq!(vcpu.edx_value(), 0x00AA0F01);
    }

    #[test]
    fn test_epyc_milan_signature() {
        let vcpu = VcpuType::EpycMilan;
        let sig = vcpu.signature();
        assert_eq!(sig.family, 0x19);
        assert_eq!(sig.model, 0x01);
        assert_eq!(sig.stepping, 0x01);
    }

    #[test]
    fn test_epyc_v2_signature() {
        let vcpu = VcpuType::EpycV2;
        let sig = vcpu.signature();
        assert_eq!(sig.family, 0x17);
        assert_eq!(sig.model, 0x31);
        assert_eq!(sig.stepping, 0x00);
    }
}
