//! Measure command - calculate expected launch measurement.

use crate::OutputFormat;
use anyhow::{Context, Result};
use clap::Args;
use sev_snp_measure::{MeasureConfig, VcpuType};
use std::path::PathBuf;

/// Arguments for the measure command.
#[derive(Args, Debug)]
pub struct MeasureArgs {
    /// Path to OVMF firmware file.
    #[arg(long, required = true)]
    pub ovmf: PathBuf,

    /// Path to kernel image (optional).
    #[arg(long)]
    pub kernel: Option<PathBuf>,

    /// Path to initrd image (optional).
    #[arg(long)]
    pub initrd: Option<PathBuf>,

    /// Kernel command line parameters (optional).
    #[arg(long)]
    pub cmdline: Option<String>,

    /// Number of vCPUs.
    #[arg(long, default_value = "1")]
    pub vcpus: u32,

    /// vCPU type (EPYC, EPYC-v1, EPYC-v2, EPYC-v3, EPYC-v4, EPYC-Milan, EPYC-Genoa).
    #[arg(long, default_value = "EPYC-v4")]
    pub vcpu_type: String,

    /// Guest kernel features (hex value, default 0x1 = SNPActive).
    #[arg(long, default_value = "0x1")]
    pub guest_features: String,
}

/// Run the measure command.
pub fn run(args: MeasureArgs, format: OutputFormat) -> Result<()> {
    // Parse vCPU type
    let vcpu_type = VcpuType::from_str(&args.vcpu_type)
        .context(format!("invalid vCPU type: {}", args.vcpu_type))?;

    // Parse guest features
    let guest_features = parse_hex_u64(&args.guest_features)
        .context(format!("invalid guest features: {}", args.guest_features))?;

    // Build configuration
    let config = MeasureConfig {
        ovmf_path: args.ovmf,
        kernel_path: args.kernel,
        initrd_path: args.initrd,
        cmdline: args.cmdline,
        vcpus: args.vcpus,
        vcpu_type,
        guest_features,
    };

    // Calculate measurement
    let measurement = sev_snp_measure::calculate_measurement(&config)
        .context("failed to calculate measurement")?;

    // Output result
    match format {
        OutputFormat::Hex => {
            println!("{}", measurement.to_hex());
        }
        OutputFormat::Json => {
            let output = serde_json::json!({
                "measurement": measurement.to_hex(),
                "measurement_prefixed": measurement.to_hex_prefixed(),
                "vcpu_type": vcpu_type.to_string(),
                "vcpus": args.vcpus,
                "guest_features": format!("0x{:x}", guest_features),
            });
            println!("{}", serde_json::to_string_pretty(&output)?);
        }
    }

    Ok(())
}

/// Parse a hex string to u64.
fn parse_hex_u64(s: &str) -> Result<u64> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(s, 16).context("invalid hex number")
}
