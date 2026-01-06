//! Verify command - verify attestation report against expected measurement.

use crate::OutputFormat;
use anyhow::{Context, Result};
use clap::Args;
use sev_snp_verify::AttestationReport;
use std::path::PathBuf;

/// Arguments for the verify command.
#[derive(Args, Debug)]
pub struct VerifyArgs {
    /// Path to attestation report file (binary or hex).
    #[arg(long)]
    pub report: Option<PathBuf>,

    /// Attestation report as hex string.
    #[arg(long, conflicts_with = "report")]
    pub report_hex: Option<String>,

    /// Expected measurement (hex string).
    #[arg(long)]
    pub expected_measurement: Option<String>,
}

/// Run the verify command.
pub fn run(args: VerifyArgs, format: OutputFormat) -> Result<()> {
    // Parse attestation report
    let report = if let Some(path) = &args.report {
        let data = std::fs::read(path).context("failed to read report file")?;
        // Try to parse as binary first, then as hex
        AttestationReport::from_bytes(&data)
            .or_else(|_| {
                let hex_str = String::from_utf8_lossy(&data);
                AttestationReport::from_hex(&hex_str)
            })
            .context("failed to parse attestation report")?
    } else if let Some(hex_str) = &args.report_hex {
        AttestationReport::from_hex(hex_str).context("failed to parse attestation report")?
    } else {
        anyhow::bail!("either --report or --report-hex must be provided");
    };

    // Verify measurement if expected value provided
    let measurement_match = if let Some(expected) = &args.expected_measurement {
        Some(
            report
                .verify_measurement_hex(expected)
                .context("failed to verify measurement")?,
        )
    } else {
        None
    };

    // Output result
    match format {
        OutputFormat::Hex => {
            println!("Measurement: {}", report.measurement_hex());
            if let Some(matches) = measurement_match {
                println!("Match: {}", if matches { "YES" } else { "NO" });
            }
        }
        OutputFormat::Json => {
            let output = serde_json::json!({
                "version": report.version,
                "guest_svn": report.guest_svn,
                "policy": format!("0x{:016x}", report.policy),
                "vmpl": report.vmpl,
                "measurement": report.measurement_hex(),
                "chip_id": report.chip_id_hex(),
                "report_data": report.report_data_hex(),
                "measurement_match": measurement_match,
                "current_version": format!("{}.{}.{}", report.current_major, report.current_minor, report.current_build),
            });
            println!("{}", serde_json::to_string_pretty(&output)?);
        }
    }

    // Return error if measurement doesn't match
    if let Some(false) = measurement_match {
        anyhow::bail!("measurement verification failed");
    }

    Ok(())
}
