//! Inspect command - inspect attestation report contents.

use crate::OutputFormat;
use anyhow::{Context, Result};
use clap::Args;
use sev_snp_verify::AttestationReport;
use std::path::PathBuf;

/// Arguments for the inspect command.
#[derive(Args, Debug)]
pub struct InspectArgs {
    /// Path to attestation report file (binary or hex).
    #[arg(required = true)]
    pub file: PathBuf,
}

/// Run the inspect command.
pub fn run(args: InspectArgs, format: OutputFormat) -> Result<()> {
    // Read and parse report
    let data = std::fs::read(&args.file).context("failed to read report file")?;

    // Try to parse as binary first, then as hex
    let report = AttestationReport::from_bytes(&data)
        .or_else(|_| {
            let hex_str = String::from_utf8_lossy(&data);
            AttestationReport::from_hex(&hex_str)
        })
        .context("failed to parse attestation report")?;

    // Output result
    match format {
        OutputFormat::Hex => {
            println!("{}", report);
        }
        OutputFormat::Json => {
            let output = serde_json::json!({
                "version": report.version,
                "guest_svn": report.guest_svn,
                "policy": format!("0x{:016x}", report.policy),
                "family_id": hex::encode(&report.family_id),
                "image_id": hex::encode(&report.image_id),
                "vmpl": report.vmpl,
                "signature_algo": report.signature_algo,
                "platform_info": format!("0x{:016x}", report.platform_info),
                "author_key_en": report.author_key_en,
                "report_data": report.report_data_hex(),
                "measurement": report.measurement_hex(),
                "host_data": hex::encode(&report.host_data),
                "id_key_digest": hex::encode(&report.id_key_digest),
                "author_key_digest": hex::encode(&report.author_key_digest),
                "report_id": hex::encode(&report.report_id),
                "report_id_ma": hex::encode(&report.report_id_ma),
                "chip_id": report.chip_id_hex(),
                "current_version": {
                    "major": report.current_major,
                    "minor": report.current_minor,
                    "build": report.current_build,
                },
                "committed_version": {
                    "major": report.committed_major,
                    "minor": report.committed_minor,
                    "build": report.committed_build,
                },
                "tcb": {
                    "platform": {
                        "boot_loader": report.platform_version.boot_loader,
                        "tee": report.platform_version.tee,
                        "snp": report.platform_version.snp,
                        "microcode": report.platform_version.microcode,
                    },
                    "reported": {
                        "boot_loader": report.reported_tcb.boot_loader,
                        "tee": report.reported_tcb.tee,
                        "snp": report.reported_tcb.snp,
                        "microcode": report.reported_tcb.microcode,
                    },
                    "committed": {
                        "boot_loader": report.committed_tcb.boot_loader,
                        "tee": report.committed_tcb.tee,
                        "snp": report.committed_tcb.snp,
                        "microcode": report.committed_tcb.microcode,
                    },
                    "launch": {
                        "boot_loader": report.launch_tcb.boot_loader,
                        "tee": report.launch_tcb.tee,
                        "snp": report.launch_tcb.snp,
                        "microcode": report.launch_tcb.microcode,
                    },
                },
            });
            println!("{}", serde_json::to_string_pretty(&output)?);
        }
    }

    Ok(())
}
