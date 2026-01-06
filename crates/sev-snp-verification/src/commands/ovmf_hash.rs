//! OVMF hash command - calculate OVMF firmware hash only.

use crate::OutputFormat;
use anyhow::{Context, Result};
use clap::Args;
use sev_snp_measure::ovmf::calculate_ovmf_hash;
use std::path::PathBuf;

/// Arguments for the ovmf-hash command.
#[derive(Args, Debug)]
pub struct OvmfHashArgs {
    /// Path to OVMF firmware file.
    #[arg(long, required = true)]
    pub ovmf: PathBuf,
}

/// Run the ovmf-hash command.
pub fn run(args: OvmfHashArgs, format: OutputFormat) -> Result<()> {
    let hash = calculate_ovmf_hash(&args.ovmf).context("failed to calculate OVMF hash")?;

    match format {
        OutputFormat::Hex => {
            println!("{}", hex::encode(hash));
        }
        OutputFormat::Json => {
            let output = serde_json::json!({
                "ovmf_hash": hex::encode(hash),
                "ovmf_hash_prefixed": format!("0x{}", hex::encode(hash)),
                "file": args.ovmf.display().to_string(),
            });
            println!("{}", serde_json::to_string_pretty(&output)?);
        }
    }

    Ok(())
}
