//! CLI tool for AMD SEV-SNP measurement calculation and verification.

mod commands;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "sev-snp-verification")]
#[command(version, about = "AMD SEV-SNP measurement calculation and verification tool")]
#[command(propagate_version = true)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Output format (hex, json).
    #[arg(long, global = true, default_value = "hex")]
    format: OutputFormat,
}

#[derive(Debug, Clone, Copy, Default, clap::ValueEnum)]
enum OutputFormat {
    /// Output as hex string.
    #[default]
    Hex,
    /// Output as JSON.
    Json,
}

#[derive(Subcommand)]
enum Commands {
    /// Calculate expected launch measurement from VM components.
    Measure(commands::measure::MeasureArgs),

    /// Verify an attestation report against expected measurement.
    Verify(commands::verify::VerifyArgs),

    /// Inspect an attestation report.
    Inspect(commands::inspect::InspectArgs),

    /// Calculate OVMF firmware hash only.
    OvmfHash(commands::ovmf_hash::OvmfHashArgs),
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Measure(args) => commands::measure::run(args, cli.format),
        Commands::Verify(args) => commands::verify::run(args, cli.format),
        Commands::Inspect(args) => commands::inspect::run(args, cli.format),
        Commands::OvmfHash(args) => commands::ovmf_hash::run(args, cli.format),
    }
}
