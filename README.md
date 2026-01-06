# sev-snp-verification

A Rust CLI tool for calculating and verifying AMD SEV-SNP launch measurements.

## Overview

This tool enables third-party verifiers to:
1. **Pre-compute** expected SEV-SNP `MEASUREMENT` from VM components (OVMF, kernel, initrd, cmdline)
2. **Verify** that a running TEE instance matches the expected measurement

### Why Full VM Image Verification?

The `MEASUREMENT` field in an SNP attestation report is a hash of the **initial VM state at launch**, which includes:
- OVMF firmware
- Kernel image
- Initial ramdisk (initrd)
- Kernel command line parameters

**Critically, it does NOT include the application binary.** The measurement is taken at VM boot time, before the OS loads and runs any userspace applications. Without full image verification, a malicious operator could boot a legitimate VM image and then replace the application binary after boot.

## Installation

```bash
cargo install --path crates/sev-snp-verification
```

Or build from source:

```bash
git clone https://github.com/kariy/sev-snp-verification.git
cd sev-snp-verification
cargo build --release
```

## Usage

### Calculate Launch Measurement

Calculate the expected measurement from VM components:

```bash
sev-snp-verification measure \
  --ovmf OVMF.fd \
  --kernel vmlinuz \
  --initrd initrd.img \
  --cmdline "console=ttyS0 loglevel=7" \
  --vcpus 4 \
  --vcpu-type EPYC-v4
```

Output:
```
7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d
```

### Verify Attestation Report

Verify an attestation report against an expected measurement:

```bash
sev-snp-verification verify \
  --report report.bin \
  --expected-measurement 0x7a8b9c... \
  --fetch-certs
```

### Inspect Attestation Report

Inspect the contents of an attestation report:

```bash
sev-snp-verification inspect report.bin
```

### OVMF Hash Only

Calculate just the OVMF firmware hash (intermediate digest):

```bash
sev-snp-verification ovmf-hash --ovmf OVMF.fd
```

## Measurement Algorithm

The SEV-SNP launch measurement is calculated as:

```
MEASUREMENT = SHA384(firmware_blob || kernel_hashes_blob || vmsas_blob)
```

Where:
- **firmware_blob**: Content of OVMF.fd (excluding NVRAM region if present)
- **kernel_hashes_blob**: PaddedSevHashTable containing SHA-384 hashes of kernel, initrd, and cmdline
- **vmsas_blob**: Concatenation of all vCPU VMSAs (4096 bytes each)

### VMSA (Virtual Machine Save Area)

Each vCPU has a 4096-byte VMSA that captures the initial CPU state. The VMSA includes:
- Segment registers (CS, DS, ES, SS, FS, GS)
- Control registers (CR0, CR3, CR4)
- EFER, XCR0
- RIP (instruction pointer)
- SEV features

The CPU signature (family/model/stepping) stored in EDX affects the measurement, so the `--vcpu-type` flag must match the target platform.

## vCPU Types

| Type | Processor | Family | Model |
|------|-----------|--------|-------|
| `EPYC` | Naples (Zen 1) | 0x17 | 0x01 |
| `EPYC-v2` | Rome (Zen 2) | 0x17 | 0x31 |
| `EPYC-v3` / `EPYC-Milan` | Milan (Zen 3) | 0x19 | 0x01 |
| `EPYC-v4` / `EPYC-Genoa` | Genoa (Zen 4) | 0x19 | 0xA0 |

## GCP Confidential VMs

**Important:** GCP uses its own VMM, making direct measurement pre-computation incompatible with standard tools.

For GCP Confidential VMs, use the endorsement-based verification workflow:

1. Retrieve attestation report via `go-sev-guest` or Katana's `tee_generateQuote` RPC
2. Extract the 384-bit measurement from the report (offset 0x90)
3. Download endorsement from:
   ```
   gs://gce_tcb_integrity/ovmf_x64_csm/sevsnp/{MEASUREMENT}.binarypb
   ```
4. Verify the endorsement signature against Google's trusted authority

See [docs/gcp-differences.md](docs/gcp-differences.md) for details.

## Project Structure

```
sev-snp-verification/
├── crates/
│   ├── sev-snp-measure/      # Core measurement calculation library
│   ├── sev-snp-verify/       # Attestation verification library
│   └── sev-snp-verification/ # CLI binary
└── docs/
    ├── measurement-algorithm.md
    ├── gcp-differences.md
    └── integration.md
```

## Tooling Comparison

| Tool | Purpose | When Used |
|------|---------|-----------|
| `sev-snp-verification measure` | Calculate expected MEASUREMENT | Build/Release time |
| Automata `sev-snp` SDK | Generate attestation quotes | Runtime (in Katana) |
| `sev-snp-verification verify` | Parse/verify quotes | Verification time |

## References

- [sev-snp-measure (Python)](https://github.com/virtee/sev-snp-measure) - Reference implementation
- [go-sev-guest](https://github.com/google/go-sev-guest) - Google's SNP attestation library
- [VirTEE/sev](https://github.com/virtee/sev) - Rust SEV crate
- [AMD SEV-SNP ABI Spec](https://www.amd.com/system/files/TechDocs/56860.pdf)
- [GCP Confidential VM Attestation](https://cloud.google.com/confidential-computing/confidential-vm/docs/attestation)

## License

Apache-2.0
