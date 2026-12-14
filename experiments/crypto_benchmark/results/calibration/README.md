# ML-DSA-65 Verification Calibration

Date: 2026-12-14

Platform:
- CPU: Intel Core i7-14700
- Operating system: Ubuntu Linux
- OpenSSL: 3.5.9
- CPU affinity: CPU 8

Benchmark configuration:
- Warm-up iterations: 500
- Measured iterations: 1000
- Message size: 256 bytes
- Signature size: 3309 bytes
- Timing source: CLOCK_MONOTONIC_RAW

## Results

| Operation | Mean (us) | P95 (us) | P99 (us) |
|---|---:|---:|---:|
| Original valid verification | 129.94 | 131.34 | 132.02 |
| Valid signature | 129.86 | 131.36 | 132.18 |
| Modified signature | 130.10 | 131.54 | 132.13 |
| Modified message | 130.12 | 131.48 | 132.18 |
| Random signature | 1.94 | 2.21 | 2.24 |

## Purpose

Preserve the calibrated cryptographic verification baseline
for comparison with the bounded receiver-load experiment.

## Outstanding investigation

The receiver-load experiment reports approximately 440-446 us
for expensive-invalid verification, compared with approximately
130 us in the standalone benchmark.

This discrepancy requires further controlled investigation.
