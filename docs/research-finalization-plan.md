# Research finalization plan

Target: submission-ready IEEE Access manuscript by 2026-12-20; acceptance is not guaranteed.

## Scope
Characterize ML-DSA-65 verification-cost heterogeneity and bounded receiver availability under controlled offered loads. Treat the receiver as a synthetic single-worker model, not a deployed V2X stack. Establish novelty against prior work before claiming it. Mitigation is optional and must not rely on an oracle for signature validity.

## Evidence audit (2026-12-15)
Uploaded snapshot: 26 capacity-sweep CSVs, 360,000 records, all COMPLETED, zero expected/actual verification mismatches. No recorded drops in these files. Mean verification latency across runs/classes: C1 valid 303–384 us; C2 random invalid 5.3–5.4 us; C3 expensive invalid 303–319 us; C4 mixed 131–152 us. Calibration README reports approximately 130 us for valid/modified signatures and 1.94 us for random signatures. CPU governor log says powersave. Cause of latency discrepancy is unresolved; do not infer causality from these observations.

## Gates
- Dec 16: audit source, timestamp and accounting invariants; controlled calibration with identical inputs, clock, affinity and build; record CPU topology, frequency policy, OpenSSL version and binary/source hashes. Preserve original data.
- Dec 17: run replicated capacity sweeps around measured service capacity, include overload and mixed workloads, log actual arrival rates, drain separately, check per-class completion and drop rates. Analyze run-level variability, queue wait and end-to-end latency; compare analytical service-demand model against observations.
- Dec 18: freeze validated code/data and generate figures, tables and reproducibility instructions. Review related work and narrow claims to evidence.
- Dec 19: draft complete manuscript and verify citations, limitations and experimental provenance.
- Dec 20: final technical review, supervisor approval and submission preparation.

## Integrity
No invented data, no claims of real-world radio/network performance from synthetic workloads, no unsupported novelty or security claims. Do not pool per-message observations as independent experimental replicates. Keep original main unchanged until reviewed. Hardware measurements require the original workstation.
