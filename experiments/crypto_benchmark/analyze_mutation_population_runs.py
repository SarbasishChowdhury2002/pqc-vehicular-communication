import csv
import math
from collections import defaultdict, Counter
from statistics import mean, median, stdev

RUN_FILES = {
    1: "results/mldsa65_mutation_population_instrumented_run1.csv",
    2: "results/mldsa65_mutation_population_instrumented_run2.csv",
    3: "results/mldsa65_mutation_population_instrumented_run3.csv",
}

EXPECTED_PER_RUN = 1000
EXPECTED_OFFSETS = [0, 1, 827, 1654, 3307, 3308]
SLOW_THRESHOLD_NS = 10000

def percentile(values, p):
    ordered = sorted(values)
    index = max(0, math.ceil(p * len(ordered)) - 1)
    return ordered[index]

all_rows = []
by_offset = defaultdict(list)
by_run_offset = defaultdict(list)
status_counts = defaultdict(Counter)
slow_rows = []

for run_id, filename in RUN_FILES.items():
    counts = Counter()

    with open(filename, newline="") as f:
        reader = csv.DictReader(f)

        required = {
            "signature_id", "mutation_offset", "original_byte",
            "mutated_byte", "hint_status", "failing_polynomial",
            "coeff_index", "previous_position", "current_position",
            "positions_hex", "original_counts_hex",
            "mutated_counts_hex", "latency_ns"
        }

        if not required.issubset(reader.fieldnames or []):
            raise ValueError(f"Unexpected CSV columns in {filename}")

        for row in reader:
            offset = int(row["mutation_offset"])
            latency = float(row["latency_ns"])
            status = row["hint_status"]

            row["run"] = str(run_id)
            row["latency_ns"] = latency

            all_rows.append(row)
            by_offset[offset].append(latency)
            by_run_offset[(run_id, offset)].append(latency)

            status_counts[offset][status] += 1
            counts[offset] += 1

            if latency > SLOW_THRESHOLD_NS:
                slow_rows.append(row)

    for offset in EXPECTED_OFFSETS:
        if counts[offset] != EXPECTED_PER_RUN:
            raise ValueError(
                f"Run {run_id}, offset {offset}: "
                f"expected {EXPECTED_PER_RUN}, got {counts[offset]}"
            )

print("DATA VALIDATION")
print("Total rows:", len(all_rows))
print("Expected rows:", 18000)
print("Runs:", len(RUN_FILES))
print("All six offsets contain 1000 samples per run.")
print("All input files passed validation.")

# Pooled raw data, preserving every observation.
raw_fields = [
    "run", "signature_id", "mutation_offset", "original_byte",
    "mutated_byte", "hint_status", "failing_polynomial",
    "coeff_index", "previous_position", "current_position",
    "positions_hex", "original_counts_hex",
    "mutated_counts_hex", "latency_ns"
]

with open("results/mldsa65_mutation_population_pooled_raw.csv",
          "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=raw_fields)
    writer.writeheader()
    for row in all_rows:
        writer.writerow(row)

# Pooled statistics.
summary_fields = [
    "mutation_offset", "n", "mean_us", "median_us",
    "stddev_us", "p95_us", "p99_us", "min_us", "max_us"
]

with open("results/mldsa65_mutation_population_pooled_summary.csv",
          "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=summary_fields)
    writer.writeheader()

    print("\nPOOLED LATENCY STATISTICS")
    print(
        f"{'Offset':>8} {'N':>6} {'Mean us':>11} "
        f"{'Median us':>11} {'SD us':>11} "
        f"{'P95 us':>10} {'P99 us':>10} "
        f"{'Min us':>10} {'Max us':>10}"
    )

    for offset in EXPECTED_OFFSETS:
        values = by_offset[offset]
        us = [x / 1000 for x in values]

        result = {
            "mutation_offset": offset,
            "n": len(us),
            "mean_us": f"{mean(us):.4f}",
            "median_us": f"{median(us):.4f}",
            "stddev_us": f"{stdev(us):.4f}",
            "p95_us": f"{percentile(us, 0.95):.4f}",
            "p99_us": f"{percentile(us, 0.99):.4f}",
            "min_us": f"{min(us):.4f}",
            "max_us": f"{max(us):.4f}",
        }
        writer.writerow(result)

        print(
            f"{offset:>8} {len(us):>6} "
            f"{mean(us):>11.4f} {median(us):>11.4f} "
            f"{stdev(us):>11.4f} "
            f"{percentile(us, 0.95):>10.4f} "
            f"{percentile(us, 0.99):>10.4f} "
            f"{min(us):>10.4f} {max(us):>10.4f}"
        )

# Hint classification counts.
print("\nHINT-DECODING CLASSIFICATION COUNTS")
for offset in EXPECTED_OFFSETS:
    print(f"\nOffset {offset}:")
    for status, count in sorted(status_counts[offset].items()):
        print(f"  {status}: {count}")

# Expensive samples.
print(f"\nSLOW SAMPLES (> {SLOW_THRESHOLD_NS} ns)")
print("Total:", len(slow_rows))

slow_fields = raw_fields

with open("results/mldsa65_mutation_population_slow_cases.csv",
          "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=slow_fields)
    writer.writeheader()
    writer.writerows(slow_rows)

slow_by_offset = Counter(int(r["mutation_offset"]) for r in slow_rows)
for offset in EXPECTED_OFFSETS:
    print(f"  Offset {offset}: {slow_by_offset[offset]}")

# Print all slow final-count cases with their classifications.
print("\nSLOW FINAL-COUNT CASES")
for row in slow_rows:
    if int(row["mutation_offset"]) in (3307, 3308):
        print(
            f"Run={row['run']} Signature={row['signature_id']} "
            f"Offset={row['mutation_offset']} "
            f"Status={row['hint_status']} "
            f"Latency={row['latency_ns']:.2f} ns "
            f"OriginalCount={row['original_counts_hex']} "
            f"MutatedCount={row['mutated_counts_hex']}"
        )

# Run-level summary for reproducibility.
print("\nRUN-LEVEL MEANS (microseconds)")
for run_id in RUN_FILES:
    print(f"\nRun {run_id}:")
    for offset in EXPECTED_OFFSETS:
        values = [x / 1000 for x in by_run_offset[(run_id, offset)]]
        print(
            f"  Offset {offset}: "
            f"mean={mean(values):.4f}, "
            f"median={median(values):.4f}"
        )

print("\nOUTPUT FILES")
print("results/mldsa65_mutation_population_pooled_raw.csv")
print("results/mldsa65_mutation_population_pooled_summary.csv")
print("results/mldsa65_mutation_population_slow_cases.csv")
