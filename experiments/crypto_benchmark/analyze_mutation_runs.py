import csv
import math
import statistics
from collections import defaultdict
from pathlib import Path

RUN_FILES = [
    ("run1", Path("results/mldsa65_mutation_run1.csv")),
    ("run2", Path("results/mldsa65_mutation_run2.csv")),
    ("run3", Path("results/mldsa65_mutation_run3.csv")),
]

EXPECTED_SAMPLES = 1000

def percentile(values, p):
    """Linear interpolation percentile."""
    ordered = sorted(values)
    position = (len(ordered) - 1) * p
    lower = math.floor(position)
    upper = math.ceil(position)

    if lower == upper:
        return ordered[lower]

    fraction = position - lower
    return ordered[lower] + fraction * (
        ordered[upper] - ordered[lower]
    )

pooled = defaultdict(list)
per_run = defaultdict(list)
operation_sets = []

pooled_raw_path = Path(
    "results/mldsa65_mutation_pooled_raw.csv"
)

with pooled_raw_path.open("w", newline="") as raw_file:
    writer = csv.writer(raw_file)
    writer.writerow(["operation", "run", "iteration", "latency_ns"])

    for run_name, file_path in RUN_FILES:
        counts = defaultdict(int)
        current_operations = set()

        with file_path.open(newline="") as f:
            reader = csv.DictReader(f)

            required = {"operation", "iteration", "latency_ns"}
            if not required.issubset(reader.fieldnames or []):
                raise ValueError(f"Invalid CSV header: {file_path}")

            for row in reader:
                operation = row["operation"]
                iteration = int(row["iteration"])
                latency = float(row["latency_ns"])

                if latency <= 0:
                    raise ValueError(
                        f"Non-positive latency in {file_path}"
                    )

                pooled[operation].append(latency)
                per_run[(operation, run_name)].append(latency)
                counts[operation] += 1
                current_operations.add(operation)

                writer.writerow([
                    operation, run_name, iteration, latency
                ])

        if not counts:
            raise ValueError(f"No measurements found in {file_path}")

        incorrect = {
            op: count for op, count in counts.items()
            if count != EXPECTED_SAMPLES
        }

        if incorrect:
            raise ValueError(
                f"Unexpected sample counts in {file_path}: {incorrect}"
            )

        operation_sets.append(current_operations)
        print(
            f"{run_name}: {len(current_operations)} operations, "
            f"{sum(counts.values())} measurements — PASS"
        )

if not all(s == operation_sets[0] for s in operation_sets):
    raise ValueError("Operation names differ between runs")

summary_path = Path(
    "results/mldsa65_mutation_pooled_summary.csv"
)

fields = [
    "operation", "n", "mean_us", "median_us", "stddev_us",
    "p95_us", "p99_us", "min_us", "max_us"
]

with summary_path.open("w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=fields)
    writer.writeheader()

    for operation in sorted(pooled):
        values_us = [x / 1000.0 for x in pooled[operation]]

        writer.writerow({
            "operation": operation,
            "n": len(values_us),
            "mean_us": f"{statistics.mean(values_us):.4f}",
            "median_us": f"{statistics.median(values_us):.4f}",
            "stddev_us": f"{statistics.stdev(values_us):.4f}",
            "p95_us": f"{percentile(values_us, 0.95):.4f}",
            "p99_us": f"{percentile(values_us, 0.99):.4f}",
            "min_us": f"{min(values_us):.4f}",
            "max_us": f"{max(values_us):.4f}",
        })

run_summary_path = Path(
    "results/mldsa65_mutation_run_level_summary.csv"
)

run_fields = [
    "operation", "run", "n", "mean_us", "median_us",
    "stddev_us", "p95_us", "p99_us"
]

with run_summary_path.open("w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=run_fields)
    writer.writeheader()

    for operation in sorted(pooled):
        for run_name, _ in RUN_FILES:
            values_us = [
                x / 1000.0
                for x in per_run[(operation, run_name)]
            ]

            writer.writerow({
                "operation": operation,
                "run": run_name,
                "n": len(values_us),
                "mean_us": f"{statistics.mean(values_us):.4f}",
                "median_us": f"{statistics.median(values_us):.4f}",
                "stddev_us": f"{statistics.stdev(values_us):.4f}",
                "p95_us": f"{percentile(values_us, 0.95):.4f}",
                "p99_us": f"{percentile(values_us, 0.99):.4f}",
            })

print("\nPOOLING VALIDATION: PASSED")
print(f"Operations: {len(pooled)}")
print(f"Total pooled measurements: {sum(map(len, pooled.values()))}")
print(f"Pooled raw data: {pooled_raw_path}")
print(f"Pooled summary: {summary_path}")
print(f"Run-level summary: {run_summary_path}")
print("\nPercentile method: linear interpolation")
print("Standard deviation: sample standard deviation")
print("Outliers: retained; no samples removed")
