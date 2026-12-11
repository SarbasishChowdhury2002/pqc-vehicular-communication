import csv
from collections import defaultdict
from statistics import mean, median, stdev

path = "results/mldsa65_mutation_population_pooled_raw.csv"

groups = defaultdict(list)

with open(path, newline="") as f:
    for row in csv.DictReader(f):
        offset = int(row["mutation_offset"])
        status = row["hint_status"]
        latency = float(row["latency_ns"]) / 1000

        groups[(offset, status)].append(latency)

print("LATENCY CONDITIONED ON HINT CLASSIFICATION")
print(
    f"{'Offset':>8} {'Classification':<32} "
    f"{'N':>6} {'Mean us':>10} {'Median us':>10} "
    f"{'SD us':>10} {'P95 us':>10} {'>10us':>8}"
)

for (offset, status), values in sorted(groups.items()):
    ordered = sorted(values)
    p95 = ordered[int(0.95 * len(ordered)) - 1]
    expensive = sum(x > 10 for x in values)

    print(
        f"{offset:>8} {status:<32} "
        f"{len(values):>6} "
        f"{mean(values):>10.3f} "
        f"{median(values):>10.3f} "
        f"{stdev(values) if len(values)>1 else 0:>10.3f} "
        f"{p95:>10.3f} "
        f"{expensive:>8}"
    )
