#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
root="$PWD"
prefix="${OPENSSL_PREFIX:-$root/tools/openssl/openssl-3.5.9}"
lib="$prefix/lib64"
[[ -f "$lib/libcrypto.so" ]] || lib="$prefix/lib"
[[ -f "$lib/libcrypto.so" ]] || lib="$prefix"
[[ -f "$lib/libcrypto.so" ]] || exit 1
export LD_LIBRARY_PATH="$lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
for cpu in 8 10; do
  [[ "$(cat /sys/devices/system/cpu/cpu$cpu/cpufreq/scaling_governor)" == performance ]] || { echo "Performance governor required on CPU $cpu"; exit 1; }
done
out="$root/experiments/receiver_load/results/final_campaign_$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out"
src=experiments/receiver_load/src/receiver_load.c
bin="$out/receiver_load"
gcc -O2 -g -Wall -Wextra -Werror -std=c11 -I"$prefix/include" "$src" -L"$lib" -Wl,-rpath,"$lib" -lcrypto -pthread -lm -o "$bin"
{
 date -Is
 git rev-parse HEAD
 git status --short
 uname -a
 lscpu
 gcc --version
 sha256sum "$src" "$bin" "$lib/libcrypto.so"
 ldd "$bin"
 for cpu in 8 9 10 11; do
  grep -H . /sys/devices/system/cpu/cpu$cpu/cpufreq/{scaling_governor,energy_performance_preference,scaling_min_freq,scaling_max_freq}
 done
} > "$out/environment.txt"
python3 - <<'PY' > "$out/schedule.tsv"
import random
rng = random.Random(20261216)
for rep in range(1,6):
    jobs = [(s,r) for s in ("C1","C2","C3","C4") for r in (1500,4000,8000,10000,11000,12000)]
    rng.shuffle(jobs)
    for s,r in jobs:
        print(rep,s,r,sep="\t")
PY
while IFS=$'\t' read -r rep scenario rate; do
 id="${scenario}_${rate}_rep${rep}"
 "$bin" --scenario "$scenario" --rate "$rate" --duration 10 --warmup 3 --queue-capacity 1024 --cpu 8 --run-id "$id" --output "$out/$id.csv" | tee "$out/$id.log"
done < "$out/schedule.tsv"
echo "Campaign complete: $out"
