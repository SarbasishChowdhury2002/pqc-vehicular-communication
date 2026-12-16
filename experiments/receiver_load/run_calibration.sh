#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
root="$PWD"
: "${OPENSSL_PREFIX:?Set OPENSSL_PREFIX to your OpenSSL 3.5 installation prefix}"
lib="$OPENSSL_PREFIX/lib64"
[[ -f "$lib/libcrypto.so" ]] || lib="$OPENSSL_PREFIX/lib"
[[ -f "$lib/libcrypto.so" ]] || lib="$OPENSSL_PREFIX"
export LD_LIBRARY_PATH="$lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
[[ -f "$lib/libcrypto.so" && -f "$OPENSSL_PREFIX/include/openssl/evp.h" ]] || { echo "OpenSSL headers or shared library missing" >&2; exit 1; }
out="$root/experiments/receiver_load/results/calibration_$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$(dirname "$out")"
mkdir "$out"
src="$root/experiments/receiver_load/src"
for name in receiver_load verification_calibration; do
  gcc -O2 -g -Wall -Wextra -std=c11 -I"$OPENSSL_PREFIX/include" "$src/$name.c" -L"$lib" -Wl,-rpath,"$lib" -lcrypto -pthread -lm -o "$out/$name"
done
{
  date -Is
  git rev-parse HEAD
  git status --short
  uname -a
  lscpu
  lscpu -e=CPU,CORE,SOCKET,ONLINE
  gcc --version
  grep Cpus_allowed_list /proc/self/status
  for cpu in 8 10; do
    for f in topology/thread_siblings_list cpufreq/scaling_governor cpufreq/scaling_driver cpufreq/energy_performance_preference; do
      p="/sys/devices/system/cpu/cpu$cpu/$f"
      if [[ -r "$p" ]]; then printf '%s: ' "$p"; cat "$p"; fi
    done
  done
  sha256sum "$src/receiver_load.c" "$src/verification_calibration.c" "$out/receiver_load" "$out/verification_calibration"
  ldd "$out/receiver_load"
  ldd "$out/verification_calibration"
} > "$out/environment.txt"
# Refuse to proceed if producer and worker share a physical core.
if [[ -r /sys/devices/system/cpu/cpu8/topology/thread_siblings_list ]]; then
  a=$(cat /sys/devices/system/cpu/cpu8/topology/thread_siblings_list)
  b=$(cat /sys/devices/system/cpu/cpu10/topology/thread_siblings_list)
  [[ "$a" != "$b" ]] || { echo "CPU 8 and 10 share a physical core" >&2; exit 1; }
fi
for rep in 1 2 3; do
  "$out/verification_calibration" | tee "$out/standalone_rep$rep.log"
  for rate in 500 1500 4000 8000; do
    id="C3_${rate}_rep${rep}"
    "$out/receiver_load" --scenario C3 --rate "$rate" --duration 5 --warmup 2 --queue-capacity 1024 --cpu 8 --run-id "$id" --output "$out/$id.csv" | tee "$out/$id.log"
  done
done
echo "Calibration output: $out"
echo "Preserve environment.txt, logs and CSVs; do not commit compiled executables."
