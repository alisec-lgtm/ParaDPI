#!/usr/bin/env bash
# MPI benchmark: runs ParaDPI with 1, 2 and 4 MPI ranks (MPJ Express multicore device).
# Each configuration: 1 warm-up run (not counted) + RUNS measured runs, median reported,
# results compared with the sequential engine. Rows go to results/benchmark-mpi.csv.
# Usage: scripts/bench-mpi.sh [pcap] [rules] [threads-per-rank] [runs]
set -euo pipefail

cd "$(dirname "$0")/.."
MPJ_HOME="${MPJ_HOME:-$PWD/tools/mpj-v0_44}"
if [ ! -f "$MPJ_HOME/lib/starter.jar" ]; then
  echo "MPJ Express not found in $MPJ_HOME."
  echo "Download mpj-v0_44.zip from https://sourceforge.net/projects/mpjexpress/files/releases/"
  echo "unzip it into tools/, or export MPJ_HOME."
  exit 1
fi
export MPJ_HOME

PCAP="${1:-samples/demo.pcap}"
RULES="${2:-rules/default.rules}"
THREADS="${3:-2}"
RUNS="${4:-5}"
OUT=results/benchmark-mpi.csv

[ -f target/paradpi.jar ] || { echo "target/paradpi.jar not found. Build first: ./mvnw package"; exit 1; }
[ -f "$PCAP" ] || { echo "$PCAP not found. Create it first: java -jar target/paradpi.jar generate --out $PCAP"; exit 1; }

rm -f "$OUT"
for N in 1 2 4; do
  echo
  echo "===== $N MPI rank(s) ====="
  java -jar "$MPJ_HOME/lib/starter.jar" -np "$N" -dev multicore -cp target/paradpi.jar \
    com.paradpi.dist.MpiMain --pcap "$PCAP" --rules "$RULES" --threads "$THREADS" \
    --runs "$RUNS" --bench-csv "$OUT"
done
echo
echo "MPI benchmark finished. Results: $OUT"
cat "$OUT"
