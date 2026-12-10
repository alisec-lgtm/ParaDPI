#!/usr/bin/env bash
# Runs ParaDPI with MPJ Express.
#
# One machine (multicore device):
#   scripts/run-mpi.sh 4 samples/demo.pcap rules/default.rules 2
#
# Several machines / VMs (niodev device) - see README "Running on several VMs":
#   DEVICE=niodev MACHINES=machines scripts/run-mpi.sh 4 samples/demo.pcap rules/default.rules 2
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
export PATH="$MPJ_HOME/bin:$PATH"

NP="${1:-4}"
PCAP="${2:-samples/demo.pcap}"
RULES="${3:-rules/default.rules}"
THREADS="${4:-2}"
DEVICE="${DEVICE:-multicore}"

if [ ! -f target/paradpi.jar ]; then
  echo "target/paradpi.jar not found. Build first: ./mvnw package"
  exit 1
fi

if [ "$DEVICE" = "niodev" ]; then
  MACHINES="${MACHINES:-machines}"
  echo "Starting $NP MPI ranks on the hosts in '$MACHINES' (niodev) ..."
  mpjrun.sh -np "$NP" -dev niodev -machinesfile "$MACHINES" -cp "$PWD/target/paradpi.jar" \
    com.paradpi.dist.MpiMain --pcap "$PCAP" --rules "$RULES" --threads "$THREADS"
else
  echo "Starting $NP MPI ranks on this machine (multicore) ..."
  java -jar "$MPJ_HOME/lib/starter.jar" -np "$NP" -dev multicore -cp target/paradpi.jar \
    com.paradpi.dist.MpiMain --pcap "$PCAP" --rules "$RULES" --threads "$THREADS"
fi
