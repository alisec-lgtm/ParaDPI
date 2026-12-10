#!/usr/bin/env bash
# Distributed demo WITHOUT MPI: 1 master + N workers as separate processes, over TCP.
# Usage: scripts/demo-socket.sh [workers] [pcap]
set -euo pipefail
cd "$(dirname "$0")/.."
WORKERS="${1:-2}"
PCAP="${2:-samples/demo.pcap}"
[ -f target/paradpi.jar ] || { echo "Build first: ./mvnw package"; exit 1; }

java -jar target/paradpi.jar master --pcap "$PCAP" --rules rules/default.rules \
     --workers "$WORKERS" --port 5000 --threads 2 &
MASTER=$!
sleep 1
for i in $(seq 1 "$WORKERS"); do
  java -jar target/paradpi.jar worker --host 127.0.0.1 --port 5000 &
done
wait "$MASTER"
wait
