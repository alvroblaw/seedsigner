#!/bin/sh
# Cross-build libpqbench for a SeedSigner and run the benchmark on it over SSH.
#
#   ./run_on_device.sh [user@host] [pq_bench.py args...]
#
# Defaults to root@seedsigner.local with "all --iters 3 --json results.json".
# Needs: a SeedSigner OS *development* image (SSH enabled; release images
# have no SSH and ship without tools/), docker with linux/arm/v6 support
# (native on most aarch64 hosts, or qemu-user-static binfmt on x86_64), and
# ssh/scp. Results are copied back to ./results-<host>.json.
#
# Pi Zero 2 W: set TARGET=pi02w (default pi0, ARMv6 + VFPv2 hard-float).
set -eu

HOST=${1:-root@seedsigner.local}
[ $# -gt 0 ] && shift
[ $# -eq 0 ] && set -- all --iters 3 --json results.json

TARGET=${TARGET:-pi0}
IMAGE=${IMAGE:-balenalib/raspberry-pi-debian:bookworm-build}
REMOTE_DIR=${REMOTE_DIR:-/mnt/data/pq_bench}
HERE=$(cd "$(dirname "$0")" && pwd)

echo ">> building build/$TARGET/libpqbench.so in $IMAGE"
docker run --rm --platform linux/arm/v6 -u "$(id -u):$(id -g)" -v "$HERE":/src -w /src "$IMAGE" \
    make -s TARGET="$TARGET"

echo ">> copying to $HOST:$REMOTE_DIR"
ssh "$HOST" "mkdir -p $REMOTE_DIR"
scp -q "$HERE/pqbench.py" "$HERE/pq_bench.py" "$HERE/build/$TARGET/libpqbench.so" "$HOST:$REMOTE_DIR/"

echo ">> stopping the SeedSigner app so it does not compete for the CPU"
ssh "$HOST" "seedsigner stop" || true

echo ">> running: pq_bench.py $*"
status=0
ssh "$HOST" "cd $REMOTE_DIR && python3 pq_bench.py $*" || status=$?

ssh "$HOST" "seedsigner start" || true
if ssh "$HOST" "test -f $REMOTE_DIR/results.json"; then
    out="results-$(echo "$HOST" | tr -c 'A-Za-z0-9.\n' '_').json"
    scp -q "$HOST:$REMOTE_DIR/results.json" "$out"
    echo ">> results saved to $out"
fi
exit $status
