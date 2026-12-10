#!/bin/sh
# Cross-build libpqbench for a SeedSigner and run the benchmark on it over SSH.
#
#   ./run_on_device.sh [options] [user@host] [pq_bench.py args...]
#
# Options (each may also be set through the environment variable shown):
#   -s, --seedsigner-dir DIR  local SeedSigner checkout to take tools/pq_bench from
#                             (SEEDSIGNER_DIR; default: the checkout holding this script)
#   -r, --remote-dir DIR      directory on the device to copy the benchmark into
#                             (REMOTE_DIR; default: /mnt/data/pq_bench)
#   -t, --target TARGET       pi0 (Pi Zero / Zero W, default) or pi02w (TARGET)
#   -n, --dry-run             print the commands instead of running them (DRY_RUN=1)
#   -h, --help                show this help
#
# The host defaults to root@seedsigner.local and the benchmark arguments to
# "all --iters 3 --json results.json". Put options before the host.
#
# Needs: a SeedSigner OS *development* image (SSH enabled; release images
# have no SSH and ship without tools/), docker with linux/arm/v6 support
# (native on most aarch64 hosts, or qemu binfmt on x86_64), and ssh/scp.
# Results are copied back to ./results-<host>.json.
set -eu

usage() {
    sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
    echo "run_on_device.sh: $*" >&2
    exit 2
}

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
SEEDSIGNER_DIR=${SEEDSIGNER_DIR:-$(cd "$SCRIPT_DIR/../.." && pwd)}
REMOTE_DIR=${REMOTE_DIR:-/mnt/data/pq_bench}
TARGET=${TARGET:-pi0}
DRY_RUN=${DRY_RUN:-0}
IMAGE=${IMAGE:-balenalib/raspberry-pi-debian:bookworm-build}

while [ $# -gt 0 ]; do
    case "$1" in
        -s|--seedsigner-dir) [ $# -ge 2 ] || die "$1 needs a directory"; SEEDSIGNER_DIR=$2; shift 2 ;;
        --seedsigner-dir=*) SEEDSIGNER_DIR=${1#*=}; shift ;;
        -r|--remote-dir) [ $# -ge 2 ] || die "$1 needs a directory"; REMOTE_DIR=$2; shift 2 ;;
        --remote-dir=*) REMOTE_DIR=${1#*=}; shift ;;
        -t|--target) [ $# -ge 2 ] || die "$1 needs pi0 or pi02w"; TARGET=$2; shift 2 ;;
        --target=*) TARGET=${1#*=}; shift ;;
        -n|--dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        --) shift; break ;;
        -*) die "unknown option: $1 (see --help)" ;;
        *) break ;;
    esac
done

HOST=${1:-root@seedsigner.local}
[ $# -gt 0 ] && shift
[ $# -eq 0 ] && set -- all --iters 3 --json results.json

case "$TARGET" in
    pi0|pi02w) ;;
    *) die "unsupported target '$TARGET' (use pi0 or pi02w)" ;;
esac
case "$REMOTE_DIR" in
    /*) ;;
    *) die "remote dir must be an absolute path: $REMOTE_DIR" ;;
esac
case "$REMOTE_DIR" in
    *[!A-Za-z0-9._/-]*) die "remote dir may only contain letters, digits, '.', '_', '-' and '/': $REMOTE_DIR" ;;
esac

BENCH_DIR="$SEEDSIGNER_DIR/tools/pq_bench"
[ -f "$BENCH_DIR/pq_bench.py" ] && [ -f "$BENCH_DIR/Makefile" ] ||
    die "no tools/pq_bench found in SeedSigner dir: $SEEDSIGNER_DIR"
BENCH_DIR=$(cd "$BENCH_DIR" && pwd)

run() {
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ $*"
    else
        "$@"
    fi
}

echo ">> seedsigner dir: $SEEDSIGNER_DIR"
echo ">> building build/$TARGET/libpqbench.so in $IMAGE"
run docker run --rm --platform linux/arm/v6 -u "$(id -u):$(id -g)" -v "$BENCH_DIR":/src -w /src "$IMAGE" \
    make -s TARGET="$TARGET"

echo ">> copying to $HOST:$REMOTE_DIR"
run ssh "$HOST" "mkdir -p $REMOTE_DIR"
run scp -q "$BENCH_DIR/pqbench.py" "$BENCH_DIR/pq_bench.py" "$BENCH_DIR/build/$TARGET/libpqbench.so" "$HOST:$REMOTE_DIR/"

echo ">> stopping the SeedSigner app so it does not compete for the CPU"
run ssh "$HOST" "seedsigner stop" || true

echo ">> running: pq_bench.py $*"
status=0
run ssh "$HOST" "cd $REMOTE_DIR && python3 pq_bench.py $*" || status=$?

run ssh "$HOST" "seedsigner start" || true
out="results-$(echo "$HOST" | tr -c 'A-Za-z0-9.\n' '_').json"
if [ "$DRY_RUN" = 1 ]; then
    run scp -q "$HOST:$REMOTE_DIR/results.json" "$out"
elif ssh "$HOST" "test -f $REMOTE_DIR/results.json"; then
    scp -q "$HOST:$REMOTE_DIR/results.json" "$out"
    echo ">> results saved to $out"
fi
exit $status
