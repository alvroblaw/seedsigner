# Post-quantum signature benchmark (experimental)

> **DO NOT USE FOR FUNDS.** This is benchmark code. Keys come straight from a
> fixed seed, no state is kept for the stateful schemes, and nothing has
> side-channel hardening. It is not wired into the SeedSigner UI.
> SeedSigner OS release images remove `tools/`, so this never ships on a release device.

This directory reproduces [Blockstream's hardware-wallet benchmark of post-quantum
hash-based signatures][bs] on SeedSigner hardware. It uses the same reference C code
and the same five schemes as [Coldcard's port][cc] of that benchmark. For the
methodology and results, see [`docs/pq_signature_benchmarks.md`](../../docs/pq_signature_benchmarks.md).

| Scheme | Type | Signature | Parameters |
|---|---|---|---|
| SLH-DSA-SHA2-128s | stateless, FIPS 205 | 7,856 B | n=16, h=63, d=7, a=12, k=14, w=16 |
| SPHINCS+ 2^40 | stateless | 5,776 B | n=16, h=45, d=5, a=13, k=10, w=16 |
| SHRINCS-L | stateful (UXMSS, WOTS+C) | 1,092 B (+16 B per earlier sig) | w=4, L=64, swn=96 or 140 |
| SHRINCS-B | stateful (UXMSS, WOTS+C) | 324 B (+16 B per earlier sig) | w=256, L=16, swn=2040 |
| XMSS 2^10 | stateful | 696 B | OID 0x000000ff, SHA-256, n=16, w=16, h=10, WOTS+C |

## Layout

```
csrc/                  C core, built as libpqbench.so (no Python headers needed)
  shrincs/ slh_dsa/ xmss/   vendored reference code; see csrc/VENDORED.md
  compat/              trezor-crypto API shims (sha2.h, rand.h, byte_order.h)
  pq_hash.c            SHA-256 dispatcher: portable C or OpenSSL, plus block counter
  pqbench.c            SLH-DSA / SPHINCS+ 2^40 / XMSS entry points
  shrincs_{l,b}.c      SHRINCS-L and SHRINCS-B, each built as its own unit
pqbench.py             ctypes bindings
pq_bench.py            benchmark harness and CLI
run_on_device.sh       cross-build, copy to a SeedSigner over SSH, run, fetch results
```

The library is loaded with `ctypes`, so one `.so` works with any Python 3 on the
device. The only build dependency is a C compiler.

## SHA-256 backends

The Pi Zero's ARM1176 has no SHA-256 hardware, unlike Coldcard's STM32L4S5. All
three libraries send every SHA-256 block through one `sha2_256_compress()`,
and that function can be switched at runtime:

- `portable`: slhdsa-c's portable C, built with `-mcpu=arm1176jzf-s`.
- `openssl`: OpenSSL's `SHA256_Transform`, loaded from the system `libcrypto` with
  `dlopen()`. On 32-bit ARM that is OpenSSL's hand-scheduled `sha256-armv4`
  assembly. SeedSigner OS already ships `libcrypto` for Python's `ssl` module.

Both backends must produce bit-identical output (`pq_bench.py selftest` checks this).
The dispatcher also counts compressions. That count is a device-independent measure
of how much SHA-256 work each operation does.

## Build and run on a workstation

```sh
cd tools/pq_bench
make
python3 pq_bench.py selftest           # SHA-256 vectors, backend cross-check, 5 KATs
python3 pq_bench.py run --iters 3      # keygen / sign / verify, all schemes
python3 pq_bench.py swn140 --iters 100 # SHRINCS-L overgrinding, Blockstream's sample size
python3 pq_bench.py compare            # portable vs OpenSSL SHA-256
python3 pq_bench.py all --iters 10 --swn140-iters 100 --json results.json
```

`pytest tests/test_pq_bench.py` builds the library into a temporary directory and
checks every KAT, tamper rejection, state advance and both backends.

## Run on a SeedSigner

You need a **development** image of SeedSigner OS (`pi0-dev`, `pi02w-dev`). It enables
SSH as `root@seedsigner.local`. Then, from a machine with docker:

```sh
cd tools/pq_bench
./run_on_device.sh root@seedsigner.local all --iters 3 --swn140-iters 100 --json results.json
```

The script builds `build/pi0/libpqbench.so` inside a Raspbian (ARMv6, glibc, hard-float)
container, copies it with the two Python files to `/mnt/data/pq_bench`, and stops the
SeedSigner app during the run. It then copies `results.json` back.

Both locations are configurable. Put options before the host:

| Option | Environment | Default | Meaning |
|---|---|---|---|
| `-s`, `--seedsigner-dir DIR` | `SEEDSIGNER_DIR` | checkout holding the script | local SeedSigner checkout; its `tools/pq_bench` is built and copied |
| `-r`, `--remote-dir DIR` | `REMOTE_DIR` | `/mnt/data/pq_bench` | absolute directory on the device |
| `-t`, `--target TARGET` | `TARGET` | `pi0` | `pi0` (Pi Zero / Zero W) or `pi02w` (Pi Zero 2 W) |
| `-i`, `--image IMAGE` | `IMAGE` | `balenalib/raspberry-pi-debian:bullseye-build` | build container; Bullseye's glibc 2.31 keeps the library loadable on older Raspberry Pi OS |
| `-n`, `--dry-run` | `DRY_RUN=1` | off | print the commands instead of running them |

The script opens one shared SSH connection, so a password is asked for once (an SSH key
avoids even that). It pauses the app with `seedsigner stop` on SeedSigner OS, or with
`sudo -n systemctl stop seedsigner` on a Raspberry Pi OS install; if neither works it runs
the benchmark anyway.

```sh
./run_on_device.sh --seedsigner-dir ~/src/seedsigner --remote-dir /mnt/data/bench \
    root@10.55.0.1 all --iters 3 --json results.json
```

A Pi Zero running Raspberry Pi OS Lite works too, and is the same SoC as a SeedSigner.
Copy the directory over, then run `make TARGET=pi0` and `python3 pq_bench.py all` on the board.

On x86_64 hosts, docker needs `qemu-user-static` binfmt support for `linux/arm/v6`.
Most aarch64 hosts (Raspberry Pi 4/5, Ampere, Graviton) run 32-bit ARM natively.

## Reference KATs

Seed `bytes(range(32))`, message `b"abc"`. The values are in `pq_bench.KATS`.
They match Coldcard's `pq_bench.py` bit for bit (public key and SHA-256 of the signature).
Coldcard checked its values against x86-64 reference C and NIST FIPS 205.

[bs]: https://blog.blockstream.com/hardware-wallets-post-quantum-signatures/
[cc]: https://github.com/Coldcard/firmware/pull/882
