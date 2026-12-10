# Post-quantum signature benchmarks on SeedSigner

*Experimental work. None of this is part of a SeedSigner release, and nothing here
proposes a post-quantum scheme for Bitcoin.*

In August 2026 Blockstream [benchmarked post-quantum hash-based signatures on hardware
wallets][bs]. They measured Jade Plus, Trezor Safe 3/5/7, BitBox02 Nova and Ledger Nano
gen5/S+. The conclusion: today's devices can produce SLH-DSA, SPHINCS+ and SHRINCS
signatures, though on 70–240 MHz microcontrollers some take minutes.

This document asks the same question for SeedSigner. SeedSigner is a different kind of
device: a Raspberry Pi Zero (Broadcom BCM2835, one ARM1176JZF-S core at 1 GHz, 512 MB RAM)
running Linux and Python. It has no SHA-256 hardware. It does have a clock several times
faster than a typical wallet microcontroller, plenty of RAM, and a system OpenSSL with
hand-written ARM assembly for SHA-256.

The benchmark lives in [`tools/pq_bench`](../tools/pq_bench/README.md). It uses the same
reference C code and schemes as Blockstream's benchmark, and its keys and signatures match
published reference test vectors bit for bit.

> **Status of the numbers below: preliminary.** The first real-hardware figures come from a
> **Raspberry Pi 3 Model B**, one of the boards SeedSigner supports, because it was the board
> at hand. It ran Raspberry Pi OS, not SeedSigner OS, and the Pi Zero build of the library.
> Every board SeedSigner supports will be tested as the hardware becomes available; see
> [Hardware test plan](#hardware-test-plan). What is here:
> 1. **Exact SHA-256 work per operation**, counted by the library. It does not depend on the
>    device.
> 2. **Measured timings on a Raspberry Pi 3 Model B** (preliminary; see
>    [below](#measured-raspberry-pi-3-model-b-preliminary)).
> 3. A **Pi Zero projection** built from (1), OpenSSL's published cycle count for its ARM
>    SHA-256 code, and the non-hash overhead measured on a Neoverse-N1 server core running
>    the Pi Zero build in 32-bit mode. It is an estimate and is labelled as one.
>
> To add a board, run `tools/pq_bench/run_on_device.sh` against it. It takes under
> 10 minutes with `--swn140-iters 0`, and about an hour with Blockstream's 100-signature
> swn=140 sample. Then paste the output of `pq_bench.py table`.

## Signature generation

Cold mode: every signature recomputes everything from the seed, with no cached trees.
Blockstream measured the same way. Figures for other devices are published data from
[Blockstream][bs] and, for COLDCARD, [Coinkite][ccblog].

| Scheme | Size | **SeedSigner (Pi Zero), projected** | **SeedSigner (Pi 3 Model B), measured, preliminary** | COLDCARD | Jade Plus | Trezor Safe 3/5/7 | BitBox02 Nova | Ledger Nano gen5/S+ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SLH-DSA-SHA2-128s | 7,856 B | **~5.1 s** | **5.39 s** | 5.41 s | 52.85 s | 65.31 s | 100.1 s | 120.12 s |
| SPHINCS+ 2^40 | 5,776 B | **~4.0 s** | **4.21 s** | 4.55 s | 43.28 s | 53.45 s | 78.4 s | 94.98 s |
| SHRINCS-L, swn=96 | 1,092 B | **~0.13 s** | **0.145 s** | 0.12 s | 3.31 s | 3.01 s | 5.5 s | 8.04 s |
| SHRINCS-L, swn=140 | 1,092 B | **~30 s** | *not run yet* | 11.32 s | 225.63 s | 264.74 s | 334.6 s | 572.78 s |
| SHRINCS-B | 324 B | **~1.4 s** | **1.61 s** | 0.96 s | 21.75 s | 25.82 s | 30.9 s | 41.83 s |
| XMSS 2^10 | 696 B | **~4.5 s** | **4.96 s** | 1.82 s | 57.8 s | 75.63 s | 79.6 s | 118.2 s |

SHRINCS-L with swn=140 overgrinds: the signer searches for a WOTS+C digest whose digit sum
is exactly 140. The search length depends on the message. Over the 100 fixed samples, single
signatures took from 0.06 s to 13.5 s on the Neoverse-N1 test machine. The 100 signatures took
**674,680,356 grinding trials** in total. The seeds and messages fix this workload, so any
device running the same samples does the same work. On the Neoverse-N1 the Pi Zero build ran
1.88 M trials/s.

## Key generation

| Scheme | **SeedSigner (Pi Zero), projected** | **SeedSigner (Pi 3 Model B), measured, preliminary** | COLDCARD | Jade Plus | Trezor Safe 3 | BitBox02 Nova | Ledger Nano gen5/S+ |
|---|---:|---:|---:|---:|---:|---:|---:|
| SLH-DSA-SHA2-128s | **~0.67 s** | **0.688 s** | 0.63 s | 7.06 s | 8.64 s | 12.7 s | 15.82 s |
| SPHINCS+ 2^40 | **~0.66 s** | **0.688 s** | 0.64 s | 7.06 s | 8.64 s | 12.7 s | 15.82 s |
| SHRINCS-L | **~0.13 s** | **0.144 s** | 0.12 s | 1.81 s | 2.35 s | 3.3 s | 6.1 s |
| SHRINCS-B | **~1.4 s** | **1.58 s** | 0.97 s | 18.87 s | 22.8 s | 28.8 s | 40.18 s |
| XMSS 2^10 | **~4.5 s** | **4.98 s** | 1.81 s | 57.78 s | 75.64 s | 79.5 s | 117.85 s |

Blockstream gives no SPHINCS+ 2^40 keygen figures; those cells repeat the SLH-DSA row, as
SPHINCS+ keygen does the same work. SHRINCS keygen covers the stateful (UXMSS) half only, as
in Blockstream's benchmark.

## Measured: Raspberry Pi 3 Model B (preliminary)

The first run on real hardware, on 2026-12-10, used the board at hand:

| | |
|---|---|
| Board | Raspberry Pi 3 Model B Rev 1.2 (BCM2837, 4× Cortex-A53, rated 1.2 GHz; one core used) |
| OS | Raspberry Pi OS, 32-bit kernel 5.10.103-v7+, glibc 2.28, Python 3.10.10 |
| Library | Pi Zero build (ARMv6, hard-float), built in the Bullseye image |
| CPU governor | `ondemand` |
| Correctness | SHA-256 self-test and all 5 reference KATs passed on the board |

Three cold iterations per operation, OpenSSL SHA-256 backend:

| Scheme | KeyGen | SigGen | Verify | SHA-256 blocks per signature |
|---|---:|---:|---:|---:|
| SHRINCS-L (swn=96) | 144.1 ms | 144.7 ms | 0.6 ms | 52,189 |
| SHRINCS-B | 1.58 s | 1.61 s | 5.8 ms | 581,566 |
| SPHINCS+ 2^40 | 688.0 ms | 4.21 s | 4.0 ms | 1,707,234 |
| SLH-DSA-SHA2-128s | 688.0 ms | 5.39 s | 5.8 ms | 2,218,170 |
| XMSS 2^10 | 4.98 s | 4.96 s | 2.8 ms | 1,671,980 |

Iterations varied by under 0.5%. Raw SHA-256 ran at **2.27 µs per block with OpenSSL** and
3.10 µs with the portable C code, so OpenSSL signs about **1.3× faster**:

| Signing, one cold run | Portable C | OpenSSL | Speed-up |
|---|---:|---:|---:|
| SHRINCS-L (swn=96) | 186.2 ms | 144.0 ms | 1.29× |
| SHRINCS-B | 2.07 s | 1.58 s | 1.31× |
| SPHINCS+ 2^40 | 5.51 s | 4.21 s | 1.31× |
| SLH-DSA-SHA2-128s | 7.05 s | 5.39 s | 1.31× |
| XMSS 2^10 | 6.38 s | 4.99 s | 1.28× |

What to read into it, and what not:

- **The cost model holds.** Signing time divided by blocks × 2.27 µs gives 1.07 for SLH-DSA
  and 1.09 for SPHINCS+, close to the 1.02–1.03 measured on the Neoverse-N1.
- **The Pi 3 was slower than expected.** At 2.27 µs a block on a core rated 1.2 GHz,
  SHA-256 took about 2,700 cycles per block, more than OpenSSL's ARM code needs on an
  in-order core. The run did not record the actual clock. The `ondemand` governor or
  under-voltage throttling may have held the core below 1.2 GHz. The next runs will record
  `vcgencmd measure_clock arm` and `vcgencmd get_throttled`.
- **It is not a Pi Zero result.** A Cortex-A53 should be faster per clock than the Pi Zero's
  ARM1176, so the Pi Zero projections above stay estimates until a Pi Zero is measured.
- **swn=140 was not run.** The default `all` run skips the 100-signature grinding sample;
  `--swn140-iters 100` adds it.

The raw results are in
[`tools/pq_bench/results/rpi3b-raspios-armv7l.json`](../tools/pq_bench/results/rpi3b-raspios-armv7l.json).

## Hardware test plan

The plan is to test every board SeedSigner supports or is being ported to, as the hardware
becomes available. The Raspberry Pi boards are the ones SeedSigner OS builds images for:

| Board | SeedSigner OS image | Library target | Status |
|---|---|---|---|
| Raspberry Pi Zero | `pi0` | `pi0` | planned |
| Raspberry Pi Zero W | `pi0` | `pi0` | planned |
| Raspberry Pi Zero 2 W | `pi02w` | `pi02w` | planned |
| Raspberry Pi 3 Model B | `pi02w` | `pi0`, `pi02w` | **preliminary run done** (Raspberry Pi OS, `pi0` build) |
| Raspberry Pi 2 Model B | `pi2` | `pi0` | planned |
| Raspberry Pi 4 Model B | `pi4` | `pi0` | planned |

The microcontrollers are the targets of SeedSigner's MicroPython port: the ESP32-P4 is its
initial target, and the ESP32-S3 and RP2350 are candidates for a stripped-down, low-cost
SeedSigner, as described in [kdmukai-bot's benchmark][kd]:

| Chip | Core | Status |
|---|---|---|
| ESP32-P4 | dual-core RISC-V, 400 MHz | planned; needs a firmware port |
| ESP32-S3 | dual-core Xtensa LX7, 240 MHz | planned; needs a firmware port |
| RP2350 | dual-core Cortex-M33 (or Hazard3 RISC-V), 150 MHz | planned; needs a firmware port |

These chips run no Linux, so `run_on_device.sh` and the Python `ctypes` harness cannot run on
them. The vendored C code and the reference KATs carry over unchanged. Each chip needs a
small firmware harness that runs the same workload: the same seeds, messages and cold mode,
with the KATs checked on the device before any timing counts. On these chips the SHA-256
backend matters most: all three chips have a SHA-256 hardware accelerator, so each will be
measured with software and with hardware SHA-256.

For each Raspberry Pi board, the final run will:

- use a SeedSigner OS development image, so that the kernel, glibc and OpenSSL are the ones
  SeedSigner ships;
- run both the `pi0` build and, where the board allows it, the `pi02w` build (Cortex-A53
  tuning);
- include the 100-signature swn=140 sample (`--swn140-iters 100`);
- record the actual CPU clock and throttling state.

For reference, [an independent benchmark by kdmukai-bot][kd] measured SLH-DSA-SHA2-128s
signing at 5.03 s on a Pi Zero and 2.48 s on a Pi Zero 2 W, with its own implementation.
The Pi Zero figure is close to the projection above.

## Where the time goes

Every scheme here is a hash-based signature, and almost all of the cost is SHA-256
compression (one 64-byte block at a time). The library sends every block through one
dispatcher function and counts them. That gives exact, device-independent work figures:

| Operation | SHA-256 blocks | Measured ÷ (blocks × time per block)¹ |
|---|---:|---:|
| SLH-DSA-SHA2-128s sign | 2,218,201 | 1.02 |
| SPHINCS+ 2^40 sign | 1,707,215 | 1.03 |
| SLH-DSA / SPHINCS+ keygen | 292,352 | 1.02 |
| XMSS 2^10 keygen / sign | 1,671,164 / 1,672,013 | 1.20 |
| SHRINCS-B keygen / sign | 582,627 / 581,216 | 1.10 |
| SHRINCS-L swn=96 keygen / sign | 52,251 / 52,175 | 1.11 |
| SHRINCS-L swn=140 sign (average) | 6,798,986 | 1.95 |
| Verify (any scheme) | 121 – 2,197 | under 1 ms |

¹ Pi Zero build on the Neoverse-N1 in AArch32 mode, OpenSSL backend. 1.00 would mean pure
hashing; anything above is overhead outside the compression function.

The SPHINCS family is pure hashing. The stateful schemes add 10–20% overhead from address
handling and tree bookkeeping. The swn=140 grinding loop nearly doubles the cost: each trial
copies a 144-byte hash context, expands the digest into base-4 digits and sums them, all for
one compression.

So on any device, signing time ≈ blocks × time per block × that overhead factor. The
projected Pi Zero column uses:

- **Time per block: about 2.25 µs.** OpenSSL's `sha256-armv4` module documents about 2,250
  cycles per 64-byte block on a single-issue ARM core (Xscale PXA250). The ARM1176 in the
  Pi Zero is also single-issue. At 1 GHz that is about 2.25 µs. This is the weakest
  assumption here. An 8-stage ARM1176 pipeline could be faster or slower by tens of
  percent, and `pq_bench.py hash` measures the real figure in seconds.
- **Overhead factors** as measured above. An in-order core may show *more* overhead than
  the out-of-order Neoverse-N1, so the swn=140 projection in particular could be low.

The projection says a 1 GHz ARM1176 running good software SHA-256 signs every scheme in
seconds, roughly **10× faster than the 70–240 MHz microcontrollers** in Blockstream's table.
That claim needs the measured column.

## What shapes SeedSigner's speed

SeedSigner has no SHA-256 hardware, so its speed rests on three things:

1. **A much faster general-purpose core.** 1 GHz, against 70–240 MHz for the devices in
   Blockstream's table.
2. **OpenSSL's ARM assembly for SHA-256.** SeedSigner OS already ships `libcrypto` for
   Python's `ssl` module, and the library loads `SHA256_Transform` from it at runtime. The
   portable C path stays as a fallback and as a cross-check. On the Neoverse-N1 in 32-bit
   mode, the OpenSSL path was only 7% faster than gcc's code (0.270 against 0.290 µs per
   block). OpenSSL's notes claim about 2× over older gcc on single-issue cores, so the real
   Pi Zero figure is an open question that `pq_bench.py compare` answers on the device.
3. **Plenty of RAM** (512 MB). No scheme comes close to needing special memory handling,
   unlike microcontrollers with a few kilobytes of stack.

Why swn=140 is the slow case: the grinding loop is general C built on a generic SHA-256
context, so each trial pays for a context copy and a digit expansion as well as one
compression. A specialised loop (precomputed padding, no context copy, digit sum on the output words) is the obvious
next optimisation for SeedSigner. It would change no outputs.

## Checking the results

Speed is meaningless if the signatures are wrong. `pq_bench.py selftest` and
`tests/test_pq_bench.py` check, on every build:

- **Reference vectors that match bit for bit.** For seed `00 01 … 1f` and message `"abc"`,
  all five schemes reproduce the published public keys and signature hashes for this
  reference code, which were derived from x86-64 reference C.
- **An independent FIPS 205 check.** The SLH-DSA-SHA2-128s signature is byte-identical to
  the one from [`slh-dsa`][pyslh] 0.2.5, an unrelated pure-Python FIPS 205 implementation,
  and that library verifies ours.
- **Agreement between backends.** Portable C and OpenSSL SHA-256 agree on every input length
  from 0 to 200 bytes, and produce identical KATs.
- **Tamper and format rejection.** A one-bit flip in any signature fails verification, as do
  SHRINCS signatures truncated or padded by 1 to 17 bytes, and a wrong swn.
- **Stateful behaviour.** SHRINCS q advances and the next signature is 16 bytes longer.
  XMSS advances its leaf index and the next signature differs and verifies.
- **The ARMv6 binary itself.** The Pi Zero build (`Tag_CPU_arch: v6KZ`, VFPv2, hard-float,
  glibc ≥ 2.25 when built in the default Bullseye image) passes the full KAT suite on real silicon in AArch32 mode, not under an
  emulator. All 100 swn=140 signatures from each run were verified.

## Conclusions

- **SeedSigner can sign every scheme Blockstream benchmarked, cold, in a few seconds.** A
  preliminary run on a Raspberry Pi 3 Model B measured 0.14–5.4 s for every scheme; the
  Pi Zero projections are in the same range. The exception is overgrinding SHRINCS-L to
  swn=140, projected at about 30 s on average. On a stateless signer used a few times a year that is a non-issue.
- **The constraint is software, not silicon.** SeedSigner's CPU cost is essentially SHA-256
  speed. That makes it easy to predict, and easy to improve with a dedicated grinding loop
  or WOTS chain function.
- **What this does not cover**, as in Blockstream's post: choosing a
  post-quantum scheme for Bitcoin, any consensus change, and state management for the
  stateful schemes (XMSS, SHRINCS). State management matters even more on SeedSigner, a
  stateless device that by design forgets everything at power-off. A stateful hash-based key
  on SeedSigner would need its state kept outside the device (on the SD card or in the
  coordinator), with all the reuse risks that brings. SHRINCS's stateless fallback, the
  SPHINCS+-like half not measured here, is the natural fit for a stateless signer.

## Reproducing

```sh
cd tools/pq_bench
make && python3 pq_bench.py selftest
python3 pq_bench.py all --iters 10 --swn140-iters 100 --json results.json
python3 pq_bench.py table --json results.json

# on a SeedSigner OS dev image (SSH as root@seedsigner.local):
./run_on_device.sh root@seedsigner.local all --iters 3 --swn140-iters 100 --json results.json
```

Raw results for the runs in this document are in
[`tools/pq_bench/results/`](../tools/pq_bench/results/). Neoverse-N1 timings, for the record:

| Scheme | AArch64 native, OpenSSL (SHA-2 instructions) | Pi Zero build in AArch32, OpenSSL | Pi Zero build in AArch32, portable C |
|---|---:|---:|---:|
| SLH-DSA-SHA2-128s sign | 135 ms | 612 ms | 656 ms |
| SPHINCS+ 2^40 sign | 108 ms | 477 ms | 500 ms |
| SHRINCS-L swn=96 sign | 3.9 ms | 15.6 ms | 16.2 ms |
| SHRINCS-L swn=140 sign | 1.15 s | 3.59 s | — |
| SHRINCS-B sign | 42 ms | 172 ms | 179 ms |
| XMSS 2^10 sign | 170 ms | 543 ms | 564 ms |

[bs]: https://blog.blockstream.com/hardware-wallets-post-quantum-signatures/
[ccblog]: https://blog.coinkite.com/coldcard-post-quantum-signature-benchmarks/
[kd]: https://kdmukai-bot.github.io/post-quantum-signature-benchmarks/
[pyslh]: https://github.com/colinxu2020/slhdsa
