# Post-quantum signature benchmarks on SeedSigner

*Experimental work. None of this is part of a SeedSigner release, and nothing here
proposes a post-quantum scheme for Bitcoin.*

In August 2026 Blockstream [benchmarked post-quantum hash-based signatures on hardware
wallets][bs]. They measured Jade Plus, Trezor Safe 3/5/7, BitBox02 Nova and Ledger Nano
gen5/S+. The conclusion: today's devices can produce SLH-DSA, SPHINCS+ and SHRINCS
signatures, though some take minutes. Coinkite then [ported the same benchmark to
COLDCARD][ccblog] ([Coldcard/firmware#882][ccpr]). Its STM32L4S5 has a SHA-256 hardware
block, and with it COLDCARD signs every scheme in seconds.

This document asks the same question for SeedSigner. SeedSigner is a different kind of
device: a Raspberry Pi Zero (Broadcom BCM2835, one ARM1176JZF-S core at 1 GHz, 512 MB RAM)
running Linux and Python. It has no SHA-256 hardware. It does have a clock roughly 8× faster
than an STM32L4S5, plenty of RAM, and a system OpenSSL with hand-written ARM assembly for
SHA-256.

The benchmark lives in [`tools/pq_bench`](../tools/pq_bench/README.md). It uses the same
reference C code, schemes, seeds and messages as Coldcard's branch, and its keys and
signatures match Coldcard's bit for bit.

> **Status of the numbers below.** The real-hardware column, measured on an actual Pi Zero,
> is **not filled in yet**. This branch was developed without a SeedSigner at hand. What is
> here:
> 1. **Exact SHA-256 work per operation**, counted by the library. It does not depend on the
>    device and is identical on a Pi Zero.
> 2. **Measured timings** of the Pi Zero build (ARMv6, VFPv2, hard-float, glibc) running in
>    32-bit mode on a server-class Neoverse-N1 core. These prove the Pi Zero binary works,
>    but its timings are far faster than a Pi Zero's.
> 3. A **Pi Zero projection** built from (1), OpenSSL's published cycle count for its ARM
>    SHA-256 code, and the non-hash overhead measured in (2). It is an estimate and is
>    labelled as one.
>
> To fill in the measured column, run `tools/pq_bench/run_on_device.sh` against a
> SeedSigner OS dev image. It takes under 10 minutes with `--swn140-iters 0`, and about
> 50 minutes with Blockstream's 100-signature swn=140 sample. Then paste the output of
> `pq_bench.py table`.

## Signature generation

Cold mode: every signature recomputes everything from the seed, with no cached trees.
Blockstream measured the same way. Device figures are from [Blockstream][bs] and
[Coinkite][ccblog].

| Scheme | Size | **SeedSigner (Pi Zero), projected** | SeedSigner (Pi Zero), measured | COLDCARD | Jade Plus | Trezor Safe 3/5/7 | BitBox02 Nova | Ledger Nano gen5/S+ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SLH-DSA-SHA2-128s | 7,856 B | **~5.1 s** | *pending* | 5.41 s | 52.85 s | 65.31 s | 100.1 s | 120.12 s |
| SPHINCS+ 2^40 | 5,776 B | **~4.0 s** | *pending* | 4.55 s | 43.28 s | 53.45 s | 78.4 s | 94.98 s |
| SHRINCS-L, swn=96 | 1,092 B | **~0.13 s** | *pending* | 0.12 s | 3.31 s | 3.01 s | 5.5 s | 8.04 s |
| SHRINCS-L, swn=140 | 1,092 B | **~30 s** | *pending* | 11.32 s | 225.63 s | 264.74 s | 334.6 s | 572.78 s |
| SHRINCS-B | 324 B | **~1.4 s** | *pending* | 0.96 s | 21.75 s | 25.82 s | 30.9 s | 41.83 s |
| XMSS 2^10 | 696 B | **~4.5 s** | *pending* | 1.82 s | 57.8 s | 75.63 s | 79.6 s | 118.2 s |

SHRINCS-L with swn=140 overgrinds: the signer searches for a WOTS+C digest whose digit sum
is exactly 140. The search length depends on the message. Over the 100 fixed samples, single
signatures took from 0.06 s to 13.5 s on the Neoverse-N1 test machine. The 100 signatures took
**674,680,356 grinding trials** in total. Coinkite reports the same figure ("675 million")
for COLDCARD, because both harnesses use the same seeds and messages. On the Neoverse-N1
the Pi Zero build ran 1.88 M trials/s; COLDCARD reports about 596,000 trials/s.

## Key generation

| Scheme | **SeedSigner (Pi Zero), projected** | SeedSigner (Pi Zero), measured | COLDCARD | Jade Plus | Trezor Safe 3 | BitBox02 Nova | Ledger Nano gen5/S+ |
|---|---:|---:|---:|---:|---:|---:|---:|
| SLH-DSA-SHA2-128s | **~0.67 s** | *pending* | 0.63 s | 7.06 s | 8.64 s | 12.7 s | 15.82 s |
| SPHINCS+ 2^40 | **~0.66 s** | *pending* | 0.64 s | 7.06 s | 8.64 s | 12.7 s | 15.82 s |
| SHRINCS-L | **~0.13 s** | *pending* | 0.12 s | 1.81 s | 2.35 s | 3.3 s | 6.1 s |
| SHRINCS-B | **~1.4 s** | *pending* | 0.97 s | 18.87 s | 22.8 s | 28.8 s | 40.18 s |
| XMSS 2^10 | **~4.5 s** | *pending* | 1.81 s | 57.78 s | 75.64 s | 79.5 s | 117.85 s |

SPHINCS+ 2^40 has no keygen figures in Blockstream's post; Coinkite's table repeats the
SLH-DSA row. SHRINCS keygen covers the stateful (UXMSS) half only, as in both earlier
benchmarks.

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

For comparison, COLDCARD's figures work out to about 2.4 µs per block for SLH-DSA signing,
using a 120 MHz SHA-256 hardware block. The projection says a 1 GHz ARM1176 running good
software SHA-256 lands in the **same range as COLDCARD's hardware engine**, and roughly
**10× faster than the 70–240 MHz microcontrollers** in Blockstream's table. That claim needs
the measured column.

## Why SeedSigner differs from COLDCARD

COLDCARD's speed comes from its SHA-256 peripheral, plus code that keeps WOTS chain values in
the peripheral's registers. SeedSigner has neither. What it has:

1. **A much faster general-purpose core.** 1 GHz, against 120 MHz for COLDCARD and
   70–240 MHz for the devices in Blockstream's table.
2. **OpenSSL's ARM assembly for SHA-256.** SeedSigner OS already ships `libcrypto` for
   Python's `ssl` module, and the library loads `SHA256_Transform` from it at runtime. The
   portable C path stays as a fallback and as a cross-check. On the Neoverse-N1 in 32-bit
   mode, the OpenSSL path was only 7% faster than gcc's code (0.270 against 0.290 µs per
   block). OpenSSL's notes claim about 2× over older gcc on single-issue cores, so the real
   Pi Zero figure is an open question that `pq_bench.py compare` answers on the device.
3. **Plenty of RAM** (512 MB). No scheme comes close to needing special memory handling.
   COLDCARD's port had to fit large buffers within a 16 KB C stack.

What it lacks, and why the swn=140 projection lags COLDCARD: the grinding loop is general C
built on a generic SHA-256 context. COLDCARD gained most of its 11.3 s with a dedicated
grinding routine that overlaps the digit-sum check with the hardware hash. A specialised
loop (precomputed padding, no context copy, digit sum on the output words) is the obvious
next optimisation for SeedSigner. It would change no outputs.

## Checking the results

Speed is meaningless if the signatures are wrong. `pq_bench.py selftest` and
`tests/test_pq_bench.py` check, on every build:

- **KATs that match Coldcard bit for bit.** For seed `00 01 … 1f` and message `"abc"`, all
  five schemes reproduce the public key and the SHA-256 of the signature from Coldcard's
  `pq_bench.py`. Coldcard derived those values from x86-64 reference C.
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
  glibc ≥ 2.34) passes the full KAT suite on real silicon in AArch32 mode, not under an
  emulator. All 100 swn=140 signatures from each run were verified.

## Conclusions

- **SeedSigner can almost certainly sign every scheme Blockstream benchmarked, cold, in a
  few seconds.** The exception is overgrinding SHRINCS-L to swn=140, projected at about 30 s
  on average. On a stateless signer used a few times a year that is a non-issue.
- **The constraint is software, not silicon.** SeedSigner's CPU cost is essentially SHA-256
  speed. That makes it easy to predict, and easy to improve with a dedicated grinding loop
  or WOTS chain function.
- **What this does not cover**, as in the COLDCARD and Blockstream posts: choosing a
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
[ccpr]: https://github.com/Coldcard/firmware/pull/882
[pyslh]: https://github.com/colinxu2020/slhdsa
