#!/usr/bin/env python3
"""
SeedSigner post-quantum hash-based signature benchmark.

Reproduces Blockstream's hardware-wallet PQ signature benchmark (and Coldcard's
port of it) on SeedSigner hardware: a Raspberry Pi Zero running SeedSigner OS
or Raspberry Pi OS.  Five schemes, all built on SHA-256:

  SLH-DSA-SHA2-128s   FIPS 205, stateless                       7,856 B signature
  SPHINCS+ 2^40       reduced SLH-DSA, stateless                5,776 B signature
  SHRINCS-L           UXMSS, w=4,  L=64, swn=96 or 140, stateful 1,092 B signature
  SHRINCS-B           UXMSS, w=256, L=16, swn=2040, stateful      324 B signature
  XMSS 2^10           OID 0x000000ff (WOTS+C), stateful            696 B signature

Every timing is "cold mode": each operation recomputes everything from the
seed, with no cached trees or precomputed state, as in Blockstream's numbers.

Usage (from tools/pq_bench after `make`):
  python3 pq_bench.py selftest            SHA-256 vectors, backend cross-check, KATs
  python3 pq_bench.py hash                raw SHA-256 micro-benchmark per backend
  python3 pq_bench.py run --iters 3       keygen / sign / verify for all schemes
  python3 pq_bench.py swn140 --iters 100  SHRINCS-L swn=140 overgrinding average
  python3 pq_bench.py compare             portable vs OpenSSL SHA-256 speedup
  python3 pq_bench.py all --json out.json everything, machine-readable results
  python3 pq_bench.py table --json out.json   results as a markdown table

EXPERIMENTAL. Not wired into the SeedSigner UI and not shipped in release images.
"""
import argparse
import gc
import hashlib
import json
import os
import platform
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pqbench  # noqa: E402
from pqbench import BACKEND_NAMES, BACKEND_OPENSSL, BACKEND_PORTABLE  # noqa: E402

SEED = bytes(range(32))
# Same benchmark message as Coldcard's harness, on purpose: with identical seeds and
# messages, every benchmarked signature (notably the highly variable SHRINCS-L swn=140
# grinding) does exactly the same work on both devices, so timings compare one to one.
MSG = b"Blockstream PQ benchmark on Coldcard STM32L4S5"

# Reference KATs for seed=bytes(range(32)), msg=b"abc": (name, sig_len, pk_hex, sha256(sig)_hex).
# Identical to the KATs in Coldcard's pq_bench.py (Coldcard/firmware#882), which were
# checked against x86-64 reference C and, for SLH-DSA, NIST FIPS 205.
KATS = (
    ("SLH-DSA-SHA2-128s", 7856,
     "a9d71862a3e5746b571be3d187b0041057973f774c8375a324f25aedd76cfda4",
     "713651365c9654f04bb1f096b6358a47180eeb037f5318ea6ca2c70e41ab3959"),
    ("SPHINCS+ 2^40", 5776,
     "a9d71862a3e5746b571be3d187b004106bed6b8ebbe70ed6efab5be956ea316c",
     "b28e0dfeada432a3d99928a4993ff6f29d639fae85afa8eed16d0a37f9527fb2"),
    ("SHRINCS-L (swn=96)", 1092,
     "a9d71862a3e5746b571be3d187b0041021d36305852d53f072a05b4409259c60",
     "fb34bb09681cd15986d1fc047f83f7921a6897a8ff2cfdb172de6e72860040ac"),
    ("SHRINCS-B", 324,
     "a9d71862a3e5746b571be3d187b004102c0b1e2605b2aa55b70984ed7884e429",
     "2e463a1cf7223fc3c82f0286e812cdc9407d44f4fe3d864f7cd21dfc98c193b4"),
    ("XMSS 2^10", 696,
     "000000ffc6c032f1b6f26395698d8ebc20931bf3a9d71862a3e5746b571be3d187b00410",
     "2c66bb3718db5b37f66ffbc59cf849155366c223bbcc7878705949651e2320fb"),
)


class BenchFailure(AssertionError):
    pass


def check(cond, what):
    if not cond:
        raise BenchFailure(what)


def fmt_s(seconds):
    if seconds >= 1:
        return "%.2f s" % seconds
    return "%.1f ms" % (seconds * 1000)


def seed_i(i, domain=0):
    """Deterministic per-sample seed, same derivation as Coldcard's harness."""
    b = bytearray(SEED)
    b[0] = (b[0] ^ domain) & 0xFF
    b[1] = (b[1] + (i & 0xFF)) & 0xFF
    b[2] = (b[2] + ((i >> 8) & 0xFF)) & 0xFF
    return bytes(b)


def msg_i(i):
    return MSG + bytes([i & 0xFF])


def shrincs_trials(sig):
    """Grinding trials (ctr + 1) of a stateful SHRINCS signature: sl[16] || r[32] || ctr[4] ..."""
    return int.from_bytes(sig[48:52], "big") + 1


def platform_info(pq):
    info = {
        "machine": platform.machine(),
        "python": platform.python_version(),
        "system": platform.platform(),
        "library": pq.version(),
        "library_path": pq.path,
        "openssl_backend": pq.backend_available(BACKEND_OPENSSL),
    }
    try:
        with open("/proc/device-tree/model", "rb") as f:
            info["model"] = f.read().rstrip(b"\0").decode(errors="replace")
    except OSError:
        pass
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                key = line.split(":")[0].strip()
                if key in ("model name", "Hardware", "CPU part") and key not in info:
                    info[key] = line.split(":", 1)[1].strip()
    except OSError:
        pass
    for path, key in (("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", "cpu_khz"),
                      ("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", "governor")):
        try:
            with open(path) as f:
                info[key] = f.read().strip()
        except OSError:
            pass
    return info


class Bench:
    def __init__(self, pq, verbose=True):
        self.pq = pq
        self.verbose = verbose

    def log(self, *args):
        if self.verbose:
            print(*args, flush=True)

    def timed(self, fn):
        """Run fn once; return (result, seconds, sha256 compressions)."""
        gc.collect()
        self.pq.reset_compress_count()
        t0 = time.perf_counter()
        out = fn()
        dt = time.perf_counter() - t0
        return out, dt, self.pq.compress_count()

    def series(self, label, fn, iters):
        times, comps, outs = [], [], []
        for i in range(iters):
            out, dt, n = self.timed(lambda: fn(i))
            times.append(dt)
            comps.append(n)
            outs.append(out)
            self.log("  [%d/%d] %-28s %10s  (%d SHA-256 blocks)" % (i + 1, iters, label, fmt_s(dt), n))
        return {
            "avg_s": sum(times) / len(times),
            "min_s": min(times),
            "max_s": max(times),
            "samples_s": times,
            "sha256_blocks": int(sum(comps) / len(comps)),
        }, outs

    # -- checks --------------------------------------------------------------------------------

    def selftest(self):
        self.log("=== SHA-256 self-test ===")
        rc = self.pq.selftest()
        check(rc == 0, "pq_selftest failed with case %d" % rc)
        for n in (0, 3, 55, 56, 63, 64, 65, 112, 1000):
            data = bytes((i * 13) & 0xFF for i in range(n))
            check(self.pq.sha256(data) == hashlib.sha256(data).digest(), "SHA-256 mismatch, len %d" % n)
        backends = "portable + openssl" if self.pq.backend_available(BACKEND_OPENSSL) else "portable only"
        self.log("  [PASS] FIPS 180-4 vectors, padding edges, hashlib cross-check (%s)" % backends)
        self.verify_kats()

    def verify_kats(self):
        pq = self.pq
        seed, msg = bytes(range(32)), b"abc"
        self.log("=== Reference KATs (%s SHA-256) ===" % BACKEND_NAMES[pq.backend()])

        def run_one(idx, keygen, sign, verify):
            name, exp_len, exp_pk, exp_sigh = KATS[idx]
            sk, pk = keygen()
            sig = sign(sk)
            check(len(sig) == exp_len, "%s: sig length %d != %d" % (name, len(sig), exp_len))
            check(pk.hex() == exp_pk, "%s: PK mismatch %s" % (name, pk.hex()))
            check(hashlib.sha256(sig).hexdigest() == exp_sigh, "%s: SIG mismatch" % name)
            check(verify(pk, sig), "%s: verify failed" % name)
            bad = bytearray(sig)
            bad[len(bad) // 2] ^= 1
            check(not verify(pk, bytes(bad)), "%s: verify accepted a corrupted signature" % name)
            self.log("  [PASS] %-20s (%4d B) PK + SIG bit-exact, verify ok, tamper rejected" % (name, len(sig)))

        def l_sign(sk):
            sig, q = pq.shrincs_l_sign(sk, 0, msg, 96)
            check(q == 1, "SHRINCS-L: q did not advance")
            return sig

        def b_sign(sk):
            sig, q = pq.shrincs_b_sign(sk, 0, msg, 2040)
            check(q == 1, "SHRINCS-B: q did not advance")
            return sig

        run_one(0, lambda: pq.slh_keygen(seed, True), lambda sk: pq.slh_sign(sk, msg, True),
                lambda pk, s: pq.slh_verify(pk, msg, s, True))
        run_one(1, lambda: pq.slh_keygen(seed, False), lambda sk: pq.slh_sign(sk, msg, False),
                lambda pk, s: pq.slh_verify(pk, msg, s, False))
        run_one(2, lambda: pq.shrincs_l_keygen(seed), l_sign,
                lambda pk, s: pq.shrincs_l_verify(pk, msg, s, 96))
        run_one(3, lambda: pq.shrincs_b_keygen(seed), b_sign,
                lambda pk, s: pq.shrincs_b_verify(pk, msg, s, 2040))
        run_one(4, lambda: pq.xmss_keygen(seed), lambda sk: pq.xmss_sign(sk, msg)[0],
                lambda pk, s: pq.xmss_verify(pk, msg, s))
        self.log("=== ALL 5 REFERENCE KATs PASSED ===")

    # -- benchmarks ----------------------------------------------------------------------------

    def raw_hash(self, iters=20000, msg_len=112):
        self.log("=== Raw SHA-256 (%d x %d B) ===" % (iters, msg_len))
        results = {}
        for backend in (BACKEND_PORTABLE, BACKEND_OPENSSL):
            if not self.pq.backend_available(backend):
                continue
            prev = self.pq.backend()
            self.pq.set_backend(backend)
            digest, dt, blocks = self.timed(lambda: self.pq.sha256_bench(iters, msg_len))
            self.pq.set_backend(prev)
            name = BACKEND_NAMES[backend]
            results[name] = {"seconds": dt, "hashes_per_s": iters / dt, "us_per_block": dt * 1e6 / blocks,
                             "digest": digest.hex()}
            self.log("  %-8s %8.0f hashes/s  %.3f us/block  digest=%s" % (
                name, iters / dt, dt * 1e6 / blocks, digest[:8].hex()))
        digests = {r["digest"] for r in results.values()}
        check(len(digests) == 1, "backends disagree on SHA-256 output")
        return results

    def run(self, iters=3, swn140_iters=0):
        """Keygen, sign and verify for every scheme; returns a list of result rows."""
        pq = self.pq
        self.log("=== Benchmark: %d iteration(s), %s SHA-256, cold mode ===" % (
            iters, BACKEND_NAMES[pq.backend()]))
        rows = []

        def scheme(name, domain, keygen, sign, verify):
            self.log("-- %s" % name)
            kg, keys = self.series("KeyGen", lambda i: keygen(seed_i(i, domain)), iters)
            sg, sigs = self.series("SigGen", lambda i: sign(keys[i][0], msg_i(i)), iters)
            vf, oks = self.series("Verify", lambda i: verify(keys[i][1], msg_i(i), sigs[i]), iters)
            check(all(oks), "%s: verify failed" % name)
            rows.append({"scheme": name, "sig_bytes": len(sigs[0]), "pk_bytes": len(keys[0][1]),
                         "keygen": kg, "sign": sg, "verify": vf})

        # Stateful schemes sign with a fresh leaf-0 key per sample (one-time keys never reused).
        scheme("SHRINCS-L (swn=96)", 0x20, pq.shrincs_l_keygen,
               lambda sk, m: pq.shrincs_l_sign(sk, 0, m, 96)[0],
               lambda pk, m, s: pq.shrincs_l_verify(pk, m, s, 96))
        if swn140_iters:
            rows.append(self.swn140(swn140_iters, keygen_row=rows[-1]))
        scheme("SHRINCS-B", 0x40, pq.shrincs_b_keygen,
               lambda sk, m: pq.shrincs_b_sign(sk, 0, m, 2040)[0],
               lambda pk, m, s: pq.shrincs_b_verify(pk, m, s, 2040))
        scheme("SPHINCS+ 2^40", 0x50, lambda s: pq.slh_keygen(s, False),
               lambda sk, m: pq.slh_sign(sk, m, False),
               lambda pk, m, s: pq.slh_verify(pk, m, s, False))
        scheme("SLH-DSA-SHA2-128s", 0x60, lambda s: pq.slh_keygen(s, True),
               lambda sk, m: pq.slh_sign(sk, m, True),
               lambda pk, m, s: pq.slh_verify(pk, m, s, True))
        scheme("XMSS 2^10", 0x70, pq.xmss_keygen,
               lambda sk, m: pq.xmss_sign(sk, m)[0],
               lambda pk, m, s: pq.xmss_verify(pk, m, s))
        self.print_rows(rows)
        return rows

    def swn140(self, iters=10, keygen_row=None):
        """SHRINCS-L with overgrinding to swn=140: grinding time varies a lot per message."""
        pq = self.pq
        self.log("-- SHRINCS-L (swn=140), %d signatures" % iters)
        times, trials, blocks = [], [], []
        sig = b""
        for i in range(iters):
            sk, pk = pq.shrincs_l_keygen(seed_i(i, 0x30))
            m = msg_i(i)
            (sig, q), dt, n = self.timed(lambda: pq.shrincs_l_sign(sk, 0, m, 140))
            check(q == 1 and pq.shrincs_l_verify(pk, m, sig, 140), "swn=140 verify failed")
            times.append(dt)
            trials.append(shrincs_trials(sig))
            blocks.append(n)
            self.log("  [%3d/%d] %10s  %7.2fM trials  running avg %s" % (
                i + 1, iters, fmt_s(dt), trials[-1] / 1e6, fmt_s(sum(times) / len(times))))
        rate = sum(trials) / sum(times)
        self.log("  => avg %s, min %s, max %s, %.0f trials/s over %d trials" % (
            fmt_s(sum(times) / iters), fmt_s(min(times)), fmt_s(max(times)), rate, sum(trials)))
        row = {"scheme": "SHRINCS-L (swn=140)", "sig_bytes": len(sig), "pk_bytes": 32,
               "sign": {"avg_s": sum(times) / iters, "min_s": min(times), "max_s": max(times),
                        "samples_s": times, "sha256_blocks": int(sum(blocks) / iters)},
               "trials_total": sum(trials), "trials_per_s": rate}
        if keygen_row is not None:
            row["keygen"] = keygen_row["keygen"]
        return row

    def compare(self, iters=1):
        if not self.pq.backend_available(BACKEND_OPENSSL):
            self.log("OpenSSL backend unavailable; nothing to compare")
            return None
        prev = self.pq.backend()
        out = {}
        for backend in (BACKEND_PORTABLE, BACKEND_OPENSSL):
            self.pq.set_backend(backend)
            out[BACKEND_NAMES[backend]] = self.run(iters)
        self.pq.set_backend(prev)
        self.log("\n%-22s %10s %10s %6s" % ("Sign (cold)", "portable", "openssl", "x"))
        for p, o in zip(out["portable"], out["openssl"]):
            ps, os_ = p["sign"]["avg_s"], o["sign"]["avg_s"]
            self.log("%-22s %10s %10s %5.2fx" % (p["scheme"], fmt_s(ps), fmt_s(os_), ps / os_))
        return out

    def print_rows(self, rows):
        self.log("\n%-22s %7s %10s %10s %10s" % ("Scheme", "Sig B", "KeyGen", "SigGen", "Verify"))
        for r in rows:
            self.log("%-22s %7d %10s %10s %10s" % (
                r["scheme"], r["sig_bytes"],
                fmt_s(r["keygen"]["avg_s"]) if "keygen" in r else "-",
                fmt_s(r["sign"]["avg_s"]),
                fmt_s(r["verify"]["avg_s"]) if "verify" in r else "-"))


def _avg_cell(row, op):
    section = row.get(op)
    return fmt_s(section["avg_s"]) if section and "avg_s" in section else "-"


def _blocks_cell(row):
    blocks = (row.get("sign") or {}).get("sha256_blocks")
    return "{:,}".format(blocks) if blocks is not None else "-"


def markdown_table(results):
    """Render the "run" section of a results JSON as the report's markdown table.

    Missing operations or counters render as "-" so partial result files still print.
    """
    lines = ["| Scheme | Signature | KeyGen | SigGen | Verify | SHA-256 blocks / sign |",
             "|---|---:|---:|---:|---:|---:|"]
    for r in results.get("run", []):
        size = "%d B" % r["sig_bytes"] if "sig_bytes" in r else "-"
        lines.append("| %s | %s | %s | %s | %s | %s |" % (
            r.get("scheme", "?"), size, _avg_cell(r, "keygen"), _avg_cell(r, "sign"),
            _avg_cell(r, "verify"), _blocks_cell(r)))
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=("selftest", "hash", "run", "swn140", "compare", "all", "table"))
    ap.add_argument("--iters", type=int, default=3, help="samples per operation (default 3)")
    ap.add_argument("--swn140-iters", type=int, default=0,
                    help="also run SHRINCS-L swn=140 with this many signatures (run/all)")
    ap.add_argument("--backend", choices=("portable", "openssl", "best"), default="best",
                    help="SHA-256 compression backend (default: openssl when available)")
    ap.add_argument("--lib", help="path to libpqbench.so")
    ap.add_argument("--json", help="write results to this JSON file (table: read it)")
    # table mode only reads --json; the other options do not apply to it.
    args = ap.parse_args(argv)

    if args.mode == "table":
        if not args.json:
            ap.error("table mode needs --json RESULTS")
        try:
            with open(args.json) as f:
                results = json.load(f)
        except (OSError, ValueError) as e:
            ap.error("cannot read %s: %s" % (args.json, e))
        print(markdown_table(results))
        return 0

    pq = pqbench.PQBench(args.lib)
    if args.backend == "openssl" or (args.backend == "best" and pq.backend_available(BACKEND_OPENSSL)):
        pq.set_backend(BACKEND_OPENSSL)
    else:
        pq.set_backend(BACKEND_PORTABLE)

    bench = Bench(pq)
    info = platform_info(pq)
    print("Platform: " + ", ".join("%s=%s" % kv for kv in sorted(info.items())))
    results = {"platform": info, "backend": BACKEND_NAMES[pq.backend()], "iters": args.iters}

    try:
        if args.mode in ("selftest", "all"):
            bench.selftest()
            results["selftest"] = "pass"
        if args.mode in ("hash", "all"):
            results["hash"] = bench.raw_hash()
        if args.mode in ("run", "all"):
            results["run"] = bench.run(args.iters, args.swn140_iters)
        if args.mode == "swn140":
            results["swn140"] = bench.swn140(args.iters)
        if args.mode in ("compare", "all"):
            results["compare"] = bench.compare(1 if args.mode == "all" else args.iters)
    except BenchFailure as e:
        print("FAIL: %s" % e, file=sys.stderr)
        return 1

    if args.json:
        with open(args.json, "w") as f:
            json.dump(results, f, indent=2)
        print("Results written to %s" % args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
