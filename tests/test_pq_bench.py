"""
Tests for the experimental post-quantum signature benchmark in tools/pq_bench.

libpqbench.so is compiled into a temporary directory. The tests are skipped when
no C toolchain is available, so the rest of the suite is unaffected.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

PQ_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "pq_bench")
sys.path.insert(0, PQ_DIR)

import pq_bench  # noqa: E402
import pqbench  # noqa: E402

SEED = bytes(range(32))
MSG = b"abc"


@pytest.fixture(scope="module")
def lib_path(tmp_path_factory):
    if shutil.which("make") is None or (shutil.which("cc") is None and shutil.which("gcc") is None):
        pytest.skip("C toolchain not available")
    out = tmp_path_factory.mktemp("pqbench-build")
    subprocess.run(["make", "-s", "-C", PQ_DIR, "OUT=%s" % out], check=True)
    return str(out / "libpqbench.so")


@pytest.fixture(scope="module")
def pq(lib_path):
    lib = pqbench.PQBench(lib_path)
    lib.set_backend(pqbench.BACKEND_PORTABLE)
    return lib


def kat(name):
    return next(k for k in pq_bench.KATS if k[0] == name)


def assert_kat(name, pk, sig):
    _, sig_len, pk_hex, sig_sha = kat(name)
    assert len(sig) == sig_len
    assert pk.hex() == pk_hex
    assert hashlib.sha256(sig).hexdigest() == sig_sha


def flip(sig, pos=None):
    b = bytearray(sig)
    b[len(b) // 2 if pos is None else pos] ^= 0x01
    return bytes(b)


def test_sha256_matches_hashlib(pq):
    assert pq.selftest() == 0
    for n in (0, 1, 55, 56, 63, 64, 65, 112, 119, 120, 128, 1000):
        data = os.urandom(n)
        assert pq.sha256(data) == hashlib.sha256(data).digest()


def test_compression_counter_counts_blocks(pq):
    pq.reset_compress_count()
    pq.sha256(b"x" * 112)  # 112 bytes + padding = 2 blocks
    assert pq.compress_count() == 2


def test_slh_dsa_sha2_128s_kat(pq):
    sk, pk = pq.slh_keygen(SEED, True)
    sig = pq.slh_sign(sk, MSG, True)
    assert_kat("SLH-DSA-SHA2-128s", pk, sig)
    assert pq.slh_verify(pk, MSG, sig, True)
    assert not pq.slh_verify(pk, MSG, flip(sig), True)
    assert not pq.slh_verify(pk, b"abd", sig, True)


def test_sphincs_2_40_kat(pq):
    sk, pk = pq.slh_keygen(SEED, False)
    sig = pq.slh_sign(sk, MSG, False)
    assert_kat("SPHINCS+ 2^40", pk, sig)
    assert pq.slh_verify(pk, MSG, sig, False)
    assert not pq.slh_verify(pk, MSG, flip(sig), False)
    # A 2^40 signature is not a valid SLH-DSA-SHA2-128s signature.
    assert not pq.slh_verify(pk, MSG, sig, True)


def test_shrincs_l_kat_and_state_advance(pq):
    sk, pk = pq.shrincs_l_keygen(SEED)
    sig, q = pq.shrincs_l_sign(sk, 0, MSG, 96)
    assert q == 1
    assert_kat("SHRINCS-L (swn=96)", pk, sig)
    assert pq.shrincs_l_verify(pk, MSG, sig, 96)
    assert not pq.shrincs_l_verify(pk, MSG, flip(sig), 96)
    assert not pq.shrincs_l_verify(pk, MSG, sig, 140)

    sig2, q2 = pq.shrincs_l_sign(sk, q, b"second", 96)
    assert q2 == 2
    assert len(sig2) == len(sig) + 16  # one more auth-path node per leaf in the unbalanced tree
    assert pq.shrincs_l_verify(pk, b"second", sig2, 96)


def test_shrincs_l_swn140_verifies(pq):
    sk, pk = pq.shrincs_l_keygen(pq_bench.seed_i(0, 0x30))
    sig, q = pq.shrincs_l_sign(sk, 0, MSG, 140)
    assert q == 1 and len(sig) == 1092
    assert pq.shrincs_l_verify(pk, MSG, sig, 140)
    assert pq_bench.shrincs_trials(sig) >= 1


def test_shrincs_b_kat(pq):
    sk, pk = pq.shrincs_b_keygen(SEED)
    sig, q = pq.shrincs_b_sign(sk, 0, MSG, 2040)
    assert q == 1
    assert_kat("SHRINCS-B", pk, sig)
    assert pq.shrincs_b_verify(pk, MSG, sig, 2040)
    assert not pq.shrincs_b_verify(pk, MSG, flip(sig), 2040)


@pytest.mark.parametrize("length_delta", [-17, -1, 1, 16])
def test_shrincs_verify_rejects_malformed_length(pq, length_delta):
    sk, pk = pq.shrincs_b_keygen(SEED)
    sig, _ = pq.shrincs_b_sign(sk, 0, MSG, 2040)
    bad = sig[:length_delta] if length_delta < 0 else sig + b"\0" * length_delta
    assert not pq.shrincs_b_verify(pk, MSG, bad, 2040)


def test_xmss_kat_and_index_advance(pq):
    sk, pk = pq.xmss_keygen(SEED)
    sig, sk_next = pq.xmss_sign(sk, MSG)
    assert_kat("XMSS 2^10", pk, sig)
    assert pq.xmss_verify(pk, MSG, sig)
    assert not pq.xmss_verify(pk, MSG, flip(sig))
    assert not pq.xmss_verify(pk, MSG, sig[:-1])

    assert sk_next != sk
    sig2, _ = pq.xmss_sign(sk_next, MSG)
    assert sig2 != sig  # leaf index advanced, so a different one-time key signed
    assert pq.xmss_verify(pk, MSG, sig2)


def test_openssl_backend_is_bit_exact(pq):
    if not pq.backend_available(pqbench.BACKEND_OPENSSL):
        pytest.skip("OpenSSL libcrypto not available")
    pq.set_backend(pqbench.BACKEND_OPENSSL)
    try:
        assert pq.selftest() == 0
        sk, pk = pq.shrincs_l_keygen(SEED)
        sig, _ = pq.shrincs_l_sign(sk, 0, MSG, 96)
        assert_kat("SHRINCS-L (swn=96)", pk, sig)
        sk, pk = pq.xmss_keygen(SEED)
        sig, _ = pq.xmss_sign(sk, MSG)
        assert_kat("XMSS 2^10", pk, sig)
    finally:
        pq.set_backend(pqbench.BACKEND_PORTABLE)


def test_input_validation(pq):
    with pytest.raises(ValueError):
        pq.slh_keygen(b"short")
    with pytest.raises(ValueError):
        pq.shrincs_l_sign(b"\0" * 96, 0, MSG, swn=97)
    with pytest.raises(ValueError):
        pq.shrincs_b_sign(b"\0" * 96, 0, MSG, swn=96)
    with pytest.raises(pqbench.PQBenchError):
        pq.set_backend(99)


def test_cli_selftest(lib_path):
    proc = subprocess.run([sys.executable, os.path.join(PQ_DIR, "pq_bench.py"), "selftest",
                           "--backend", "portable", "--lib", lib_path],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert "ALL 5 REFERENCE KATs PASSED" in proc.stdout


def test_cli_rejects_unknown_mode(lib_path):
    proc = subprocess.run([sys.executable, os.path.join(PQ_DIR, "pq_bench.py"), "bogus",
                           "--lib", lib_path], capture_output=True, text=True)
    assert proc.returncode == 2
    assert "invalid choice" in proc.stderr


def test_cli_table_renders_results(tmp_path):
    results = {"run": [
        {"scheme": "SHRINCS-B", "sig_bytes": 324,
         "keygen": {"avg_s": 0.5}, "sign": {"avg_s": 1.25, "sha256_blocks": 581403},
         "verify": {"avg_s": 0.002}},
        {"scheme": "SHRINCS-L (swn=140)", "sig_bytes": 1092,
         "sign": {"avg_s": 11.0, "sha256_blocks": 6746803}},
    ]}
    path = tmp_path / "results.json"
    path.write_text(json.dumps(results))
    proc = subprocess.run([sys.executable, os.path.join(PQ_DIR, "pq_bench.py"), "table", "--json", str(path)],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    lines = proc.stdout.strip().splitlines()
    assert lines[0].startswith("| Scheme |")
    assert lines[2] == "| SHRINCS-B | 324 B | 500.0 ms | 1.25 s | 2.0 ms | 581,403 |"
    assert lines[3] == "| SHRINCS-L (swn=140) | 1092 B | - | 11.00 s | - | 6,746,803 |"


def test_cli_table_requires_json():
    proc = subprocess.run([sys.executable, os.path.join(PQ_DIR, "pq_bench.py"), "table"],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    assert "table mode needs --json RESULTS" in proc.stderr


def test_cli_table_tolerates_partial_rows(tmp_path):
    path = tmp_path / "partial.json"
    path.write_text(json.dumps({"run": [{"scheme": "XMSS 2^10", "keygen": {"avg_s": 2.0}}]}))
    proc = subprocess.run([sys.executable, os.path.join(PQ_DIR, "pq_bench.py"), "table", "--json", str(path)],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip().splitlines()[2] == "| XMSS 2^10 | - | 2.00 s | - | - | - |"


def test_cli_table_reports_unreadable_json(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{not json")
    proc = subprocess.run([sys.executable, os.path.join(PQ_DIR, "pq_bench.py"), "table", "--json", str(path)],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    assert "cannot read" in proc.stderr and "Traceback" not in proc.stderr


def test_benchmark_workload_matches_coldcard(pq):
    # Same message and seed derivation as Coldcard's harness, so SHRINCS-L swn=140 grinding
    # does identical work per sample; these trial counts are what both devices compute.
    assert pq_bench.MSG == b"Blockstream PQ benchmark on Coldcard STM32L4S5"
    assert pq_bench.msg_i(1) == pq_bench.MSG + b"\x01"
    assert pq_bench.seed_i(1, 0x30)[:3] == bytes([0x30, 0x02, 0x02])
    sk, pk = pq.shrincs_l_keygen(pq_bench.seed_i(0, 0x30))
    sig, _ = pq.shrincs_l_sign(sk, 0, pq_bench.msg_i(0), 140)
    assert pq_bench.shrincs_trials(sig) == 2129820


RUN_ON_DEVICE = os.path.join(PQ_DIR, "run_on_device.sh")


def run_script(*args, env=None):
    full_env = dict(os.environ, **(env or {}))
    for var in ("SEEDSIGNER_DIR", "REMOTE_DIR", "TARGET", "DRY_RUN"):
        if env is None or var not in env:
            full_env.pop(var, None)
    return subprocess.run(["sh", RUN_ON_DEVICE, *args], capture_output=True, text=True, env=full_env)


def test_run_on_device_defaults(tmp_path):
    proc = run_script("--dry-run")
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout
    assert "root@seedsigner.local mkdir -p /mnt/data/pq_bench" in out
    assert "make -s -B TARGET=pi0" in out
    assert "-v %s:/src" % os.path.realpath(PQ_DIR) in out
    assert "cd /mnt/data/pq_bench && python3 pq_bench.py all --iters 3 --json results.json" in out


def test_run_on_device_custom_remote_dir():
    proc = run_script("--dry-run", "--remote-dir", "/mnt/data/bench2", "root@10.55.0.1", "selftest")
    assert proc.returncode == 0, proc.stderr
    assert "root@10.55.0.1 mkdir -p /mnt/data/bench2" in proc.stdout
    assert "root@10.55.0.1:/mnt/data/bench2/" in proc.stdout
    assert "cd /mnt/data/bench2 && python3 pq_bench.py selftest" in proc.stdout
    assert "/mnt/data/pq_bench" not in proc.stdout


def test_run_on_device_custom_seedsigner_dir(tmp_path):
    bench = tmp_path / "my seedsigner" / "tools" / "pq_bench"
    bench.mkdir(parents=True)
    for name in ("pq_bench.py", "Makefile"):
        (bench / name).write_text("")
    proc = run_script("--dry-run", "--seedsigner-dir=%s" % (tmp_path / "my seedsigner"))
    assert proc.returncode == 0, proc.stderr
    assert "-v %s:/src" % bench in proc.stdout
    assert "%s/pq_bench.py" % bench in proc.stdout


def test_run_on_device_env_vars_still_work():
    proc = run_script("--dry-run", env={"REMOTE_DIR": "/tmp/pqb", "TARGET": "pi02w"})
    assert proc.returncode == 0, proc.stderr
    assert "mkdir -p /tmp/pqb" in proc.stdout
    assert "make -s -B TARGET=pi02w" in proc.stdout


@pytest.mark.parametrize("args, message", [
    (["--seedsigner-dir", "/nonexistent/seedsigner"], "no tools/pq_bench found in SeedSigner dir: /nonexistent/seedsigner"),
    (["--remote-dir", "relative/dir"], "remote dir must be an absolute path: relative/dir"),
    (["--remote-dir", "/mnt/data/a;rm -rf x"], "remote dir may only contain"),
    (["--target", "pi4"], "unsupported target 'pi4'"),
    (["--remote-dir"], "--remote-dir needs a directory"),
    (["--bogus"], "unknown option: --bogus"),
])
def test_run_on_device_rejects_bad_options(args, message):
    proc = run_script("--dry-run", *args)
    assert proc.returncode == 2
    assert message in proc.stderr


def test_run_on_device_help():
    proc = run_script("--help")
    assert proc.returncode == 0
    assert "--seedsigner-dir DIR" in proc.stdout and "--remote-dir DIR" in proc.stdout


def test_run_on_device_builds_with_old_glibc_image_by_default():
    # The bookworm image (glibc 2.36) produced a library needing GLIBC_2.34,
    # which Raspberry Pi OS Bullseye (glibc 2.31) cannot load.
    proc = run_script("--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert "balenalib/raspberry-pi-debian:bullseye-build make -s -B TARGET=pi0" in proc.stdout
    assert "bookworm" not in proc.stdout


def test_run_on_device_custom_image():
    proc = run_script("--dry-run", "--image", "example/arm-builder:1")
    assert proc.returncode == 0, proc.stderr
    assert "example/arm-builder:1 make -s -B TARGET=pi0" in proc.stdout


def test_run_on_device_shares_one_ssh_connection():
    proc = run_script("--dry-run", "pi@192.168.1.38")
    assert proc.returncode == 0, proc.stderr
    remote = [l for l in proc.stdout.splitlines() if l.startswith(("+ ssh", "+ scp"))]
    assert len(remote) == 6
    assert all("-o ControlMaster=auto" in l and "-o ControlPersist=120" in l for l in remote)


def test_run_on_device_stops_app_without_seedsigner_command():
    proc = run_script("--dry-run", "pi@192.168.1.38")
    assert proc.returncode == 0, proc.stderr
    assert "command -v seedsigner" in proc.stdout
    assert "sudo -n systemctl stop seedsigner" in proc.stdout
    assert "sudo -n systemctl start seedsigner" in proc.stdout


def test_run_on_device_control_socket_fits_unix_path_limit(tmp_path):
    # macOS sets TMPDIR to a long /var/folders/... path; ssh refuses a
    # ControlPath of 104 bytes or more.
    long_tmp = tmp_path / ("x" * 80)
    long_tmp.mkdir()
    proc = run_script("--dry-run", "pi@192.168.1.38", env={"TMPDIR": str(long_tmp)})
    assert proc.returncode == 0, proc.stderr
    path = re.search(r"ControlPath=(\S+)", proc.stdout).group(1)
    assert path.startswith("/tmp/pqb.")
    assert len(path.replace("%C", "f" * 40)) < 104


def test_run_on_device_always_rebuilds():
    # A library left in build/<target> by an earlier run with another image
    # (e.g. a bookworm build needing GLIBC_2.34) must not be reused.
    proc = run_script("--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert " make -s -B TARGET=pi0" in proc.stdout
