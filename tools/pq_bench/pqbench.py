"""
ctypes bindings for libpqbench.so (see csrc/pqbench.h).

Experimental benchmark code: keys are derived deterministically from a 32-byte
seed and stateful-scheme state is NOT persisted.  Never use for real funds.

The shared library is located, in order, from:
  1. the PQBENCH_LIB environment variable
  2. build/<target>/libpqbench.so next to this file (native, pi0, pi02w)
  3. libpqbench.so next to this file (the layout used when copied to a device)
"""
import ctypes
import os
from ctypes import POINTER, c_char_p, c_int, c_size_t, c_uint32, c_uint64, c_void_p

BACKEND_PORTABLE = 0
BACKEND_OPENSSL = 1
BACKEND_NAMES = {BACKEND_PORTABLE: "portable", BACKEND_OPENSSL: "openssl"}

SEED_LEN = 32
SLH_SK_LEN = 64
SLH_PK_LEN = 32
SHRINCS_SK_LEN = 96
SHRINCS_PK_LEN = 32

SHRINCS_L_SWN = (96, 140)
SHRINCS_B_SWN = (2040,)

_HERE = os.path.dirname(os.path.abspath(__file__))


def _candidate_paths():
    env = os.environ.get("PQBENCH_LIB")
    if env:
        yield env
    for target in ("native", "pi0", "pi02w"):
        yield os.path.join(_HERE, "build", target, "libpqbench.so")
    yield os.path.join(_HERE, "libpqbench.so")


def find_library():
    for path in _candidate_paths():
        if os.path.isfile(path):
            return path
    return None


class PQBenchError(Exception):
    pass


u8p = c_char_p


def _proto(lib, name, restype, *argtypes):
    fn = getattr(lib, name)
    fn.restype = restype
    fn.argtypes = list(argtypes)
    return fn


def _check_len(name, value, expected):
    if len(value) != expected:
        raise ValueError("%s must be %d bytes, got %d" % (name, expected, len(value)))


class PQBench:
    """Thin, bytes-in / bytes-out wrapper around libpqbench."""

    def __init__(self, path=None):
        path = path or find_library()
        if path is None:
            raise PQBenchError("libpqbench.so not found; run `make` in tools/pq_bench first")
        self.path = path
        lib = ctypes.CDLL(path)
        self._lib = lib

        _proto(lib, "pq_version", c_char_p)
        _proto(lib, "pq_backend_available", c_int, c_int)
        _proto(lib, "pq_backend_set", c_int, c_int)
        _proto(lib, "pq_backend_get", c_int)
        _proto(lib, "pq_compress_count", c_uint64)
        _proto(lib, "pq_compress_count_reset", None)
        _proto(lib, "pq_sha256", None, u8p, c_size_t, c_void_p)
        _proto(lib, "pq_sha256_bench", None, c_uint32, c_uint32, c_void_p)
        _proto(lib, "pq_selftest", c_int)

        _proto(lib, "pq_slh_sig_len", c_size_t, c_int)
        _proto(lib, "pq_slh_keygen", None, u8p, c_int, c_void_p, c_void_p)
        _proto(lib, "pq_slh_sign", c_size_t, u8p, u8p, c_size_t, c_int, c_void_p)
        _proto(lib, "pq_slh_verify", c_int, u8p, u8p, c_size_t, u8p, c_size_t, c_int)

        for v in ("l", "b"):
            _proto(lib, "pq_shrincs_%s_keygen" % v, None, u8p, c_void_p, c_void_p)
            _proto(lib, "pq_shrincs_%s_max_sig_len" % v, c_uint32)
            _proto(lib, "pq_shrincs_%s_sign" % v, c_int, u8p, POINTER(c_uint32), u8p, c_uint32,
                   c_uint32, c_void_p, POINTER(c_uint32))
            _proto(lib, "pq_shrincs_%s_verify" % v, c_int, u8p, u8p, c_uint32, u8p, c_uint32,
                   c_uint32)

        _proto(lib, "pq_xmss_sk_len", c_size_t)
        _proto(lib, "pq_xmss_pk_len", c_size_t)
        _proto(lib, "pq_xmss_sig_len", c_size_t)
        _proto(lib, "pq_xmss_keygen", c_int, u8p, c_void_p, c_void_p)
        _proto(lib, "pq_xmss_sign", c_int, c_void_p, u8p, c_size_t, c_void_p, POINTER(c_size_t))
        _proto(lib, "pq_xmss_verify", c_int, u8p, u8p, c_size_t, u8p, c_size_t)

    # -- library / SHA-256 backend ---------------------------------------------------------

    def version(self):
        return self._lib.pq_version().decode()

    def backend_available(self, backend):
        return bool(self._lib.pq_backend_available(backend))

    def set_backend(self, backend):
        if not self._lib.pq_backend_set(backend):
            raise PQBenchError("SHA-256 backend %r is not available" % BACKEND_NAMES.get(backend, backend))

    def backend(self):
        return self._lib.pq_backend_get()

    def compress_count(self):
        return self._lib.pq_compress_count()

    def reset_compress_count(self):
        self._lib.pq_compress_count_reset()

    def sha256(self, data):
        out = ctypes.create_string_buffer(32)
        self._lib.pq_sha256(bytes(data), len(data), out)
        return out.raw

    def sha256_bench(self, iters, msg_len=112):
        out = ctypes.create_string_buffer(32)
        self._lib.pq_sha256_bench(iters, msg_len, out)
        return out.raw

    def selftest(self):
        return self._lib.pq_selftest()

    # -- SLH-DSA-SHA2-128s (standard=True) / SPHINCS+ 2^40 (standard=False) ---------------

    def slh_keygen(self, seed, standard=True):
        _check_len("seed", seed, SEED_LEN)
        sk = ctypes.create_string_buffer(SLH_SK_LEN)
        pk = ctypes.create_string_buffer(SLH_PK_LEN)
        self._lib.pq_slh_keygen(bytes(seed), int(standard), sk, pk)
        return sk.raw, pk.raw

    def slh_sign(self, sk, msg, standard=True):
        _check_len("sk", sk, SLH_SK_LEN)
        sig = ctypes.create_string_buffer(self._lib.pq_slh_sig_len(int(standard)))
        n = self._lib.pq_slh_sign(bytes(sk), bytes(msg), len(msg), int(standard), sig)
        if n == 0:
            raise PQBenchError("slh_sign failed")
        return sig.raw[:n]

    def slh_verify(self, pk, msg, sig, standard=True):
        _check_len("pk", pk, SLH_PK_LEN)
        return bool(self._lib.pq_slh_verify(bytes(pk), bytes(msg), len(msg), bytes(sig), len(sig),
                                            int(standard)))

    # -- SHRINCS stateful part (UXMSS) -----------------------------------------------------

    def _shrincs(self, variant, op):
        return getattr(self._lib, "pq_shrincs_%s_%s" % (variant, op))

    def _shrincs_keygen(self, variant, seed):
        _check_len("seed", seed, SEED_LEN)
        sk = ctypes.create_string_buffer(SHRINCS_SK_LEN)
        pk = ctypes.create_string_buffer(SHRINCS_PK_LEN)
        self._shrincs(variant, "keygen")(bytes(seed), sk, pk)
        return sk.raw, pk.raw

    def _shrincs_sign(self, variant, sk, q, msg, swn):
        _check_len("sk", sk, SHRINCS_SK_LEN)
        sig = ctypes.create_string_buffer(self._shrincs(variant, "max_sig_len")())
        q_io = c_uint32(q)
        sig_len = c_uint32(0)
        ok = self._shrincs(variant, "sign")(bytes(sk), ctypes.byref(q_io), bytes(msg), len(msg),
                                            swn, sig, ctypes.byref(sig_len))
        if not ok:
            raise PQBenchError("shrincs_%s_sign failed (q=%d)" % (variant, q))
        return sig.raw[:sig_len.value], q_io.value

    def _shrincs_verify(self, variant, pk, msg, sig, swn):
        _check_len("pk", pk, SHRINCS_PK_LEN)
        return bool(self._shrincs(variant, "verify")(bytes(pk), bytes(msg), len(msg), bytes(sig),
                                                     len(sig), swn))

    def shrincs_l_keygen(self, seed):
        return self._shrincs_keygen("l", seed)

    def shrincs_l_sign(self, sk, q, msg, swn=96):
        if swn not in SHRINCS_L_SWN:
            raise ValueError("SHRINCS-L swn must be one of %r" % (SHRINCS_L_SWN,))
        return self._shrincs_sign("l", sk, q, msg, swn)

    def shrincs_l_verify(self, pk, msg, sig, swn=96):
        return self._shrincs_verify("l", pk, msg, sig, swn)

    def shrincs_b_keygen(self, seed):
        return self._shrincs_keygen("b", seed)

    def shrincs_b_sign(self, sk, q, msg, swn=2040):
        if swn not in SHRINCS_B_SWN:
            raise ValueError("SHRINCS-B swn must be one of %r" % (SHRINCS_B_SWN,))
        return self._shrincs_sign("b", sk, q, msg, swn)

    def shrincs_b_verify(self, pk, msg, sig, swn=2040):
        return self._shrincs_verify("b", pk, msg, sig, swn)

    # -- XMSS 2^10 (OID 0x000000ff) --------------------------------------------------------

    def xmss_keygen(self, seed):
        _check_len("seed", seed, SEED_LEN)
        sk = ctypes.create_string_buffer(self._lib.pq_xmss_sk_len())
        pk = ctypes.create_string_buffer(self._lib.pq_xmss_pk_len())
        if not self._lib.pq_xmss_keygen(bytes(seed), sk, pk):
            raise PQBenchError("xmss_keygen failed")
        return sk.raw, pk.raw

    def xmss_sign(self, sk, msg):
        """Returns (signature, updated_sk); the input sk is not modified."""
        sk_buf = ctypes.create_string_buffer(bytes(sk), len(sk))
        sig = ctypes.create_string_buffer(self._lib.pq_xmss_sig_len())
        sig_len = c_size_t(0)
        if not self._lib.pq_xmss_sign(sk_buf, bytes(msg), len(msg), sig, ctypes.byref(sig_len)):
            raise PQBenchError("xmss_sign failed")
        return sig.raw[:sig_len.value], sk_buf.raw

    def xmss_verify(self, pk, msg, sig):
        return bool(self._lib.pq_xmss_verify(bytes(pk), bytes(msg), len(msg), bytes(sig), len(sig)))
