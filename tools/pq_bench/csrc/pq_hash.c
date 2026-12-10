/*
 * pq_hash.c - runtime-selectable SHA-256 compression backend for pq_bench.
 *
 * The slhdsa-c SHA-256 engine keeps its state as sp[0..7] (chaining value,
 * stored big-endian so it can be copied out as the digest) followed by the
 * 64-byte message block at sp[8..23].  sha2_256_compress() takes that buffer,
 * compresses one block and writes the new chaining value back in the same
 * big-endian layout.  Both backends below honour exactly that contract.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <string.h>
#include <sys/random.h>

#include "pq_hash.h"
#include "pqbench.h"
#include "compat/rand.h"
#include "slh_dsa/sha2_api.h"

/* Layout of OpenSSL's SHA256_CTX (unchanged from 0.9.8 through 3.x). */
typedef struct {
    uint32_t h[8];
    uint32_t Nl, Nh;
    uint32_t data[16];
    unsigned int num, md_len;
} pq_openssl_sha256_ctx;

typedef void (*pq_openssl_transform_fn)(pq_openssl_sha256_ctx *c, const unsigned char *data);

static pq_openssl_transform_fn openssl_transform = NULL;
static int openssl_probed = 0;
static int active_backend = PQ_BACKEND_PORTABLE;
static uint64_t compress_count = 0;

static void probe_openssl(void)
{
    static const char *const libs[] = {
        "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so", NULL,
    };
    if (openssl_probed) {
        return;
    }
    openssl_probed = 1;
    for (int i = 0; libs[i] != NULL; i++) {
        void *h = dlopen(libs[i], RTLD_NOW | RTLD_LOCAL);
        if (h == NULL) {
            continue;
        }
        void *sym = dlsym(h, "SHA256_Transform");
        if (sym != NULL) {
            openssl_transform = (pq_openssl_transform_fn)sym;
            return;
        }
        dlclose(h);
    }
}

static void compress_openssl(void *v)
{
    uint32_t *sp = (uint32_t *)v;
    pq_openssl_sha256_ctx ctx;
    for (int i = 0; i < 8; i++) {
        ctx.h[i] = __builtin_bswap32(sp[i]);
    }
    openssl_transform(&ctx, (const unsigned char *)(sp + 8));
    for (int i = 0; i < 8; i++) {
        sp[i] = __builtin_bswap32(ctx.h[i]);
    }
}

/* Dispatcher: every SHA-256 block in every scheme goes through here. */
void sha2_256_compress(void *v)
{
    compress_count++;
    if (active_backend == PQ_BACKEND_OPENSSL) {
        compress_openssl(v);
    } else {
        sha2_256_compress_c(v);
    }
}

void pq_memzero(void *p, size_t len)
{
    volatile uint8_t *b = (volatile uint8_t *)p;
    while (len--) {
        *b++ = 0;
    }
}

void random_buffer(uint8_t *buf, size_t len)
{
    while (len > 0) {
        ssize_t got = getrandom(buf, len, 0);
        if (got <= 0) {
            continue;
        }
        buf += got;
        len -= (size_t)got;
    }
}

PQ_API int pq_backend_available(int backend)
{
    if (backend == PQ_BACKEND_PORTABLE) {
        return 1;
    }
    if (backend == PQ_BACKEND_OPENSSL) {
        probe_openssl();
        return openssl_transform != NULL;
    }
    return 0;
}

PQ_API int pq_backend_set(int backend)
{
    if (!pq_backend_available(backend)) {
        return 0;
    }
    active_backend = backend;
    return 1;
}

PQ_API int pq_backend_get(void)
{
    return active_backend;
}

PQ_API uint64_t pq_compress_count(void)
{
    return compress_count;
}

PQ_API void pq_compress_count_reset(void)
{
    compress_count = 0;
}

PQ_API void pq_sha256(const uint8_t *in, size_t len, uint8_t out[32])
{
    sha2_256(out, in, len);
}

/*
 * Hash a msg_len-byte buffer iters times, feeding each digest back into the
 * first 32 bytes so the compiler cannot hoist the work out of the loop.
 * 112 bytes (two blocks once padded) matches Coldcard's micro-benchmark.
 */
PQ_API void pq_sha256_bench(uint32_t iters, uint32_t msg_len, uint8_t out[32])
{
    uint8_t buf[256];
    if (msg_len > sizeof(buf)) {
        msg_len = sizeof(buf);
    }
    for (uint32_t i = 0; i < msg_len; i++) {
        buf[i] = (uint8_t)i;
    }
    uint8_t digest[32] = {0};
    for (uint32_t i = 0; i < iters; i++) {
        sha2_256(digest, buf, msg_len);
        memcpy(buf, digest, msg_len < 32 ? msg_len : 32);
    }
    memcpy(out, digest, 32);
}

/* FIPS 180-4 example vectors plus padding edge cases around the 55/56/64 byte boundaries. */
PQ_API int pq_selftest(void)
{
    static const uint8_t abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    static const uint8_t two_block[32] = {
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
        0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1,
    };
    static const char two_block_msg[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    uint8_t d[32], ref[32];

    pq_sha256((const uint8_t *)"abc", 3, d);
    if (memcmp(d, abc, 32) != 0) {
        return 1;
    }
    pq_sha256((const uint8_t *)two_block_msg, strlen(two_block_msg), d);
    if (memcmp(d, two_block, 32) != 0) {
        return 2;
    }

    /* If OpenSSL is present, both backends must agree on every length 0..200. */
    if (pq_backend_available(PQ_BACKEND_OPENSSL)) {
        int saved = active_backend;
        uint8_t msg[200];
        for (unsigned i = 0; i < sizeof(msg); i++) {
            msg[i] = (uint8_t)(i * 7 + 1);
        }
        for (unsigned len = 0; len <= sizeof(msg); len++) {
            active_backend = PQ_BACKEND_PORTABLE;
            pq_sha256(msg, len, ref);
            active_backend = PQ_BACKEND_OPENSSL;
            pq_sha256(msg, len, d);
            if (memcmp(d, ref, 32) != 0) {
                active_backend = saved;
                return 100 + (int)len;
            }
        }
        active_backend = saved;
    }
    return 0;
}
