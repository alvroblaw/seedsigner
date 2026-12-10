/*
 * compat/sha2.h - trezor-crypto style SHA-2 API mapped onto the slhdsa-c core.
 *
 * The vendored SHRINCS and XMSS sources were written against trezor-crypto's
 * <sha2.h>.  Routing them through the same sha2_256_t engine that SLH-DSA uses
 * means every scheme shares one SHA-256 compression function, which pq_hash.c
 * can switch between the portable C and OpenSSL backends at runtime.
 */
#ifndef PQBENCH_COMPAT_SHA2_H
#define PQBENCH_COMPAT_SHA2_H

#include <stddef.h>
#include <stdint.h>
#include "../slh_dsa/sha2_api.h"

#define SHA256_BLOCK_LENGTH   64
#define SHA256_DIGEST_LENGTH  32
#define SHA512_DIGEST_LENGTH  64

typedef sha2_256_t SHA256_CTX;

static inline void sha256_Init(SHA256_CTX *ctx) { sha2_256_init(ctx); }
static inline void sha256_Update(SHA256_CTX *ctx, const uint8_t *data, size_t len)
{
    sha2_256_update(ctx, data, len);
}
static inline void sha256_Final(SHA256_CTX *ctx, uint8_t digest[SHA256_DIGEST_LENGTH])
{
    sha2_256_final(ctx, digest);
}
static inline void sha256_Raw(const uint8_t *data, size_t len, uint8_t digest[SHA256_DIGEST_LENGTH])
{
    sha2_256(digest, data, len);
}
static inline void sha512_Raw(const uint8_t *data, size_t len, uint8_t digest[SHA512_DIGEST_LENGTH])
{
    sha2_512(digest, data, len);
}

#endif
