/*
 * shrincs_unit.h - one SHRINCS parameter set compiled as a single unit.
 *
 * Include from a .c file that first defines:
 *   SHRINCS_L or SHRINCS_B   parameter set (see shrincs/constants.h)
 *   PQ_SHRINCS_PFX           internal symbol prefix, e.g. sl_
 *   PQ_SHRINCS_API(sym)      exported name, e.g. pq_shrincs_l_##sym
 *
 * Only the stateful UXMSS part of SHRINCS is benchmarked, as in Blockstream's
 * and Coldcard's benchmarks.  Key derivation matches Coldcard's pqbench module
 * so both implementations produce identical keys and signatures:
 *
 *   SHA-512(seed32) = sk_seed[16] || sk_prf[16] || pk_seed[16] || unused[16]
 *   pk_sl           = 0^16  (stateless half not generated)
 *   pk_root         = H(pk_seed-block || ADRS(ROOT) || pk_sf || pk_sl)
 */
#include <string.h>

#include "shrincs_prefix.h"

#include "shrincs/address.c"
#include "shrincs/hash.c"
#include "shrincs/wots_c.c"
#include "shrincs/uxmss.c"
#include "shrincs/xmss.c"
#include "shrincs/pors_fp.c"
#include "shrincs/shrincs.c"

#include "pq_hash.h"
#include "pqbench.h"

/* Stateful signature: sl[N] || WOTS+C sig || min(q, HSF) auth nodes. */
static uint32_t PQ_SHRINCS_API(sig_len_for_q)(uint32_t q)
{
    return N + WOTS_SIGN_LEN + (q > HSF ? HSF : q) * N;
}

static void PQ_SHRINCS_API(seed_ctx)(SHA256_CTX *ctx, const uint8_t *pk_seed)
{
    uint8_t zeros[48] = {0};
    sha256_Init(ctx);
    sha256_add_to_ctx(ctx, pk_seed, N);
    sha256_add_to_ctx(ctx, zeros, sizeof(zeros));
}

PQ_API void PQ_SHRINCS_API(keygen)(const uint8_t seed32[32],
                                   uint8_t sk_out[PQ_SHRINCS_SK_LEN],
                                   uint8_t pk_out[PQ_SHRINCS_PK_LEN])
{
    uint8_t ext[64];
    sha2_512(ext, seed32, 32);

    const uint8_t *sk_seed = ext;
    const uint8_t *sk_prf = ext + N;
    const uint8_t *pk_seed = ext + 2 * N;

    SHA256_CTX hash_ctx;
    PQ_SHRINCS_API(seed_ctx)(&hash_ctx, pk_seed);

    uint8_t adrs[32] = {0};
    uint8_t pk_sf[N];
    uxmss_root(sk_seed, &hash_ctx, adrs, pk_sf);

    uint8_t pk_sl[N] = {0};
    uint8_t pk_root[N];
    setLayerAddress(adrs, 0);
    setTreeAddress(adrs, 0, 0);
    setTypeAndClear(adrs, ROOT);
    SHA256_CTX ctx = hash_ctx;
    sha256_add_to_ctx(&ctx, adrs, 32);
    sha256_add_to_ctx(&ctx, pk_sf, N);
    sha256_add_to_ctx(&ctx, pk_sl, N);
    sha256_finalize(&ctx, pk_root);

    memcpy(sk_out + 0 * N, sk_seed, N);
    memcpy(sk_out + 1 * N, sk_prf, N);
    memcpy(sk_out + 2 * N, pk_sf, N);
    memcpy(sk_out + 3 * N, pk_sl, N);
    memcpy(sk_out + 4 * N, pk_seed, N);
    memcpy(sk_out + 5 * N, pk_root, N);

    memcpy(pk_out + 0 * N, pk_seed, N);
    memcpy(pk_out + 1 * N, pk_root, N);

    pq_memzero(ext, sizeof(ext));
}

PQ_API uint32_t PQ_SHRINCS_API(max_sig_len)(void)
{
    return MAX_SF_SIZE;
}

/*
 * Sign with leaf q (0-based count of signatures already made); on success the
 * next q is written back.  Returns 1 on success, 0 on failure (state exhausted).
 */
PQ_API int PQ_SHRINCS_API(sign)(const uint8_t sk_in[PQ_SHRINCS_SK_LEN], uint32_t *q_inout,
                                const uint8_t *msg, uint32_t msg_len, uint32_t swn,
                                uint8_t *sig_out, uint32_t *sig_len_out)
{
    SecretKey sk;
    memcpy(sk.seed, sk_in + 0 * N, N);
    memcpy(sk.prf, sk_in + 1 * N, N);
    memcpy(sk.sf, sk_in + 2 * N, N);
    memcpy(sk.sl, sk_in + 3 * N, N);
    memcpy(sk.pk.seed, sk_in + 4 * N, N);
    memcpy(sk.pk.root, sk_in + 5 * N, N);

    State st;
    st.q = *q_inout;
    st.valid = 1;

    uint32_t ok = shrincs_sign_stateful(msg, msg_len, &sk, &st, sig_out, swn, NULL, NULL);
    pq_memzero(&sk, sizeof(sk));
    if (!ok) {
        return 0;
    }
    *q_inout = st.q;
    *sig_len_out = PQ_SHRINCS_API(sig_len_for_q)(st.q);
    return 1;
}

PQ_API int PQ_SHRINCS_API(verify)(const uint8_t pk_in[PQ_SHRINCS_PK_LEN],
                                  const uint8_t *msg, uint32_t msg_len,
                                  const uint8_t *sig, uint32_t sig_len, uint32_t swn)
{
    /* The vendored verifier trusts sig_len; reject malformed lengths here. */
    if (sig_len < N + WOTS_SIGN_LEN + N || sig_len > MAX_SF_SIZE ||
        (sig_len - N - WOTS_SIGN_LEN) % N != 0) {
        return 0;
    }
    PublicKey pk;
    memcpy(pk.seed, pk_in, N);
    memcpy(pk.root, pk_in + N, N);
    return shrincs_verify_stateful(msg, msg_len, sig, sig_len, &pk, swn) ? 1 : 0;
}
