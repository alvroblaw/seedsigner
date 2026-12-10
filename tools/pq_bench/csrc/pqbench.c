/*
 * pqbench.c - SLH-DSA / SPHINCS+ 2^40 / XMSS entry points of libpqbench.
 *
 * Experimental benchmark code.  Not for production key material: there is no
 * state persistence for the stateful schemes and no side-channel hardening.
 *
 * Seed handling matches Coldcard's pqbench module so that both produce
 * bit-identical keys and signatures for the same 32-byte seed:
 *   SHA-512(seed32) -> 64 bytes of key material per scheme.
 */
#include <stdlib.h>
#include <string.h>

#include "pq_hash.h"
#include "pqbench.h"
#include "slh_dsa/sha2_api.h"
#include "slh_dsa/slh_dsa.h"
#include "slh_dsa/slh_param.h"
#include "xmss/params.h"
#include "xmss/xmss_commons.h"
#include "xmss/xmss_core.h"

#define PQ_XMSS_OID 0x000000ffU

PQ_API const char *pq_version(void)
{
    return "seedsigner-pq-bench 0.1.0";
}

/* ---------------------------------------------------------------------------
 * 1 & 2. SLH-DSA-SHA2-128s (FIPS 205) and reduced SPHINCS+ 2^40
 * ------------------------------------------------------------------------- */

static void slh_params(slh_param_t *prm, int standard)
{
    *prm = slh_dsa_sha2_128s;
    if (!standard) {
        /* Blockstream's "SPHINCS+ 2^40": 2^40 signatures, 5,776-byte signature. */
        prm->alg_id = "SPHINCS+-2^40";
        prm->h = 45;
        prm->d = 5;
        prm->hp = 9;
        prm->a = 13;
        prm->k = 10;
        prm->lg_w = 4;
    }
}

PQ_API size_t pq_slh_sig_len(int standard)
{
    slh_param_t prm;
    slh_params(&prm, standard);
    return slh_sig_sz(&prm);
}

PQ_API void pq_slh_keygen(const uint8_t seed[32], int standard, uint8_t sk[64], uint8_t pk[32])
{
    slh_param_t prm;
    uint8_t ext[64];
    slh_params(&prm, standard);
    sha2_512(ext, seed, 32);
    slh_keygen_internal(sk, pk, ext, ext + 16, ext + 32, &prm);
    pq_memzero(ext, sizeof(ext));
}

/* Deterministic signing (no addrnd), pure mode with empty context. */
PQ_API size_t pq_slh_sign(const uint8_t sk[64], const uint8_t *msg, size_t msg_len,
                          int standard, uint8_t *sig)
{
    slh_param_t prm;
    slh_params(&prm, standard);
    return slh_sign(sig, msg, msg_len, NULL, 0, sk, NULL, &prm, NULL, NULL);
}

PQ_API int pq_slh_verify(const uint8_t pk[32], const uint8_t *msg, size_t msg_len,
                         const uint8_t *sig, size_t sig_len, int standard)
{
    slh_param_t prm;
    slh_params(&prm, standard);
    return slh_verify(msg, msg_len, sig, sig_len, NULL, 0, pk, &prm) == 1;
}

/* ---------------------------------------------------------------------------
 * 5. XMSS 2^10 (Blockstream OID 0x000000ff, WOTS+C)
 *    sk/pk are returned with the 4-byte big-endian OID prefix.
 * ------------------------------------------------------------------------- */

static int xmss_params_get(xmss_params *params)
{
    return xmss_parse_oid(params, PQ_XMSS_OID) == 0;
}

static void put_oid(uint8_t *out)
{
    for (unsigned i = 0; i < XMSS_OID_LEN; i++) {
        out[XMSS_OID_LEN - i - 1] = (uint8_t)(PQ_XMSS_OID >> (8 * i));
    }
}

static int has_oid(const uint8_t *in)
{
    uint8_t want[XMSS_OID_LEN];
    put_oid(want);
    return memcmp(in, want, XMSS_OID_LEN) == 0;
}

PQ_API size_t pq_xmss_sk_len(void)
{
    xmss_params p;
    return xmss_params_get(&p) ? XMSS_OID_LEN + (size_t)p.sk_bytes : 0;
}

PQ_API size_t pq_xmss_pk_len(void)
{
    xmss_params p;
    return xmss_params_get(&p) ? XMSS_OID_LEN + (size_t)p.pk_bytes : 0;
}

PQ_API size_t pq_xmss_sig_len(void)
{
    xmss_params p;
    return xmss_params_get(&p) ? (size_t)p.sig_bytes : 0;
}

PQ_API int pq_xmss_keygen(const uint8_t seed[32], uint8_t *sk, uint8_t *pk)
{
    xmss_params p;
    uint8_t ext[64];
    if (!xmss_params_get(&p)) {
        return 0;
    }
    put_oid(sk);
    put_oid(pk);
    sha2_512(ext, seed, 32);
    int rc = xmssmt_core_seed_keypair(&p, pk + XMSS_OID_LEN, sk + XMSS_OID_LEN, ext, NULL, NULL);
    pq_memzero(ext, sizeof(ext));
    return rc == 0;
}

/* Signs with the index stored in sk and advances it in place. */
PQ_API int pq_xmss_sign(uint8_t *sk_inout, const uint8_t *msg, size_t msg_len,
                        uint8_t *sig, size_t *sig_len)
{
    xmss_params p;
    if (!xmss_params_get(&p) || !has_oid(sk_inout)) {
        return 0;
    }
    size_t sm_cap = (size_t)p.sig_bytes + msg_len;
    uint8_t *sm = malloc(sm_cap);
    if (sm == NULL) {
        return 0;
    }
    unsigned long long smlen = 0;
    int rc = xmss_core_sign(&p, sk_inout + XMSS_OID_LEN, sm, &smlen, msg, msg_len, NULL, NULL);
    if (rc == 0 && smlen == sm_cap) {
        memcpy(sig, sm, p.sig_bytes);
        *sig_len = p.sig_bytes;
    }
    free(sm);
    return rc == 0 && smlen == sm_cap;
}

PQ_API int pq_xmss_verify(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len)
{
    xmss_params p;
    if (!xmss_params_get(&p) || !has_oid(pk) || sig_len != p.sig_bytes) {
        return 0;
    }
    size_t smlen = sig_len + msg_len;
    uint8_t *sm = malloc(smlen);
    uint8_t *m = malloc(smlen);
    int ok = 0;
    if (sm != NULL && m != NULL) {
        unsigned long long mlen = 0;
        memcpy(sm, sig, sig_len);
        memcpy(sm + sig_len, msg, msg_len);
        ok = xmss_core_sign_open(&p, m, &mlen, sm, smlen, pk + XMSS_OID_LEN) == 0 &&
             mlen == msg_len;
    }
    free(sm);
    free(m);
    return ok;
}
