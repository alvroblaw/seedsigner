/*
 * pqbench.h - flat C ABI of libpqbench, consumed from Python through ctypes.
 *
 * All buffers are caller-allocated.  Functions returning int use 1 for
 * success / valid signature and 0 for failure, unless noted otherwise.
 */
#ifndef PQBENCH_PQBENCH_H
#define PQBENCH_PQBENCH_H

#include <stddef.h>
#include <stdint.h>

#define PQ_API __attribute__((visibility("default")))

#define PQ_SEED_LEN        32U
#define PQ_SLH_SK_LEN      64U
#define PQ_SLH_PK_LEN      32U
#define PQ_SHRINCS_SK_LEN  96U
#define PQ_SHRINCS_PK_LEN  32U

/* Library / backend */
PQ_API const char *pq_version(void);
PQ_API int pq_backend_available(int backend);
PQ_API int pq_backend_set(int backend);          /* 1 ok, 0 unavailable */
PQ_API int pq_backend_get(void);
PQ_API uint64_t pq_compress_count(void);
PQ_API void pq_compress_count_reset(void);
PQ_API void pq_sha256(const uint8_t *in, size_t len, uint8_t out[32]);
PQ_API void pq_sha256_bench(uint32_t iters, uint32_t msg_len, uint8_t out[32]);
PQ_API int pq_selftest(void);                     /* 0 ok, else failing case number */

/* 1 & 2: SLH-DSA-SHA2-128s (standard=1) and reduced SPHINCS+ 2^40 (standard=0) */
PQ_API size_t pq_slh_sig_len(int standard);
PQ_API void pq_slh_keygen(const uint8_t seed[32], int standard, uint8_t sk[64], uint8_t pk[32]);
PQ_API size_t pq_slh_sign(const uint8_t sk[64], const uint8_t *msg, size_t msg_len,
                          int standard, uint8_t *sig);
PQ_API int pq_slh_verify(const uint8_t pk[32], const uint8_t *msg, size_t msg_len,
                         const uint8_t *sig, size_t sig_len, int standard);

/* 3 & 4: SHRINCS stateful (UXMSS) part, -L (w=4, L=64) and -B (w=256, L=16) */
PQ_API void pq_shrincs_l_keygen(const uint8_t seed[32], uint8_t sk[96], uint8_t pk[32]);
PQ_API uint32_t pq_shrincs_l_max_sig_len(void);
PQ_API int pq_shrincs_l_sign(const uint8_t sk[96], uint32_t *q_inout, const uint8_t *msg,
                             uint32_t msg_len, uint32_t swn, uint8_t *sig, uint32_t *sig_len);
PQ_API int pq_shrincs_l_verify(const uint8_t pk[32], const uint8_t *msg, uint32_t msg_len,
                               const uint8_t *sig, uint32_t sig_len, uint32_t swn);
PQ_API void pq_shrincs_b_keygen(const uint8_t seed[32], uint8_t sk[96], uint8_t pk[32]);
PQ_API uint32_t pq_shrincs_b_max_sig_len(void);
PQ_API int pq_shrincs_b_sign(const uint8_t sk[96], uint32_t *q_inout, const uint8_t *msg,
                             uint32_t msg_len, uint32_t swn, uint8_t *sig, uint32_t *sig_len);
PQ_API int pq_shrincs_b_verify(const uint8_t pk[32], const uint8_t *msg, uint32_t msg_len,
                               const uint8_t *sig, uint32_t sig_len, uint32_t swn);

/* 5: XMSS 2^10, Blockstream OID 0x000000ff (SHA-256, n=16, w=16, h=10, WOTS+C) */
PQ_API size_t pq_xmss_sk_len(void);
PQ_API size_t pq_xmss_pk_len(void);
PQ_API size_t pq_xmss_sig_len(void);
PQ_API int pq_xmss_keygen(const uint8_t seed[32], uint8_t *sk, uint8_t *pk);
PQ_API int pq_xmss_sign(uint8_t *sk_inout, const uint8_t *msg, size_t msg_len,
                        uint8_t *sig, size_t *sig_len);
PQ_API int pq_xmss_verify(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len);

#endif
