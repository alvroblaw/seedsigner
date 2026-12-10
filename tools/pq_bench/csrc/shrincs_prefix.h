/*
 * shrincs_prefix.h - give each SHRINCS parameter set its own symbol namespace.
 *
 * SHRINCS selects W/L/HSF at compile time (constants.h), so SHRINCS-L and
 * SHRINCS-B are built as two separate translation units (shrincs_l.c and
 * shrincs_b.c).  Before including the vendored sources, the unit defines
 * PQ_SHRINCS_PFX (for example sl_ or sb_) and includes this header, which
 * renames every external symbol so both sets can live in one shared library.
 */
#ifndef PQ_SHRINCS_PFX
#error "define PQ_SHRINCS_PFX before including shrincs_prefix.h"
#endif

#define PQ_SHRINCS_CAT2(a, b) a##b
#define PQ_SHRINCS_CAT(a, b)  PQ_SHRINCS_CAT2(a, b)
#define PQ_SHRINCS_NAME(sym)  PQ_SHRINCS_CAT(PQ_SHRINCS_PFX, sym)

#define base_w                     PQ_SHRINCS_NAME(base_w)
#define chain                      PQ_SHRINCS_NAME(chain)
#define extract_bits               PQ_SHRINCS_NAME(extract_bits)
#define generate_random_bytes      PQ_SHRINCS_NAME(generate_random_bytes)
#define parse_idx                  PQ_SHRINCS_NAME(parse_idx)
#define pors_auth_path             PQ_SHRINCS_NAME(pors_auth_path)
#define pors_grind                 PQ_SHRINCS_NAME(pors_grind)
#define pors_msg_to_indices        PQ_SHRINCS_NAME(pors_msg_to_indices)
#define pors_octopus               PQ_SHRINCS_NAME(pors_octopus)
#define pors_pk_from_sig           PQ_SHRINCS_NAME(pors_pk_from_sig)
#define pors_sign                  PQ_SHRINCS_NAME(pors_sign)
#define pors_sk_gen                PQ_SHRINCS_NAME(pors_sk_gen)
#define pors_treehash              PQ_SHRINCS_NAME(pors_treehash)
#define prf_msg                    PQ_SHRINCS_NAME(prf_msg)
#define setChainAddress            PQ_SHRINCS_NAME(setChainAddress)
#define setHashAddress             PQ_SHRINCS_NAME(setHashAddress)
#define setKeyPairAddress          PQ_SHRINCS_NAME(setKeyPairAddress)
#define setLayerAddress            PQ_SHRINCS_NAME(setLayerAddress)
#define setTreeAddress             PQ_SHRINCS_NAME(setTreeAddress)
#define setTreeHeight              PQ_SHRINCS_NAME(setTreeHeight)
#define setTreeIndex               PQ_SHRINCS_NAME(setTreeIndex)
#define setTypeAndClear            PQ_SHRINCS_NAME(setTypeAndClear)
#define sha256_add_to_ctx          PQ_SHRINCS_NAME(sha256_add_to_ctx)
#define sha256_finalize            PQ_SHRINCS_NAME(sha256_finalize)
#define sha256_finalize_32         PQ_SHRINCS_NAME(sha256_finalize_32)
#define shrincs_key_gen            PQ_SHRINCS_NAME(shrincs_key_gen)
#define shrincs_restore            PQ_SHRINCS_NAME(shrincs_restore)
#define shrincs_sign_stateful      PQ_SHRINCS_NAME(shrincs_sign_stateful)
#define shrincs_sign_stateless     PQ_SHRINCS_NAME(shrincs_sign_stateless)
#define shrincs_verify             PQ_SHRINCS_NAME(shrincs_verify)
#define shrincs_verify_stateful    PQ_SHRINCS_NAME(shrincs_verify_stateful)
#define shrincs_verify_stateless   PQ_SHRINCS_NAME(shrincs_verify_stateless)
#define uint32_arr_have            PQ_SHRINCS_NAME(uint32_arr_have)
#define uxmss_auth_path            PQ_SHRINCS_NAME(uxmss_auth_path)
#define uxmss_pk_from_sig          PQ_SHRINCS_NAME(uxmss_pk_from_sig)
#define uxmss_root                 PQ_SHRINCS_NAME(uxmss_root)
#define uxmss_sign                 PQ_SHRINCS_NAME(uxmss_sign)
#define uxmss_treehash             PQ_SHRINCS_NAME(uxmss_treehash)
#define wots_digest                PQ_SHRINCS_NAME(wots_digest)
#define wots_grind                 PQ_SHRINCS_NAME(wots_grind)
#define wots_pk_from_sig           PQ_SHRINCS_NAME(wots_pk_from_sig)
#define wots_pk_gen                PQ_SHRINCS_NAME(wots_pk_gen)
#define wots_sign                  PQ_SHRINCS_NAME(wots_sign)
#define xmss_auth_path             PQ_SHRINCS_NAME(xmss_auth_path)
#define xmss_pk_from_sig           PQ_SHRINCS_NAME(xmss_pk_from_sig)
#define xmss_root                  PQ_SHRINCS_NAME(xmss_root)
#define xmss_sign                  PQ_SHRINCS_NAME(xmss_sign)
#define xmss_treehash              PQ_SHRINCS_NAME(xmss_treehash)
