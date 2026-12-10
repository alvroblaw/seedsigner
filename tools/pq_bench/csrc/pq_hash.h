/*
 * pq_hash.h - SHA-256 backend selection and instrumentation for pq_bench.
 *
 * Every scheme in this module funnels its SHA-256 work through
 * sha2_256_compress() (slh_dsa/sha2_256.c).  pq_hash.c implements that symbol
 * as a dispatcher, so the compression function can be switched at runtime:
 *
 *   PQ_BACKEND_PORTABLE  slhdsa-c portable C (always available)
 *   PQ_BACKEND_OPENSSL   OpenSSL SHA256_Transform, loaded with dlopen() from
 *                        libcrypto; on 32-bit ARM this is OpenSSL's
 *                        hand-written sha256-armv4 assembly.
 *
 * The dispatcher also counts compressions, which gives a device-independent
 * measure of the work each operation does.
 */
#ifndef PQBENCH_PQ_HASH_H
#define PQBENCH_PQ_HASH_H

#include <stddef.h>
#include <stdint.h>

#define PQ_BACKEND_PORTABLE 0
#define PQ_BACKEND_OPENSSL  1

void sha2_256_compress_c(void *v);

void pq_memzero(void *p, size_t len);

#endif
