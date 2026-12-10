/* compat/byte_order.h - trezor-crypto REVERSE32/REVERSE64 for little-endian hosts. */
#ifndef PQBENCH_COMPAT_BYTE_ORDER_H
#define PQBENCH_COMPAT_BYTE_ORDER_H

#include <stdint.h>

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "pq_bench assumes a little-endian target (ARM and x86 Linux are little-endian)"
#endif

#define REVERSE32(w, x) do { (x) = __builtin_bswap32((uint32_t)(w)); } while (0)
#define REVERSE64(w, x) do { (x) = __builtin_bswap64((uint64_t)(w)); } while (0)

#endif
