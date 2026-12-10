/* compat/rand.h - trezor-crypto random_buffer() backed by the Linux kernel CSPRNG. */
#ifndef PQBENCH_COMPAT_RAND_H
#define PQBENCH_COMPAT_RAND_H

#include <stddef.h>
#include <stdint.h>

void random_buffer(uint8_t *buf, size_t len);

#endif
