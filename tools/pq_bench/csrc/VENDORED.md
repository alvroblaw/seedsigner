# Vendored sources

The algorithm code is the same code Blockstream used for its hardware-wallet
benchmark ("Are hardware wallets ready to produce post-quantum signatures?",
2026-08-19), and that Coldcard vendored in Coldcard/firmware#882. It is taken
unmodified from the Trezor benchmark fork, except for the one patch listed below.

| Directory  | Origin | Upstream | License |
|------------|--------|----------|---------|
| `shrincs/` | DmitriiKJ/trezor-firmware@3348cdb `crypto/shrincs` | BlockstreamResearch/shrincs-c | **none published**; see note |
| `slh_dsa/` | DmitriiKJ/trezor-firmware@3348cdb `crypto/slh_dsa` (SHA-2 subset) | pq-code-package/slhdsa-c | Apache-2.0 OR ISC OR MIT (`slh_dsa/LICENSE`) |
| `xmss/`    | DmitriiKJ/trezor-firmware@3348cdb `crypto/xmss` (adds OID 0x000000ff, WOTS+C) | XMSS/xmss-reference | CC0-1.0 (`xmss/LICENSE`) |

The Trezor fork lives on branch `feature/shrincs` of
https://github.com/DmitriiKJ/trezor-firmware.

**License note:** neither BlockstreamResearch/shrincs-c nor the Trezor fork's
`crypto/shrincs` directory carries a license file. This benchmark-only branch
vendors it as Coldcard's branch does. That must be settled with Blockstream
before any of this code could be merged.

## Local patches

1. `slh_dsa/sha2_256.c`: renamed `sha2_256_compress()` to `sha2_256_compress_c()`.
   `pq_hash.c` now defines `sha2_256_compress()` as a dispatcher that counts
   compressions and selects the portable C or OpenSSL backend. Every scheme,
   SHRINCS and XMSS included through `compat/sha2.h`, uses this function.

Everything else in `csrc/` (`compat/`, `pq_hash.*`, `pqbench.*`, `shrincs_*`)
is new SeedSigner glue code under the repository's MIT license.

## Updating

    T=<trezor-firmware checkout at feature/shrincs>/crypto
    cp $T/shrincs/* shrincs/
    cp $T/slh_dsa/{cbmc.h,plat_local.h,sha2_256.c,sha2_512.c,sha2_api.h,slh_adrs.h,slh_dsa.c,slh_dsa.h,slh_param.h,slh_sha2.c,slh_sys.h,slh_var.h} slh_dsa/
    cp $T/xmss/{fips202,hash,hash_address,params,randombytes,utils,wots,xmss,xmss_commons,xmss_core}.[ch] xmss/
    # re-apply patch 1, then: make && python3 ../pq_bench.py selftest
