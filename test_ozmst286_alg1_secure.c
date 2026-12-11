/* SPDX-License-Identifier: Apache-2.0 */
/* Exercise the existing complete corpus/contracts with the secure heap active. */
#define main ozmst286_alg1_corpus_main
#include "test_ozmst286_alg1.c"
#undef main

int main(int argc, char **argv)
{
    int result;
    if (CRYPTO_secure_malloc_init(1024 * 1024, 32) == 0) {
        fputs("Unable to initialize OpenSSL secure heap\n", stderr);
        return 1;
    }
    result = ozmst286_alg1_corpus_main(argc, argv);
    if (CRYPTO_secure_used() != 0 || !CRYPTO_secure_malloc_done()) {
        fputs("Algorithm 1 retained secure-heap allocations\n", stderr);
        return 1;
    }
    if (result == 0)
        puts("Algorithm 1 secure-heap corpus and teardown passed");
    return result;
}
