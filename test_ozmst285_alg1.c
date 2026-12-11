#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/params.h>
#include "ozmst285_alg1.h"

int main(int argc, char **argv)
{
    static const unsigned char message[] =
        "funksiyaxeshirovaniyainformasionnayatexnologiyakriptograficheska";
    /* Annex A-compatible interpretation of the four-bit table.
     * The PDF prints decimal 10..15 in seven cells of its hexadecimal table. */
    unsigned char table[256] = {
        5, 13, 6, 11, 1, 10, 15, 8, 0, 4, 7, 9, 2, 12, 3, 14,
        8, 7, 2, 14, 15, 3, 11, 6, 1, 12, 13, 10, 5, 4, 9, 0,
        14, 2, 13, 4, 12, 7, 1, 11, 6, 9, 0, 5, 3, 10, 8, 15,
        0, 14, 9, 12, 3, 13, 7, 4, 15, 6, 5, 1, 11, 2, 10, 8,
        3, 10, 7, 2, 4, 12, 9, 1, 14, 13, 15, 8, 0, 5, 11, 6,
        2, 3, 1, 8, 0, 14, 5, 9, 12, 11, 6, 7, 10, 15, 13, 4,
        10, 4, 14, 15, 9, 5, 8, 2, 11, 0, 1, 3, 12, 6, 7, 13,
        11, 9, 10, 1, 6, 4, 13, 15, 3, 5, 14, 0, 8, 7, 2, 12,
        1, 0, 3, 7, 13, 11, 10, 12, 9, 14, 4, 6, 15, 8, 5, 2,
        4, 8, 11, 9, 14, 6, 2, 5, 10, 3, 12, 15, 7, 13, 0, 1,
        9, 12, 15, 0, 2, 1, 14, 10, 5, 8, 11, 13, 4, 3, 6, 7,
        6, 11, 8, 13, 7, 9, 0, 3, 4, 15, 10, 2, 14, 1, 12, 5,
        15, 1, 0, 5, 10, 8, 3, 7, 13, 2, 9, 12, 6, 14, 4, 11,
        12, 5, 4, 10, 11, 2, 6, 13, 8, 7, 3, 14, 1, 0, 15, 9,
        7, 15, 12, 6, 5, 0, 4, 14, 2, 10, 8, 11, 13, 9, 1, 3,
        13, 6, 5, 3, 8, 15, 12, 0, 7, 1, 2, 4, 9, 11, 14, 10
    };
    unsigned char *key = OPENSSL_hexstr2buf(
        "c86ed4b2756df1cd6b6eca81d441809221ab81bba0c7c15044be8feb934f95a2", NULL);
    unsigned char *expected = OPENSSL_hexstr2buf(
        "55394f2d84fccd4d8d01d8fef756cd657ebecc3f96f81e5207767447de66e2b6", NULL);
    unsigned char out[32];
    int ok = key != NULL && expected != NULL
        && ozmst285_alg1_256(message, sizeof(message) - 1, key, table, out)
        && memcmp(out, expected, sizeof(out)) == 0;

    if (ok && argc == 2) {
        OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
        OSSL_PROVIDER *provider = NULL;
        EVP_MD *md = NULL;
        EVP_MD_CTX *ctx = EVP_MD_CTX_new(), *copy = EVP_MD_CTX_new();
        unsigned int size = 0;
        OSSL_PARAM params[] = {
            OSSL_PARAM_octet_string("ozmst-hash-key", key, 32),
            OSSL_PARAM_octet_string("ozmst-compression", table, 256),
            OSSL_PARAM_END
        };
        ok = libctx != NULL && ctx != NULL && copy != NULL
            && OSSL_PROVIDER_set_default_search_path(libctx, argv[1])
            && (provider = OSSL_PROVIDER_load(libctx, "ozmstprov")) != NULL
            && (md = EVP_MD_fetch(libctx, "OZMST285-ALG1-256-EXPLICIT", NULL)) != NULL
            && EVP_DigestInit_ex2(ctx, md, NULL) == 0
            && EVP_DigestInit_ex2(ctx, md, params) == 1
            && EVP_DigestUpdate(ctx, message, 17) == 1
            && EVP_MD_CTX_copy_ex(copy, ctx) == 1
            && EVP_DigestUpdate(ctx, message + 17, sizeof(message) - 18) == 1
            && EVP_DigestFinal_ex(ctx, out, &size) == 1
            && size == 32 && memcmp(out, expected, 32) == 0
            && EVP_DigestUpdate(copy, message + 17, sizeof(message) - 18) == 1
            && EVP_DigestFinal_ex(copy, out, &size) == 1
            && size == 32 && memcmp(out, expected, 32) == 0;
        EVP_MD_CTX_free(ctx);
        EVP_MD_CTX_free(copy);
        EVP_MD_free(md);
        OSSL_PROVIDER_unload(provider);
        OSSL_LIB_CTX_free(libctx);
    }

    if (ok) {
        table[0] = 16;
        ok = !ozmst285_alg1_256(message, sizeof(message) - 1, key, table, out);
        table[0] = 5;
        key[0] |= 1;
        ok = ok && !ozmst285_alg1_256(message, sizeof(message) - 1, key, table, out);
    }
    OPENSSL_free(key);
    OPENSSL_free(expected);
    if (!ok)
        fprintf(stderr, "O'zMSt 285 algorithm 1 Annex A test failed\n");
    return ok ? 0 : 1;
}
