#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#include "gost89.h"

static void rows_to_sbox(unsigned char sbox[128],
                         const gost_subst_block *table)
{
    const unsigned char *rows[8] = {
        table->k1, table->k2, table->k3, table->k4,
        table->k5, table->k6, table->k7, table->k8
    };
    size_t i;
    for (i = 0; i < 8; ++i)
        memcpy(sbox + 16 * i, rows[i], 16);
}

static int digest_message(EVP_MD *md, const unsigned char *message,
                          size_t message_len, unsigned char sbox[128],
                          unsigned char out[32], int split)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string("ozmst-sbox", sbox, 128),
        OSSL_PARAM_END
    };
    unsigned int out_len = 0;
    int ok = ctx != NULL
        && EVP_DigestInit_ex2(ctx, md, params) == 1
        && EVP_DigestUpdate(ctx, message, split ? 17 : message_len) == 1
        && (!split || EVP_DigestUpdate(ctx, message + 17,
                                       message_len - 17) == 1)
        && EVP_DigestFinal_ex(ctx, out, &out_len) == 1
        && out_len == 32;
    EVP_MD_CTX_free(ctx);
    return ok;
}

int main(void)
{
    static const unsigned char message[] = "This is message, length=32 bytes";
    static const unsigned char expected[32] = {
        0xb1, 0xc4, 0x66, 0xd3, 0x75, 0x19, 0xb8, 0x2e,
        0x83, 0x19, 0x81, 0x9f, 0xf3, 0x25, 0x95, 0xe0,
        0x47, 0xa2, 0x8c, 0xb6, 0xf8, 0x3e, 0xff, 0x1c,
        0x69, 0x16, 0xa8, 0x15, 0xa6, 0x37, 0xff, 0xfa
    };
    static const unsigned char second[] =
        "Suppose the original message has length = 50 bytes";
    static const unsigned char second_expected[32] = {
        0x47, 0x1a, 0xba, 0x57, 0xa6, 0x0a, 0x77, 0x0d,
        0x3a, 0x76, 0x13, 0x06, 0x35, 0xc1, 0xfb, 0xea,
        0x4e, 0xf1, 0x4d, 0xe5, 0x1f, 0x78, 0xb4, 0xae,
        0x57, 0xdd, 0x89, 0x3b, 0x62, 0xf5, 0x52, 0x08
    };
    const char *provider_name = getenv("OZMST_TEST_PROVIDER");
    OSSL_PROVIDER *provider = OSSL_PROVIDER_load(NULL, provider_name == NULL
        ? "gostprov" : provider_name);
    EVP_MD *md = NULL;
    EVP_MD_CTX *ctx = NULL, *copy = NULL;
    unsigned char sbox[128], alternate[128], out[32], copied[32];
    unsigned int out_len = 0;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string("ozmst-sbox", sbox, sizeof(sbox)),
        OSSL_PARAM_END
    };
    OSSL_PARAM short_params[] = {
        OSSL_PARAM_octet_string("ozmst-sbox", sbox, 127),
        OSSL_PARAM_END
    };
    int ok = 0;

    if (provider == NULL)
        goto done;
    md = EVP_MD_fetch(NULL, "OZMST285-ALG2-EXPLICIT", NULL);
    if (md == NULL)
        goto done;
    rows_to_sbox(sbox, &GostR3411_94_TestParamSet);
    if (!digest_message(md, message, sizeof(message) - 1, sbox, out, 0)
        || memcmp(out, expected, 32) != 0
        || !digest_message(md, second, sizeof(second) - 1, sbox, out, 1)
        || memcmp(out, second_expected, 32) != 0)
        goto done;

    ctx = EVP_MD_CTX_new();
    copy = EVP_MD_CTX_new();
    if (ctx == NULL || copy == NULL
        || EVP_DigestInit_ex2(ctx, md, params) != 1
        || EVP_DigestUpdate(ctx, second, 17) != 1
        || EVP_MD_CTX_copy_ex(copy, ctx) != 1
        || EVP_DigestUpdate(ctx, second + 17, sizeof(second) - 18) != 1
        || EVP_DigestUpdate(copy, second + 17, sizeof(second) - 18) != 1
        || EVP_DigestFinal_ex(ctx, out, &out_len) != 1
        || out_len != 32 || memcmp(out, second_expected, 32) != 0
        || EVP_DigestFinal_ex(copy, copied, &out_len) != 1
        || out_len != 32 || memcmp(copied, second_expected, 32) != 0)
        goto done;

    EVP_MD_CTX_reset(ctx);
    if (EVP_DigestInit_ex2(ctx, md, NULL) == 1
        || EVP_DigestInit_ex2(ctx, md, short_params) == 1)
        goto done;
    sbox[0] = 16;
    if (EVP_DigestInit_ex2(ctx, md, params) == 1)
        goto done;
    rows_to_sbox(alternate, &GostR3411_94_CryptoProParamSet);
    if (!digest_message(md, message, sizeof(message) - 1,
                        alternate, out, 0)
        || memcmp(out, expected, 32) == 0)
        goto done;
    {
        unsigned int legacy = 0, bad = 2;
        static const unsigned char prior_expected[32] = {0x3f, 0x25, 0xbc, 0x1f, 0xbb, 0xce, 0x27, 0xca, 0x10, 0xfb, 0x19, 0x58, 0xf3, 0x19, 0x47, 0x3a, 0xe7, 0xe1, 0x74, 0x82, 0xc3, 0xb5, 0x3e, 0xcf, 0x47, 0xa7, 0xe2, 0xde, 0x8a, 0xab, 0xe4, 0xc8};
        unsigned char legacy_expected[32] = {0x98,0x1e,0x5f,0x3c,0xa3,0x0c,0x84,0x14,0x87,0x83,0x0f,0x84,0xfb,0x43,0x3e,0x13,0xac,0x11,0x01,0x56,0x9b,0x9c,0x13,0x58,0x4a,0xc4,0x83,0x23,0x4c,0xd6,0x56,0xc0};
        OSSL_PARAM legacy_params[] = {
            OSSL_PARAM_octet_string("ozmst-sbox", alternate, sizeof(alternate)),
            OSSL_PARAM_uint("ozmst-empty-block", &legacy),
            OSSL_PARAM_END
        };
        OSSL_PARAM bad_params[] = {
            OSSL_PARAM_octet_string("ozmst-sbox", alternate, sizeof(alternate)),
            OSSL_PARAM_uint("ozmst-empty-block", &bad),
            OSSL_PARAM_END
        };
        if (!digest_message(md, NULL, 0, alternate, out, 0)
            || memcmp(out, prior_expected, 32) != 0
            || EVP_MD_CTX_reset(ctx) != 1
            || EVP_DigestInit_ex2(ctx, md, bad_params) == 1
            || EVP_DigestInit_ex2(ctx, md, legacy_params) != 1
            || EVP_DigestUpdate(ctx, NULL, 0) != 1
            || EVP_MD_CTX_copy_ex(copy, ctx) != 1
            || EVP_DigestFinal_ex(ctx, out, &out_len) != 1
            || out_len != 32 || memcmp(out, legacy_expected, 32) != 0
            || EVP_DigestFinal_ex(copy, copied, &out_len) != 1
            || memcmp(copied, legacy_expected, 32) != 0)
            goto done;
    }
    ok = 1;
done:
    if (!ok)
        fprintf(stderr, "O'zMSt 285 explicit digest test failed\n");
    EVP_MD_CTX_free(ctx);
    EVP_MD_CTX_free(copy);
    EVP_MD_free(md);
    OSSL_PROVIDER_unload(provider);
    return ok ? 0 : 1;
}
