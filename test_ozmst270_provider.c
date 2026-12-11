#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/rand.h>

#include "gost89.h"

static const unsigned char key[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};
static const unsigned char iv[8] =
    { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
static const unsigned char plain[17] = {
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99
};
static const unsigned char ecb_expected[8] =
    { 0x51, 0x61, 0x3f, 0x88, 0x1b, 0x9c, 0x19, 0x6f };
static const unsigned char gamma_expected[17] = {
    0xc0, 0x0b, 0x2a, 0x42, 0x70, 0x6d, 0x52, 0x03,
    0x90, 0xcd, 0x96, 0x99, 0x08, 0x7c, 0x32, 0x0b, 0x5c
};
static const unsigned char cfb_expected[17] = {
    0xca, 0xf7, 0x0a, 0x43, 0xdd, 0xac, 0xe1, 0x60,
    0x23, 0xeb, 0x24, 0x6f, 0xe3, 0xb7, 0xc8, 0x2e, 0x46
};

static void sample_sbox(unsigned char sbox[128])
{
    const unsigned char *rows[8];
    int i;
    rows[0] = Gost28147_TestParamSet.k1;
    rows[1] = Gost28147_TestParamSet.k2;
    rows[2] = Gost28147_TestParamSet.k3;
    rows[3] = Gost28147_TestParamSet.k4;
    rows[4] = Gost28147_TestParamSet.k5;
    rows[5] = Gost28147_TestParamSet.k6;
    rows[6] = Gost28147_TestParamSet.k7;
    rows[7] = Gost28147_TestParamSet.k8;
    for (i = 0; i < 8; ++i)
        memcpy(sbox + i * 16, rows[i], 16);
}

static int run_mode(const char *name, const unsigned char *expected,
                    size_t len, size_t split, unsigned char sbox[128])
{
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, name, NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string("ozmst-sbox", sbox, 128),
        OSSL_PARAM_END
    };
    unsigned char actual[32], recovered[32];
    int first = 0, second = 0, last = 0, ok;

    ok = cipher != NULL && ctx != NULL
        && EVP_EncryptInit_ex2(ctx, cipher, key,
                              len == 8 ? NULL : iv, params) == 1
        && EVP_CIPHER_CTX_set_padding(ctx, 0) == 1
        && EVP_EncryptUpdate(ctx, actual, &first, plain, (int)split) == 1
        && EVP_EncryptUpdate(ctx, actual + first, &second,
                             plain + split, (int)(len - split)) == 1
        && EVP_EncryptFinal_ex(ctx, actual + first + second, &last) == 1
        && (size_t)(first + second + last) == len
        && memcmp(actual, expected, len) == 0;
    EVP_CIPHER_CTX_free(ctx);

    ctx = EVP_CIPHER_CTX_new();
    if (ok) {
        ok = ctx != NULL
            && EVP_DecryptInit_ex2(ctx, cipher, key,
                                   len == 8 ? NULL : iv, params) == 1
            && EVP_CIPHER_CTX_set_padding(ctx, 0) == 1
            && EVP_DecryptUpdate(ctx, recovered, &first, actual, (int)len) == 1
            && EVP_DecryptFinal_ex(ctx, recovered + first, &last) == 1
            && (size_t)(first + last) == len
            && memcmp(recovered, plain, len) == 0;
    }
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    if (!ok) {
        int j;
        fprintf(stderr, "%s EVP test failed: first=%d second=%d last=%d actual=", name, first, second, last);
        for (j = 0; j < first + second + last && j < 32; ++j)
            fprintf(stderr, "%02x", actual[j]);
        fputc('\n', stderr);
        ERR_print_errors_fp(stderr);
    }
    return ok;
}

static int rejects_missing_and_bad_sbox(unsigned char sbox[128])
{
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "OZMST270-ALG3-ECB", NULL);
    EVP_CIPHER_CTX *ctx;
    OSSL_PARAM bad[] = {
        OSSL_PARAM_octet_string("ozmst-sbox", sbox, 128),
        OSSL_PARAM_END
    };
    int ok;

    if (cipher == NULL)
        return 0;
    ctx = EVP_CIPHER_CTX_new();
    ok = ctx != NULL
        && EVP_EncryptInit_ex2(ctx, cipher, key, NULL, NULL) == 0;
    EVP_CIPHER_CTX_free(ctx);
    ERR_clear_error();

    sbox[0] = 16;
    ctx = EVP_CIPHER_CTX_new();
    ok = ok && ctx != NULL
        && EVP_EncryptInit_ex2(ctx, cipher, key, NULL, bad) == 0;
    EVP_CIPHER_CTX_free(ctx);
    sbox[0] = Gost28147_TestParamSet.k1[0];
    ERR_clear_error();

    bad[0] = OSSL_PARAM_construct_octet_string("ozmst-sbox", sbox, 127);
    ctx = EVP_CIPHER_CTX_new();
    ok = ok && ctx != NULL
        && EVP_EncryptInit_ex2(ctx, cipher, key, NULL, bad) == 0;
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    ERR_clear_error();
    return ok;
}
static int check_mac(unsigned char sbox[128])
{
    static const unsigned char expected[4] = { 0x1a, 0x30, 0x25, 0xd7 };
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "OZMST270-ALG3-MAC", NULL);
    EVP_MAC_CTX *ctx = mac != NULL ? EVP_MAC_CTX_new(mac) : NULL;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string("ozmst-sbox", sbox, 128),
        OSSL_PARAM_END
    };
    unsigned char actual[4];
    size_t actual_len = 0;
    int ok = ctx != NULL
        && EVP_MAC_init(ctx, key, sizeof(key), params) == 1
        && EVP_MAC_CTX_get_mac_size(ctx) == sizeof(expected)
        && EVP_MAC_update(ctx, plain, 5) == 1
        && EVP_MAC_update(ctx, plain + 5, sizeof(plain) - 5) == 1
        && EVP_MAC_final(ctx, actual, &actual_len, sizeof(actual)) == 1
        && actual_len == sizeof(expected)
        && memcmp(actual, expected, sizeof(expected)) == 0
        && EVP_MAC_init(ctx, key, sizeof(key), params) == 1
        && EVP_MAC_final(ctx, actual, &actual_len, sizeof(actual)) == 0
        && EVP_MAC_update(ctx, plain, 8) == 1
        && EVP_MAC_final(ctx, actual, &actual_len, sizeof(actual)) == 0
        && EVP_MAC_update(ctx, plain + 8, 1) == 1
        && EVP_MAC_final(ctx, actual, &actual_len, sizeof(actual)) == 1;

    EVP_MAC_CTX_free(ctx);
    ctx = mac != NULL ? EVP_MAC_CTX_new(mac) : NULL;
    ok = ok && ctx != NULL
        && EVP_MAC_init(ctx, key, sizeof(key), NULL) == 0;
    EVP_MAC_CTX_free(ctx);
    ERR_clear_error();

    sbox[0] = 16;
    ctx = mac != NULL ? EVP_MAC_CTX_new(mac) : NULL;
    ok = ok && ctx != NULL
        && EVP_MAC_init(ctx, key, sizeof(key), params) == 0;
    EVP_MAC_CTX_free(ctx);
    sbox[0] = Gost28147_TestParamSet.k1[0];
    ERR_clear_error();
    EVP_MAC_free(mac);
    if (!ok)
        fprintf(stderr, "OZMST270-ALG3-MAC EVP test failed\n");
    return ok;
}
static int check_mac_widths(unsigned char sbox[128])
{
    unsigned int widths[] = {1,7,8,9,16,24,31,32};
    unsigned char tags[][4] = {{1},{0x6b},{0xd7},{0xae,1},{0x25,0xd7},
        {0x30,0x25,0xd7},{0x0d,0x98,0x92,0x6b},{0x1a,0x30,0x25,0xd7}};
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "OZMST270-ALG3-MAC", NULL);
    EVP_MAC_CTX *ctx = mac != NULL ? EVP_MAC_CTX_new(mac) : NULL, *copy = NULL;
    size_t i, written, size;
    unsigned int bits, reported;
    unsigned char output[4];
    OSSL_PARAM params[] = { OSSL_PARAM_octet_string("ozmst-sbox", sbox,128),
        OSSL_PARAM_uint("ozmst-tag-bits", &bits), OSSL_PARAM_END };
    OSSL_PARAM query[] = { OSSL_PARAM_uint("ozmst-tag-bits", &reported), OSSL_PARAM_END };
    int ok = ctx != NULL;
    for (i = 0; ok && i < sizeof(widths)/sizeof(widths[0]); ++i) {
        bits = widths[i]; size = (bits + 7) / 8;
        ok = EVP_MAC_init(ctx,key,sizeof(key),params) == 1
            && EVP_MAC_CTX_get_mac_size(ctx) == size
            && EVP_MAC_CTX_get_params(ctx,query) == 1 && reported == bits
            && EVP_MAC_update(ctx,plain,5) == 1
            && EVP_MAC_CTX_set_params(ctx,params) == 0
            && (copy = EVP_MAC_CTX_dup(ctx)) != NULL
            && EVP_MAC_update(ctx,plain+5,sizeof(plain)-5) == 1
            && EVP_MAC_final(ctx,output,&written,size-1) == 0
            && EVP_MAC_final(ctx,NULL,&written,0) == 1 && written == size
            && EVP_MAC_final(ctx,output,&written,sizeof(output)) == 1
            && written == size && memcmp(output,tags[i],size) == 0
            && EVP_MAC_update(copy,plain+5,sizeof(plain)-5) == 1
            && EVP_MAC_final(copy,output,&written,sizeof(output)) == 1
            && written == size && memcmp(output,tags[i],size) == 0;
        EVP_MAC_CTX_free(copy); copy = NULL;
    }
    bits = 0; ok = ok && EVP_MAC_init(ctx,key,sizeof(key),params) == 0;
    bits = 33; ok = ok && EVP_MAC_init(ctx,key,sizeof(key),params) == 0;
    EVP_MAC_CTX_free(ctx); EVP_MAC_free(mac);
    if (!ok) fprintf(stderr,"OZMST MAC variable-width check failed\n");
    ERR_clear_error(); return ok;
}

static int rejects_missing_randomness(unsigned char sbox[128])
{
    OSSL_LIB_CTX *no_rng = OSSL_LIB_CTX_new(), *previous = NULL;
    OSSL_PROVIDER *null_provider = NULL;
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "OZMST270-ALG3-ECB", NULL);
    EVP_CIPHER_CTX *cipher_ctx = EVP_CIPHER_CTX_new();
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "OZMST270-ALG3-MAC", NULL);
    EVP_MAC_CTX *mac_ctx = mac != NULL ? EVP_MAC_CTX_new(mac) : NULL;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string("ozmst-sbox", sbox, 128),
        OSSL_PARAM_END
    };
    unsigned char probe;
    int ok = 0;

    if (no_rng == NULL || cipher == NULL || cipher_ctx == NULL || mac_ctx == NULL)
        goto done;
    null_provider = OSSL_PROVIDER_load(no_rng, "null");
    if (null_provider == NULL || (previous = OSSL_LIB_CTX_set0_default(no_rng)) == NULL)
        goto done;
    ok = RAND_priv_bytes(&probe, 1) != 1
        && EVP_EncryptInit_ex2(cipher_ctx, cipher, key, NULL, params) == 0
        && EVP_MAC_init(mac_ctx, key, sizeof(key), params) == 0;
    OSSL_LIB_CTX_set0_default(previous);
    ERR_clear_error();
    ok = ok && EVP_EncryptInit_ex2(cipher_ctx, cipher, key, NULL, params) == 1
        && EVP_MAC_init(mac_ctx, key, sizeof(key), params) == 1;
done:
    EVP_CIPHER_CTX_free(cipher_ctx);
    EVP_CIPHER_free(cipher);
    EVP_MAC_CTX_free(mac_ctx);
    EVP_MAC_free(mac);
    OSSL_PROVIDER_unload(null_provider);
    OSSL_LIB_CTX_free(no_rng);
    if (!ok)
        fprintf(stderr, "O'zMSt 270 random failure or recovery check failed\n");
    return ok;
}

int main(void)
{
    const char *provider_name = getenv("OZMST_TEST_PROVIDER");
    OSSL_PROVIDER *provider = OSSL_PROVIDER_load(NULL, provider_name == NULL
        ? "gostprov" : provider_name);
    unsigned char sbox[128];
    int ok;

    if (provider == NULL)
        return 1;
    sample_sbox(sbox);
    ok = run_mode("OZMST270-ALG3-ECB", ecb_expected, 8, 3, sbox)
        && run_mode("OZMST270-ALG3-GAMMA", gamma_expected, 17, 5, sbox)
        && run_mode("OZMST270-ALG3-CFB", cfb_expected, 17, 5, sbox)
        && rejects_missing_and_bad_sbox(sbox)
        && check_mac(sbox)
        && check_mac_widths(sbox)
        && rejects_missing_randomness(sbox);
    OSSL_PROVIDER_unload(provider);
    return ok ? 0 : 1;
}
