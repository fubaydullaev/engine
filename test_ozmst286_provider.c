#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/provider.h>

#include "gost89.h"

static int add_domain(OSSL_PARAM_BLD *builder, BIGNUM *values[5],
                      unsigned char *generator, int bad_cofactor)
{
    static const char *names[] = {
        OSSL_PKEY_PARAM_EC_P, OSSL_PKEY_PARAM_EC_A, OSSL_PKEY_PARAM_EC_B,
        OSSL_PKEY_PARAM_EC_ORDER, OSSL_PKEY_PARAM_EC_COFACTOR
    };
    static const char *hex[] = {
        "8000000000000000000000000000000000000000000000000000000000000431",
        "7",
        "5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E",
        "8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3",
        "1"
    };
    size_t i;

    for (i = 0; i < 5; ++i) {
        if (!BN_hex2bn(&values[i], bad_cofactor && i == 4 ? "2" : hex[i])
            || !OSSL_PARAM_BLD_push_BN(builder, names[i], values[i]))
            return 0;
    }
    return OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_EC_GENERATOR,
                                           generator, 65);
}

static EVP_PKEY *import_key(const BIGNUM *d, unsigned char *point,
                            int explicit_curve, int bad_cofactor)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, explicit_curve
        ? "OZMST286-ALG2-EXPLICIT-RAW" : "OZMST286-ALG2-TEST-RAW", NULL);
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY *key = NULL;
    BIGNUM *values[5] = { NULL };
    unsigned char *generator = OPENSSL_hexstr2buf(
        "040000000000000000000000000000000000000000000000000000000000000002"
        "08E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8", NULL);
    size_t i;
    int selection = d != NULL ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY;

    if (ctx != NULL && builder != NULL
        && (!explicit_curve || (generator != NULL
            && add_domain(builder, values, generator, bad_cofactor)))
        && (d == NULL || OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_PRIV_KEY, d))
        && (point == NULL || OSSL_PARAM_BLD_push_octet_string(
                builder, OSSL_PKEY_PARAM_PUB_KEY, point, 65))
        && (params = OSSL_PARAM_BLD_to_param(builder)) != NULL
        && EVP_PKEY_fromdata_init(ctx) == 1)
        EVP_PKEY_fromdata(ctx, &key, selection, params);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(builder);
    for (i = 0; i < 5; ++i)
        BN_free(values[i]);
    OPENSSL_free(generator);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static int check_message_signature(EVP_PKEY *private_key, EVP_PKEY *public_key,
                                   EVP_PKEY_CTX *raw_verifier)
{
    static const unsigned char message[] = "This is message, length=32 bytes";
    static const char mdname[] = "OZMST285-ALG2-TEST";
    /* Java JCA and C# SignerUtilities emit s || r. Store as r || s. */
    static const unsigned char java_signature[64] = {
        0x13, 0x31, 0x24, 0xa8, 0x65, 0xc8, 0x0d, 0xa8,
        0x1c, 0xb3, 0xf4, 0x53, 0x24, 0x62, 0xe0, 0xa2,
        0x42, 0x9a, 0x81, 0xdd, 0xcf, 0x7c, 0xc7, 0xa1,
        0xd2, 0x77, 0xab, 0x26, 0x0b, 0x0f, 0xa5, 0x35,
        0x35, 0xd8, 0x38, 0x86, 0xd5, 0xbf, 0x2d, 0x97,
        0xf2, 0x1c, 0xe4, 0x85, 0x38, 0xe8, 0x8c, 0x43,
        0xc9, 0x4d, 0x93, 0x81, 0x31, 0x6a, 0x97, 0x07,
        0x45, 0x1d, 0xfb, 0x4a, 0x76, 0x1a, 0x7d, 0x2c
    };
    static const unsigned char csharp_signature[64] = {
        0x57, 0xcf, 0x9d, 0xa8, 0x51, 0x76, 0x90, 0xd3,
        0xb0, 0x9b, 0xd7, 0x3c, 0x1c, 0x2b, 0x31, 0xbd,
        0x9d, 0xed, 0x89, 0xa8, 0x42, 0x5a, 0x6f, 0xdc,
        0xca, 0xfa, 0xe1, 0xc8, 0xa3, 0xad, 0x2b, 0x2c,
        0x61, 0xc7, 0x97, 0x0f, 0xad, 0xca, 0x1f, 0x46,
        0x40, 0x05, 0x3f, 0x9b, 0x16, 0x7b, 0x03, 0x56,
        0xa4, 0xd5, 0xb5, 0xf8, 0x4e, 0xf6, 0x95, 0xf7,
        0x14, 0x41, 0x82, 0x21, 0x76, 0x4e, 0x9d, 0xbf
    };
    static const unsigned char digest[32] = {
        0xb1, 0xc4, 0x66, 0xd3, 0x75, 0x19, 0xb8, 0x2e,
        0x83, 0x19, 0x81, 0x9f, 0xf3, 0x25, 0x95, 0xe0,
        0x47, 0xa2, 0x8c, 0xb6, 0xf8, 0x3e, 0xff, 0x1c,
        0x69, 0x16, 0xa8, 0x15, 0xa6, 0x37, 0xff, 0xfa
    };
    EVP_MD_CTX *signer = EVP_MD_CTX_new(), *verifier = EVP_MD_CTX_new();
    unsigned char signature[64];
    size_t len = 0;
    int ok = signer != NULL && verifier != NULL
        && EVP_DigestSignInit_ex(signer, NULL, mdname, NULL, NULL, private_key, NULL) == 1
        && EVP_DigestSignUpdate(signer, message, 17) == 1
        && EVP_DigestSignFinal(signer, NULL, &len) == 1 && len == sizeof(signature)
        && EVP_DigestSignUpdate(signer, message + 17, sizeof(message) - 18) == 1
        && EVP_DigestSignFinal(signer, signature, &len) == 1
        && EVP_PKEY_verify(raw_verifier, signature, len, digest, sizeof(digest)) == 1
        && EVP_DigestVerifyInit_ex(verifier, NULL, mdname, NULL, NULL, public_key, NULL) == 1
        && EVP_DigestVerify(verifier, signature, len, message, sizeof(message) - 1) == 1
        && EVP_DigestVerifyInit_ex(verifier, NULL, mdname, NULL, NULL, public_key, NULL) == 1
        && EVP_DigestVerify(verifier, java_signature, sizeof(java_signature),
                            message, sizeof(message) - 1) == 1
        && EVP_DigestVerifyInit_ex(verifier, NULL, mdname, NULL, NULL, public_key, NULL) == 1
        && EVP_DigestVerify(verifier, csharp_signature, sizeof(csharp_signature),
                            message, sizeof(message) - 1) == 1
        && EVP_DigestVerifyInit_ex(verifier, NULL, mdname, NULL, NULL, public_key, NULL) == 1
        && EVP_DigestVerify(verifier, signature, len, message, sizeof(message) - 2) == 0;

    EVP_MD_CTX_free(signer);
    EVP_MD_CTX_free(verifier);
    return ok;
}

static int check_explicit_digest(EVP_PKEY *private_key, EVP_PKEY *public_key)
{
    static const unsigned char message[] = "This is message, length=32 bytes";
    static const char mdname[] = "OZMST285-ALG2-EXPLICIT";
    const gost_subst_block *table = &GostR3411_94_TestParamSet;
    const unsigned char *rows[] = {
        table->k1, table->k2, table->k3, table->k4,
        table->k5, table->k6, table->k7, table->k8
    };
    unsigned char sbox[128], signature[64], first;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string("ozmst-sbox", sbox, sizeof(sbox)),
        OSSL_PARAM_END
    };
    EVP_MD_CTX *signer = EVP_MD_CTX_new(), *verifier = EVP_MD_CTX_new();
    size_t i, len = sizeof(signature);
    int ok = 0;
    const char *stage = "setup";

    if (signer == NULL || verifier == NULL)
        goto done;
    for (i = 0; i < 8; ++i)
        memcpy(sbox + 16 * i, rows[i], 16);
    if (EVP_DigestSignInit_ex(signer, NULL, mdname, NULL, NULL, private_key, NULL) != 0)
        goto done;
    EVP_MD_CTX_reset(signer);
    first = sbox[0];
    sbox[0] = 16;
    if (EVP_DigestSignInit_ex(signer, NULL, mdname, NULL, NULL, private_key, params) != 0)
        goto done;
    EVP_MD_CTX_reset(signer);
    sbox[0] = first;

    stage = "explicit sign";
    if (EVP_DigestSignInit_ex(signer, NULL, mdname, NULL, NULL, private_key, params) != 1
        || EVP_DigestSign(signer, signature, &len, message, sizeof(message) - 1) != 1
        || EVP_DigestVerifyInit_ex(verifier, NULL, "OZMST285-ALG2-TEST", NULL, NULL,
                                   public_key, NULL) != 1
        || EVP_DigestVerify(verifier, signature, len, message, sizeof(message) - 1) != 1
        || EVP_DigestVerifyInit_ex(verifier, NULL, mdname, NULL, NULL, public_key, params) != 1
        || EVP_DigestVerify(verifier, signature, len, message, sizeof(message) - 1) != 1)
        goto done;
    stage = "explicit verify reset";
    if (EVP_DigestVerifyInit_ex(verifier, NULL, NULL, NULL, NULL, NULL, NULL) != 1
        || EVP_DigestVerify(verifier, signature, len, message, sizeof(message) - 1) != 1)
        goto done;

    sbox[0] = sbox[1];
    sbox[1] = first;
    stage = "different table";
    ok = EVP_DigestVerifyInit_ex(verifier, NULL, mdname, NULL, NULL, public_key, params) == 1
        && EVP_DigestVerify(verifier, signature, len, message, sizeof(message) - 1) == 0;
done:
    if (!ok)
        fprintf(stderr, "O'zMSt 286 explicit digest failed at %s\n", stage);
    EVP_MD_CTX_free(signer);
    EVP_MD_CTX_free(verifier);
    return ok;
}

int main(int argc, char **argv)
{
    int explicit_curve = argc > 1;
    const char *provider_name = getenv("OZMST_TEST_PROVIDER");
    OSSL_PROVIDER *provider = OSSL_PROVIDER_load(NULL, provider_name == NULL
        ? "gostprov" : provider_name);
    BIGNUM *d = NULL, *e = NULL;
    unsigned char digest[32], sig[64];
    unsigned char *point = OPENSSL_hexstr2buf(
        "047F2B49E270DB6D90D8595BEC458B50C58585BA1D4E9B788F6689DBD8E56FD80B"
        "26F1B489D6701DD185C8413A977B3CBBAF64D1C593D26627DFFB101A87FF77DA", NULL);
    unsigned char *published = OPENSSL_hexstr2buf(
        "41AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493"
        "01456C64BA4642A1653C235A98A60249BCD6D3F746B631DF928014F6C5BF9C40", NULL);
    /* Signatures generated by Bouncy Castle with the same Annex B key and digest. */
    unsigned char *java_sig = OPENSSL_hexstr2buf(
        "2a9f6bdc80b0660216aa161a7e8f31da8d71ad6a158f658ddf2def0b33726124"
        "62715dbb758398c49f1a54db26285b5a9366920f1f044b85349e62a8abcfb378", NULL);
    unsigned char *csharp_sig = OPENSSL_hexstr2buf(
        "0e16c637ba41a1df8700594f3d0d598660b5380ddefeae3c5683117939c1f733"
        "4fe4919a0ee3ab6f35f46d33fd42e2d75405e450f95f20a6e363f0a934c33c78", NULL);
    EVP_PKEY *private_key = NULL, *public_key = NULL;
    EVP_PKEY_CTX *signer = NULL, *verifier = NULL;
    size_t siglen = 0;
    int ok = 0;

    if (provider == NULL || point == NULL || published == NULL
        || java_sig == NULL || csharp_sig == NULL
        || !BN_hex2bn(&d, "7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28")
        || !BN_hex2bn(&e, "2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5")
        || BN_bn2lebinpad(e, digest, sizeof(digest)) != sizeof(digest))
        goto done;
    if (explicit_curve) {
        EVP_PKEY *invalid = import_key(NULL, point, 1, 1);
        if (invalid != NULL) {
            EVP_PKEY_free(invalid);
            goto done;
        }
    }
    private_key = import_key(d, NULL, explicit_curve, 0);
    public_key = import_key(NULL, point, explicit_curve, 0);
    if (private_key == NULL || public_key == NULL)
        goto done;
    signer = EVP_PKEY_CTX_new_from_pkey(NULL, private_key, NULL);
    verifier = EVP_PKEY_CTX_new_from_pkey(NULL, public_key, NULL);
    if (signer == NULL || verifier == NULL
        || EVP_PKEY_sign_init(signer) != 1
        || EVP_PKEY_verify_init(verifier) != 1
        || EVP_PKEY_verify(verifier, published, 64, digest, sizeof(digest)) != 1
        || EVP_PKEY_verify(verifier, java_sig, 64, digest, sizeof(digest)) != 1
        || EVP_PKEY_verify(verifier, csharp_sig, 64, digest, sizeof(digest)) != 1
        || EVP_PKEY_sign(signer, NULL, &siglen, digest, sizeof(digest)) != 1
        || siglen != sizeof(sig)
        || EVP_PKEY_sign(signer, sig, &siglen, digest, sizeof(digest)) != 1
        || EVP_PKEY_verify(verifier, sig, siglen, digest, sizeof(digest)) != 1)
        goto done;
    digest[0] ^= 1;
    ok = EVP_PKEY_verify(verifier, sig, siglen, digest, sizeof(digest)) == 0
        && check_message_signature(private_key, public_key, verifier)
        && check_explicit_digest(private_key, public_key);
done:
    if (!ok)
        fprintf(stderr, "O'zMSt 286 EVP signature test failed\n");
    EVP_PKEY_CTX_free(signer);
    EVP_PKEY_CTX_free(verifier);
    EVP_PKEY_free(private_key);
    EVP_PKEY_free(public_key);
    BN_clear_free(d);
    BN_free(e);
    OPENSSL_free(point);
    OPENSSL_free(published);
    OPENSSL_free(java_sig);
    OPENSSL_free(csharp_sig);
    OSSL_PROVIDER_unload(provider);
    return ok ? 0 : 1;
}
