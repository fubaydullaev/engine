#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

/* O'zMSt 285 algorithm 2, Annex C; the PDF displays hash octets reversed. */
int main(int argc, char **argv)
{
    static const unsigned char message[] = "This is message, length=32 bytes";
    static const unsigned char expected[32] = {
        0xb1, 0xc4, 0x66, 0xd3, 0x75, 0x19, 0xb8, 0x2e,
        0x83, 0x19, 0x81, 0x9f, 0xf3, 0x25, 0x95, 0xe0,
        0x47, 0xa2, 0x8c, 0xb6, 0xf8, 0x3e, 0xff, 0x1c,
        0x69, 0x16, 0xa8, 0x15, 0xa6, 0x37, 0xff, 0xfa
    };
    static const unsigned char unaligned_message[] =
        "Suppose the original message has length = 50 bytes";
    static const unsigned char unaligned_expected[32] = {
        0x47, 0x1a, 0xba, 0x57, 0xa6, 0x0a, 0x77, 0x0d,
        0x3a, 0x76, 0x13, 0x06, 0x35, 0xc1, 0xfb, 0xea,
        0x4e, 0xf1, 0x4d, 0xe5, 0x1f, 0x78, 0xb4, 0xae,
        0x57, 0xdd, 0x89, 0x3b, 0x62, 0xf5, 0x52, 0x08
    };
    unsigned char actual[EVP_MAX_MD_SIZE];
    unsigned int actual_len = 0;
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *provider = NULL;
    EVP_MD *digest = NULL, *unexpected = NULL;
    EVP_MD_CTX *ctx = NULL;
    int standalone = argc == 2;
    int ok = 0;

    if (standalone) {
        libctx = OSSL_LIB_CTX_new();
        if (libctx == NULL || !OSSL_PROVIDER_set_default_search_path(libctx, argv[1]))
            goto done;
    }
    provider = OSSL_PROVIDER_load(libctx, standalone ? "ozmstprov" : "gostprov");
    if (provider == NULL)
        goto done;
    if (standalone) {
        unexpected = EVP_MD_fetch(libctx, "md_gost94", NULL);
        if (unexpected != NULL || OSSL_PROVIDER_available(libctx, "gostprov"))
            goto done;
    }
    digest = EVP_MD_fetch(libctx,
        standalone ? "OZMST285-ALG2-TEST" : "1.2.860.3.15.2.3.2.1.0",
        standalone ? "provider=ozmstprov" : NULL);
    ok = digest != NULL
        && EVP_MD_get0_provider(digest) == provider
        && EVP_Digest(message, sizeof(message) - 1, actual, &actual_len,
                      digest, NULL) == 1
        && actual_len == sizeof(expected)
        && memcmp(actual, expected, sizeof(expected)) == 0;
    if (ok) {
        ctx = EVP_MD_CTX_new();
        ok = ctx != NULL
            && EVP_DigestInit_ex(ctx, digest, NULL) == 1
            && EVP_DigestUpdate(ctx, unaligned_message, 17) == 1
            && EVP_DigestUpdate(ctx, unaligned_message + 17,
                sizeof(unaligned_message) - 1 - 17) == 1
            && EVP_DigestFinal_ex(ctx, actual, &actual_len) == 1
            && actual_len == sizeof(unaligned_expected)
            && memcmp(actual, unaligned_expected, sizeof(unaligned_expected)) == 0;
    }
done:
    EVP_MD_CTX_free(ctx);
    if (!ok)
        fprintf(stderr, "O'zMSt 285 Annex C vector failed\n");
    EVP_MD_free(digest);
    EVP_MD_free(unexpected);
    OSSL_PROVIDER_unload(provider);
    OSSL_LIB_CTX_free(libctx);
    return ok ? 0 : 1;
}
