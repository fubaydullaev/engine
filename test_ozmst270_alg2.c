/* O'zMSt 270 section 6 specifies AES. Vectors are from NIST SP 800-38A F.1. */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

int main(void)
{
    static const char *keys[] = { "2b7e151628aed2a6abf7158809cf4f3c", "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4" };
    static const char *expected[] = { "3ad77bb40d7a3660a89ecaf32466ef97", "bd334f1d6e45f25ff712a214571fa5cc", "f3eed1bdb5d2a03c064b5a7e3db181f8" };
    static const char *names[] = { "AES-128-ECB", "AES-192-ECB", "AES-256-ECB" };
    unsigned char *plain = OPENSSL_hexstr2buf("6bc1bee22e409f96e93d7e117393172a", NULL);
    OSSL_PROVIDER *provider = OSSL_PROVIDER_load(NULL, "default");
    size_t i;
    int ok = provider != NULL && plain != NULL;

    for (i = 0; ok && i < 3; ++i) {
        unsigned char out[32], recovered[32];
        unsigned char *key = OPENSSL_hexstr2buf(keys[i], NULL);
        unsigned char *ciphertext = OPENSSL_hexstr2buf(expected[i], NULL);
        EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, names[i], "provider=default");
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        int len = 0, tail = 0;

        ok = key != NULL && ciphertext != NULL && cipher != NULL && ctx != NULL
            && EVP_EncryptInit_ex2(ctx, cipher, key, NULL, NULL)
            && EVP_CIPHER_CTX_set_padding(ctx, 0)
            && EVP_EncryptUpdate(ctx, out, &len, plain, 16)
            && EVP_EncryptFinal_ex(ctx, out + len, &tail)
            && len + tail == 16 && memcmp(out, ciphertext, 16) == 0
            && EVP_DecryptInit_ex2(ctx, cipher, key, NULL, NULL)
            && EVP_CIPHER_CTX_set_padding(ctx, 0)
            && EVP_DecryptUpdate(ctx, recovered, &len, out, 16)
            && EVP_DecryptFinal_ex(ctx, recovered + len, &tail)
            && len + tail == 16 && memcmp(recovered, plain, 16) == 0;
        EVP_CIPHER_CTX_free(ctx);
        EVP_CIPHER_free(cipher);
        OPENSSL_free(key);
        OPENSSL_free(ciphertext);
    }
    OPENSSL_free(plain);
    OSSL_PROVIDER_unload(provider);
    if (!ok)
        fprintf(stderr, "O'zMSt 270 algorithm 2 AES vector failed\n");
    return ok ? 0 : 1;
}
