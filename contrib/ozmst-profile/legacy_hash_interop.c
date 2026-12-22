/* Public E-IMZO legacy digest vectors; use an explicitly built Ozmst provider. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include "gost89.h"

static int run(EVP_MD *md, unsigned char *message, size_t length,
               unsigned char *table, unsigned int mode, const unsigned char *expected)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned char out[32];
    unsigned int out_len = 0;
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string("ozmst-sbox", table, 128),
        OSSL_PARAM_uint("ozmst-empty-block", &mode),
        OSSL_PARAM_END
    };
    size_t offset;
    int ok = ctx != NULL && EVP_DigestInit_ex2(ctx, md, params) == 1;
    for (offset = 0; ok && offset < length;) {
        size_t chunk = length - offset > 97 ? 97 : length - offset;
        ok = EVP_DigestUpdate(ctx, message + offset, chunk) == 1;
        offset += chunk;
    }
    ok = ok && EVP_DigestFinal_ex(ctx, out, &out_len) == 1 &&
         out_len == 32 && memcmp(out, expected, 32) == 0;
    EVP_MD_CTX_free(ctx);
    return ok;
}

int main(int argc, char **argv)
{
    const char *provider_name = getenv("OZMST_TEST_PROVIDER");
    OSSL_PROVIDER *provider = NULL;
    EVP_MD *md = NULL;
    FILE *file = NULL;
    unsigned char table[128], *prior = NULL;
    const gost_subst_block *s = &GostR3411_94_CryptoProParamSet;
    const unsigned char *rows[] = {s->k1,s->k2,s->k3,s->k4,s->k5,s->k6,s->k7,s->k8};
    char line[1024];
    long prior_len;
    size_t i, count = 0;
    int status = 1;
    if ((argc != 2 && argc != 3) || (file = fopen(argv[1], "r")) == NULL)
        goto done;
    provider = OSSL_PROVIDER_load(NULL, provider_name ? provider_name : "gostprov");
    if (provider == NULL || (md = EVP_MD_fetch(NULL, "OZMST285-ALG2-EXPLICIT", NULL)) == NULL)
        goto done;
    for (i = 0; i < 8; ++i)
        memcpy(table + 16*i, rows[i], 16);
    prior = OPENSSL_hexstr2buf("3f25bc1fbbce27ca10fb1958f319473ae7e17482c3b53ecf47a7e2de8aabe4c8", &prior_len);
    if (prior == NULL || prior_len != 32)
        goto done;
    while (fgets(line, sizeof(line), file) != NULL) {
        char *separator;
        unsigned char *data = NULL, *expected = NULL;
        long len = 0, expected_len = 0;
        int ok;
        if (line[0] == '#')
            continue;
        line[strcspn(line, "\r\n")] = 0;
        separator = strchr(line, '|');
        if (separator == NULL)
            goto done;
        *separator++ = 0;
        if (strcmp(line, "pattern:100000") == 0) {
            len = 100000;
            data = OPENSSL_malloc((size_t)len);
            if (data == NULL)
                goto done;
            for (i = 0; i < (size_t)len; ++i)
                data[i] = (unsigned char)(31*i + 7);
        } else if (line[0] != 0) {
            data = OPENSSL_hexstr2buf(line, &len);
            if (data == NULL)
                goto done;
        }
        expected = OPENSSL_hexstr2buf(separator, &expected_len);
        ok = expected != NULL && expected_len == 32 &&
             run(md, data, (size_t)len, table, 0, expected) &&
             run(md, data, (size_t)len, table, 1, len == 0 ? prior : expected);
        OPENSSL_free(data);
        OPENSSL_free(expected);
        if (!ok)
            goto done;
        ++count;
    }
    if (count == (argc == 3 ? (size_t)strtoul(argv[2], NULL, 10) : 11)) {
        printf("OpenSSL EVP: %zu legacy and %zu original-policy cases passed\n",count,count);
        status = 0;
    }
done:
    OPENSSL_free(prior);
    EVP_MD_free(md);
    if (provider != NULL) OSSL_PROVIDER_unload(provider);
    if (file != NULL) fclose(file);
    return status;
}
