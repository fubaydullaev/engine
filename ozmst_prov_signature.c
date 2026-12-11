/* O'zMSt 286 algorithm 2 raw prehash operations. */
#include <string.h>

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include "gost_prov.h"
#include "ozmst286_alg2.h"
#include "ozmst_prov_keymgmt_alg2.h"

#define SCALAR_BYTES 32
#define SIGNATURE_BYTES (2 * SCALAR_BYTES)

typedef struct {
    EC_KEY *key;
    OSSL_LIB_CTX *libctx;
    const char *digest_properties;
    EVP_MD_CTX *message;
    unsigned char sbox[128];
    int has_sbox;
} OZMST286_CTX;

static int ec_has(const EC_KEY *key, int selection)
{
    return key != NULL && EC_KEY_get0_group(key) != NULL
        && (!(selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) || EC_KEY_get0_private_key(key) != NULL)
        && (!(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) || EC_KEY_get0_public_key(key) != NULL);
}

static void *signature_new(void *provctx, const char *propq)
{
    PROV_CTX *provider = provctx;
    OZMST286_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    (void)propq;
    if (ctx != NULL) {
        ctx->libctx = provider->libctx;
        ctx->digest_properties = provider->digest_properties;
    }
    return ctx;
}

static void signature_free(void *vctx)
{
    OZMST286_CTX *ctx = vctx;
    if (ctx == NULL)
        return;
    EC_KEY_free(ctx->key);
    EVP_MD_CTX_free(ctx->message);
    OPENSSL_clear_free(ctx, sizeof(*ctx));
}

static void *signature_dup(void *vctx)
{
    OZMST286_CTX *src = vctx;
    OZMST286_CTX *dst = OPENSSL_zalloc(sizeof(*dst));

    if (dst == NULL)
        return NULL;
    dst->libctx = src->libctx;
    dst->digest_properties = src->digest_properties;
    dst->has_sbox = src->has_sbox;
    memcpy(dst->sbox, src->sbox, sizeof(dst->sbox));
    if (src->key != NULL) {
        if (!EC_KEY_up_ref(src->key))
            goto error;
        dst->key = src->key;
    }
    if (src->message != NULL) {
        dst->message = EVP_MD_CTX_new();
        if (dst->message == NULL || !EVP_MD_CTX_copy_ex(dst->message, src->message))
            goto error;
    }
    return dst;
error:
    signature_free(dst);
    return NULL;
}

static int signature_init(OZMST286_CTX *ctx, EC_KEY *key, int selection)
{
    if (key == NULL || !ec_has(key, selection) || !EC_KEY_up_ref(key))
        return 0;
    EC_KEY_free(ctx->key);
    ctx->key = key;
    EVP_MD_CTX_free(ctx->message);
    ctx->message = NULL;
    OPENSSL_cleanse(ctx->sbox, sizeof(ctx->sbox));
    ctx->has_sbox = 0;
    return 1;
}

static int message_init(OZMST286_CTX *ctx, const char *mdname, EC_KEY *key,
                        const OSSL_PARAM params[], int selection)
{
    static const char test_digest[] = "OZMST285-ALG2-TEST";
    static const char explicit_digest[] = "OZMST285-ALG2-EXPLICIT";
    EVP_MD_CTX *message = NULL;
    EVP_MD *md = NULL;
    const OSSL_PARAM *sbox = params == NULL ? NULL
        : OSSL_PARAM_locate_const(params, "ozmst-sbox");
    unsigned char table[128];
    OSSL_PARAM digest_params[] = {
        OSSL_PARAM_octet_string("ozmst-sbox", table, sizeof(table)),
        OSSL_PARAM_END
    };
    const void *data;
    size_t len;
    int explicit_params;
    int ok = 0;

    if (mdname == NULL && ctx->message != NULL)
        mdname = EVP_MD_get0_name(EVP_MD_CTX_get0_md(ctx->message));
    if (key == NULL)
        key = ctx->key;
    if (mdname == NULL)
        return 0;
    explicit_params = OPENSSL_strcasecmp(mdname, explicit_digest) == 0;
    if (!explicit_params && (OPENSSL_strcasecmp(mdname, test_digest) != 0
                             || sbox != NULL))
        return 0;
    if (explicit_params) {
        if (sbox != NULL) {
            if (!OSSL_PARAM_get_octet_string_ptr(sbox, &data, &len)
                || data == NULL || len != sizeof(table))
                return 0;
            memcpy(table, data, sizeof(table));
        } else {
            if (!ctx->has_sbox)
                return 0;
            memcpy(table, ctx->sbox, sizeof(table));
        }
    }
    md = EVP_MD_fetch(ctx->libctx, explicit_params ? explicit_digest : test_digest,
                      ctx->digest_properties);
    message = EVP_MD_CTX_new();
    if (md == NULL || EVP_MD_get_size(md) != SCALAR_BYTES || message == NULL
        || !EVP_DigestInit_ex2(message, md, explicit_params ? digest_params : NULL)
        || !signature_init(ctx, key, selection))
        goto done;
    ctx->message = message;
    if (explicit_params) {
        memcpy(ctx->sbox, table, sizeof(table));
        ctx->has_sbox = 1;
    }
    message = NULL;
    ok = 1;
done:
    OPENSSL_cleanse(table, sizeof(table));
    EVP_MD_CTX_free(message);
    EVP_MD_free(md);
    return ok;
}

static int message_sign_init(void *ctx, const char *mdname, void *key,
                             const OSSL_PARAM params[])
{
    return message_init(ctx, mdname, key != NULL ? ((OZMST286_KEY *)key)->ec : NULL, params, OSSL_KEYMGMT_SELECT_PRIVATE_KEY);
}

static int message_verify_init(void *ctx, const char *mdname, void *key,
                               const OSSL_PARAM params[])
{
    return message_init(ctx, mdname, key != NULL ? ((OZMST286_KEY *)key)->ec : NULL, params, OSSL_KEYMGMT_SELECT_PUBLIC_KEY);
}

static int message_update(void *vctx, const unsigned char *data, size_t len)
{
    OZMST286_CTX *ctx = vctx;

    return ctx->message != NULL && (len == 0 || (data != NULL
        && EVP_DigestUpdate(ctx->message, data, len)));
}

static int sign_init(void *ctx, void *key, const OSSL_PARAM params[])
{
    (void)params;
    return signature_init(ctx, key != NULL ? ((OZMST286_KEY *)key)->ec : NULL, OSSL_KEYMGMT_SELECT_PRIVATE_KEY);
}

static int verify_init(void *ctx, void *key, const OSSL_PARAM params[])
{
    (void)params;
    return signature_init(ctx, key != NULL ? ((OZMST286_KEY *)key)->ec : NULL, OSSL_KEYMGMT_SELECT_PUBLIC_KEY);
}

static int sign_digest(void *vctx, unsigned char *sig, size_t *siglen,
                       size_t sigsize, const unsigned char *digest, size_t len)
{
    OZMST286_CTX *ctx = vctx;
    BIGNUM *e, *r, *s;
    int ok;

    if (ctx->key == NULL || siglen == NULL)
        return 0;
    if (sig == NULL) {
        *siglen = SIGNATURE_BYTES;
        return 1;
    }
    if (sigsize < SIGNATURE_BYTES || digest == NULL || len != SCALAR_BYTES)
        return 0;
    e = BN_lebin2bn(digest, SCALAR_BYTES, NULL);
    r = BN_new();
    s = BN_new();
    ok = e != NULL && r != NULL && s != NULL
        && ozmst286_alg2_sign_ex(EC_KEY_get0_group(ctx->key),
                             EC_KEY_get0_private_key(ctx->key), e, r, s, ctx->libctx)
        && BN_bn2binpad(r, sig, SCALAR_BYTES) == SCALAR_BYTES
        && BN_bn2binpad(s, sig + SCALAR_BYTES, SCALAR_BYTES) == SCALAR_BYTES;
    if (ok)
        *siglen = SIGNATURE_BYTES;
    BN_free(e);
    BN_free(r);
    BN_free(s);
    return ok;
}

static int verify_digest(void *vctx, const unsigned char *sig, size_t siglen,
                         const unsigned char *digest, size_t len)
{
    OZMST286_CTX *ctx = vctx;
    BIGNUM *e, *r, *s;
    int ok;

    if (ctx->key == NULL || sig == NULL || siglen != SIGNATURE_BYTES
        || digest == NULL || len != SCALAR_BYTES)
        return 0;
    e = BN_lebin2bn(digest, SCALAR_BYTES, NULL);
    r = BN_bin2bn(sig, SCALAR_BYTES, NULL);
    s = BN_bin2bn(sig + SCALAR_BYTES, SCALAR_BYTES, NULL);
    ok = e != NULL && r != NULL && s != NULL
        && ozmst286_alg2_verify(EC_KEY_get0_group(ctx->key),
                               EC_KEY_get0_public_key(ctx->key), e, r, s);
    BN_free(e);
    BN_free(r);
    BN_free(s);
    return ok;
}

static int message_sign_final(void *vctx, unsigned char *sig,
                              size_t *siglen, size_t sigsize)
{
    OZMST286_CTX *ctx = vctx;
    unsigned char digest[SCALAR_BYTES];
    unsigned int len = 0;

    if (ctx->message == NULL || siglen == NULL)
        return 0;
    if (sig == NULL)
        return sign_digest(ctx, NULL, siglen, 0, NULL, 0);
    return sigsize >= SIGNATURE_BYTES
        && EVP_DigestFinal_ex(ctx->message, digest, &len)
        && sign_digest(ctx, sig, siglen, sigsize, digest, len);
}

static int message_verify_final(void *vctx, const unsigned char *sig, size_t siglen)
{
    OZMST286_CTX *ctx = vctx;
    unsigned char digest[SCALAR_BYTES];
    unsigned int len = 0;

    return ctx->message != NULL && sig != NULL && siglen == SIGNATURE_BYTES
        && EVP_DigestFinal_ex(ctx->message, digest, &len)
        && verify_digest(ctx, sig, siglen, digest, len);
}

#define DISPATCH(id, fn) { OSSL_FUNC_##id, (void (*)(void))fn }

const OSSL_DISPATCH ozmst286_signature_functions[] = {
    DISPATCH(SIGNATURE_NEWCTX, signature_new),
    DISPATCH(SIGNATURE_FREECTX, signature_free),
    DISPATCH(SIGNATURE_DUPCTX, signature_dup),
    DISPATCH(SIGNATURE_SIGN_INIT, sign_init),
    DISPATCH(SIGNATURE_SIGN, sign_digest),
    DISPATCH(SIGNATURE_VERIFY_INIT, verify_init),
    DISPATCH(SIGNATURE_VERIFY, verify_digest),
    DISPATCH(SIGNATURE_DIGEST_SIGN_INIT, message_sign_init),
    DISPATCH(SIGNATURE_DIGEST_SIGN_UPDATE, message_update),
    DISPATCH(SIGNATURE_DIGEST_SIGN_FINAL, message_sign_final),
    DISPATCH(SIGNATURE_DIGEST_VERIFY_INIT, message_verify_init),
    DISPATCH(SIGNATURE_DIGEST_VERIFY_UPDATE, message_update),
    DISPATCH(SIGNATURE_DIGEST_VERIFY_FINAL, message_verify_final),
    { 0, NULL }
};
