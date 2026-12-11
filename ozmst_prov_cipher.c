/*
 * O'zMSt 270:2024 algorithm 3 provider ciphers.
 * A caller supplies the 128-byte K1..K8 substitution block through
 * the "ozmst-sbox" OSSL_PARAM. No named S-box OID is assumed.
 */
#include <stdint.h>
#include <string.h>

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include "ozmst270_alg3.h"

#define OZMST_SBOX_PARAM "ozmst-sbox"
#define OZMST_C1 UINT32_C(0x01010104)
#define OZMST_C2 UINT32_C(0x01010101)

enum ozmst_mode { OZMST_ECB, OZMST_GAMMA, OZMST_CFB };

typedef struct {
    gost_ctx block;
    unsigned char key[32], sbox[128], iv[8], feedback[8], next_feedback[8];
    unsigned char stream[8], pending[8];
    uint32_t n3, n4;
    size_t used, pending_len;
    enum ozmst_mode mode;
    unsigned int has_key : 1;
    unsigned int has_sbox : 1;
    unsigned int has_iv : 1;
    unsigned int initialized : 1;
    unsigned int encrypt : 1;
    unsigned int seeded : 1;
} OZMST_CIPHER_CTX;

static uint32_t load32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
        | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store32(unsigned char *p, uint32_t x)
{
    p[0] = (unsigned char)x;
    p[1] = (unsigned char)(x >> 8);
    p[2] = (unsigned char)(x >> 16);
    p[3] = (unsigned char)(x >> 24);
}

static uint32_t add_mod_ffffffff(uint32_t x, uint32_t y)
{
    uint64_t sum = (uint64_t)x + y;
    return (uint32_t)(sum >= UINT64_C(0x100000000)
        ? sum - UINT64_C(0xffffffff) : sum);
}

static void *newctx(enum ozmst_mode mode)
{
    OZMST_CIPHER_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx != NULL) {
        ctx->mode = mode;
        ctx->used = 8;
    }
    return ctx;
}

static void *ecb_newctx(void *provctx)
{
    (void)provctx;
    return newctx(OZMST_ECB);
}

static void *gamma_newctx(void *provctx)
{
    (void)provctx;
    return newctx(OZMST_GAMMA);
}

static void *cfb_newctx(void *provctx)
{
    (void)provctx;
    return newctx(OZMST_CFB);
}

static void freectx(void *vctx)
{
    OZMST_CIPHER_CTX *ctx = vctx;
    if (ctx != NULL) {
        gost_destroy(&ctx->block);
        OPENSSL_clear_free(ctx, sizeof(*ctx));
    }
}

static void *dupctx(void *vctx)
{
    OZMST_CIPHER_CTX *copy = OPENSSL_malloc(sizeof(*copy));
    if (copy != NULL)
        memcpy(copy, vctx, sizeof(*copy));
    return copy;
}

static int get_params(OSSL_PARAM params[], enum ozmst_mode mode);

static int get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    OZMST_CIPHER_CTX *ctx = vctx;
    return get_params(params, ctx->mode);
}

static int set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    OZMST_CIPHER_CTX *ctx = vctx;
    const OSSL_PARAM *p;
    const void *value;
    size_t len, i;
    unsigned int padding;

    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate_const(params, OZMST_SBOX_PARAM);
    if (p != NULL) {
        if (ctx->initialized
            || !OSSL_PARAM_get_octet_string_ptr(p, &value, &len)
            || value == NULL || len != sizeof(ctx->sbox))
            return 0;
        for (i = 0; i < len; ++i)
            if (((const unsigned char *)value)[i] > 15)
                return 0;
        memcpy(ctx->sbox, value, len);
        ctx->has_sbox = 1;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_PADDING);
    if (p != NULL && (!OSSL_PARAM_get_uint(p, &padding) || padding != 0))
        return 0;
    return 1;
}

static const OSSL_PARAM *settable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OZMST_SBOX_PARAM, NULL, 0),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
        OSSL_PARAM_END
    };
    (void)cctx;
    (void)provctx;
    return params;
}

static int init(void *vctx, const unsigned char *key, size_t keylen,
                const unsigned char *iv, size_t ivlen,
                const OSSL_PARAM params[], int encrypt)
{
    OZMST_CIPHER_CTX *ctx = vctx;

    ctx->initialized = 0;
    if (!set_ctx_params(ctx, params))
        return 0;
    if (key != NULL) {
        if (keylen != sizeof(ctx->key))
            return 0;
        memcpy(ctx->key, key, sizeof(ctx->key));
        ctx->has_key = 1;
    }
    if (iv != NULL) {
        if (ctx->mode == OZMST_ECB || ivlen != sizeof(ctx->iv))
            return 0;
        memcpy(ctx->iv, iv, sizeof(ctx->iv));
        ctx->has_iv = 1;
    }
    if (!ctx->has_key || !ctx->has_sbox
        || (ctx->mode != OZMST_ECB && !ctx->has_iv))
        return 0;
    if (!ozmst270_alg3_init(&ctx->block, ctx->key, sizeof(ctx->key),
                           ctx->sbox, sizeof(ctx->sbox)))
        return 0;
    ctx->pending_len = 0;
    ctx->used = 8;
    ctx->seeded = 0;
    ctx->n3 = ctx->n4 = 0;
    ctx->encrypt = encrypt != 0;
    if (ctx->mode == OZMST_CFB)
        memcpy(ctx->feedback, ctx->iv, sizeof(ctx->iv));
    ctx->initialized = 1;
    return 1;
}

static int encrypt_init(void *vctx, const unsigned char *key, size_t keylen,
                        const unsigned char *iv, size_t ivlen,
                        const OSSL_PARAM params[])
{
    return init(vctx, key, keylen, iv, ivlen, params, 1);
}

static int decrypt_init(void *vctx, const unsigned char *key, size_t keylen,
                        const unsigned char *iv, size_t ivlen,
                        const OSSL_PARAM params[])
{
    return init(vctx, key, keylen, iv, ivlen, params, 0);
}

static void next_gamma(OZMST_CIPHER_CTX *ctx)
{
    unsigned char counter[8];
    if (!ctx->seeded) {
        ozmst270_alg3_encrypt(&ctx->block, ctx->iv, ctx->stream);
        ctx->n3 = load32(ctx->stream);
        ctx->n4 = load32(ctx->stream + 4);
        ctx->seeded = 1;
    }
    ctx->n3 += OZMST_C2;
    ctx->n4 = add_mod_ffffffff(ctx->n4, OZMST_C1);
    store32(counter, ctx->n3);
    store32(counter + 4, ctx->n4);
    ozmst270_alg3_encrypt(&ctx->block, counter, ctx->stream);
    OPENSSL_cleanse(counter, sizeof(counter));
    ctx->used = 0;
}

static int update(void *vctx, unsigned char *out, size_t *outl, size_t outsize,
                  const unsigned char *in, size_t inl)
{
    OZMST_CIPHER_CTX *ctx = vctx;
    const unsigned char *src = in;
    unsigned char *copy = NULL;
    size_t i, written = 0;

    if (outl == NULL || !ctx->initialized)
        return 0;
    *outl = 0;
    if (inl == 0)
        return 1;
    if (in == NULL || out == NULL)
        return 0;
    if (ctx->mode == OZMST_ECB) {
        if (inl > SIZE_MAX - ctx->pending_len
            || (ctx->pending_len + inl) / 8 > outsize / 8)
            return 0;
        if (in == out) {
            copy = OPENSSL_memdup(in, inl);
            if (copy == NULL)
                return 0;
            src = copy;
        }
        for (i = 0; i < inl; ++i) {
            ctx->pending[ctx->pending_len++] = src[i];
            if (ctx->pending_len == 8) {
                if (ctx->encrypt)
                    ozmst270_alg3_encrypt(&ctx->block, ctx->pending,
                                          out + written);
                else
                    ozmst270_alg3_decrypt(&ctx->block, ctx->pending,
                                          out + written);
                written += 8;
                ctx->pending_len = 0;
            }
        }
        OPENSSL_clear_free(copy, inl);
    } else {
        if (outsize < inl)
            return 0;
        for (i = 0; i < inl; ++i) {
            unsigned char input = in[i], result;
            if (ctx->used == 8) {
                if (ctx->mode == OZMST_GAMMA)
                    next_gamma(ctx);
                else {
                    ozmst270_alg3_encrypt(&ctx->block, ctx->feedback,
                                          ctx->stream);
                    ctx->used = 0;
                }
            }
            result = input ^ ctx->stream[ctx->used];
            out[i] = result;
            if (ctx->mode == OZMST_CFB) {
                ctx->next_feedback[ctx->used] =
                    ctx->encrypt ? result : input;
            }
            if (++ctx->used == 8 && ctx->mode == OZMST_CFB)
                memcpy(ctx->feedback, ctx->next_feedback, 8);
        }
        written = inl;
    }
    *outl = written;
    return 1;
}

static int final(void *vctx, unsigned char *out, size_t *outl, size_t outsize)
{
    OZMST_CIPHER_CTX *ctx = vctx;
    (void)out;
    (void)outsize;
    if (outl == NULL || !ctx->initialized
        || (ctx->mode == OZMST_ECB && ctx->pending_len != 0))
        return 0;
    *outl = 0;
    return 1;
}

static int cipher(void *vctx, unsigned char *out, size_t *outl,
                  size_t outsize, const unsigned char *in, size_t inl)
{
    OZMST_CIPHER_CTX *ctx = vctx;
    if (ctx->mode == OZMST_ECB && inl % 8 != 0)
        return 0;
    return update(vctx, out, outl, outsize, in, inl);
}

static int get_params(OSSL_PARAM params[], enum ozmst_mode mode)
{
    OSSL_PARAM *p;
    if (((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE)) != NULL
         && !OSSL_PARAM_set_size_t(p, mode == OZMST_ECB ? 8 : 1))
        || ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN)) != NULL
            && !OSSL_PARAM_set_size_t(p, 32))
        || ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN)) != NULL
            && !OSSL_PARAM_set_size_t(p, mode == OZMST_ECB ? 0 : 8))
        || ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE)) != NULL
            && !OSSL_PARAM_set_uint(p, mode == OZMST_ECB ? EVP_CIPH_ECB_MODE
                : mode == OZMST_CFB ? EVP_CIPH_CFB_MODE : EVP_CIPH_CTR_MODE)))
        return 0;
    return 1;
}

static int ecb_get_params(OSSL_PARAM params[])
{
    return get_params(params, OZMST_ECB);
}

static int gamma_get_params(OSSL_PARAM params[])
{
    return get_params(params, OZMST_GAMMA);
}

static int cfb_get_params(OSSL_PARAM params[])
{
    return get_params(params, OZMST_CFB);
}

static const OSSL_PARAM *gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
        OSSL_PARAM_END
    };
    (void)provctx;
    return params;
}

#define CIPHER_DISPATCH(name)                                               \
    const OSSL_DISPATCH ozmst270_##name##_functions[] = {               \
        { OSSL_FUNC_CIPHER_NEWCTX, (void (*)(void))name##_newctx },         \
        { OSSL_FUNC_CIPHER_FREECTX, (void (*)(void))freectx },              \
        { OSSL_FUNC_CIPHER_DUPCTX, (void (*)(void))dupctx },                \
        { OSSL_FUNC_CIPHER_ENCRYPT_INIT, (void (*)(void))encrypt_init },    \
        { OSSL_FUNC_CIPHER_DECRYPT_INIT, (void (*)(void))decrypt_init },    \
        { OSSL_FUNC_CIPHER_UPDATE, (void (*)(void))update },                \
        { OSSL_FUNC_CIPHER_FINAL, (void (*)(void))final },                  \
        { OSSL_FUNC_CIPHER_CIPHER, (void (*)(void))cipher },                \
        { OSSL_FUNC_CIPHER_GET_PARAMS, (void (*)(void))name##_get_params }, \
        { OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (void (*)(void))get_ctx_params }, \
        { OSSL_FUNC_CIPHER_GETTABLE_PARAMS, (void (*)(void))gettable_params }, \
        { OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (void (*)(void))set_ctx_params }, \
        { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,                            \
          (void (*)(void))settable_ctx_params },                            \
        { 0, NULL }                                                        \
    }

CIPHER_DISPATCH(ecb);
CIPHER_DISPATCH(gamma);
CIPHER_DISPATCH(cfb);
