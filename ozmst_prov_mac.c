/*
 * O'zMSt 270:2024 algorithm 3 imitation tag, explicit 1..32-bit width.
 * The caller supplies the K1..K8 substitution block as "ozmst-sbox".
 */
#include <string.h>
#include <stdint.h>

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>

#include "ozmst270_alg3.h"

#define OZMST_SBOX_PARAM "ozmst-sbox"
#define OZMST_TAG_BITS_PARAM "ozmst-tag-bits"

typedef struct {
    gost_ctx block;
    unsigned char key[32], sbox[128], state[8], pending[8];
    size_t pending_len, blocks;
    unsigned int tag_bits;
    unsigned int has_key : 1;
    unsigned int has_sbox : 1;
    unsigned int initialized : 1;
} OZMST_MAC_CTX;

static void *newctx(void *provctx)
{
    OZMST_MAC_CTX *ctx;
    (void)provctx;
    ctx = OPENSSL_zalloc(sizeof(OZMST_MAC_CTX));
    if (ctx != NULL)
        ctx->tag_bits = 32;
    return ctx;
}

static void freectx(void *vctx)
{
    OZMST_MAC_CTX *ctx = vctx;
    if (ctx != NULL) {
        gost_destroy(&ctx->block);
        OPENSSL_clear_free(ctx, sizeof(*ctx));
    }
}

static void *dupctx(void *vctx)
{
    OZMST_MAC_CTX *copy = OPENSSL_malloc(sizeof(*copy));
    if (copy != NULL)
        memcpy(copy, vctx, sizeof(*copy));
    return copy;
}

static int set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    OZMST_MAC_CTX *ctx = vctx;
    const OSSL_PARAM *p;
    const void *data;
    size_t len, i;

    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate_const(params, OZMST_TAG_BITS_PARAM);
    if (p != NULL) {
        unsigned int bits;
        if (ctx->initialized || !OSSL_PARAM_get_uint(p, &bits) || bits < 1 || bits > 32)
            return 0;
        ctx->tag_bits = bits;
    }
    p = OSSL_PARAM_locate_const(params, OZMST_SBOX_PARAM);
    if (p != NULL) {
        if (ctx->initialized
            || !OSSL_PARAM_get_octet_string_ptr(p, &data, &len)
            || data == NULL || len != sizeof(ctx->sbox))
            return 0;
        for (i = 0; i < len; ++i)
            if (((const unsigned char *)data)[i] > 15)
                return 0;
        memcpy(ctx->sbox, data, len);
        ctx->has_sbox = 1;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_KEY);
    if (p != NULL) {
        if (ctx->initialized
            || !OSSL_PARAM_get_octet_string_ptr(p, &data, &len)
            || data == NULL || len != sizeof(ctx->key))
            return 0;
        memcpy(ctx->key, data, len);
        ctx->has_key = 1;
    }
    return 1;
}

static const OSSL_PARAM *settable_ctx_params(void *mctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OZMST_SBOX_PARAM, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_MAC_PARAM_KEY, NULL, 0),
        OSSL_PARAM_uint(OZMST_TAG_BITS_PARAM, NULL),
        OSSL_PARAM_END
    };
    (void)mctx;
    (void)provctx;
    return params;
}

static int init(void *vctx, const unsigned char *key, size_t keylen,
                const OSSL_PARAM params[])
{
    OZMST_MAC_CTX *ctx = vctx;

    ctx->initialized = 0;
    if (!set_ctx_params(ctx, params))
        return 0;
    if (key != NULL) {
        if (keylen != sizeof(ctx->key))
            return 0;
        memcpy(ctx->key, key, sizeof(ctx->key));
        ctx->has_key = 1;
    }
    if (!ctx->has_key || !ctx->has_sbox
        || !ozmst270_alg3_init(&ctx->block, ctx->key, sizeof(ctx->key),
                              ctx->sbox, sizeof(ctx->sbox)))
        return 0;
    memset(ctx->state, 0, sizeof(ctx->state));
    memset(ctx->pending, 0, sizeof(ctx->pending));
    ctx->pending_len = 0;
    ctx->blocks = 0;
    ctx->initialized = 1;
    return 1;
}

static int update(void *vctx, const unsigned char *in, size_t inl)
{
    OZMST_MAC_CTX *ctx = vctx;
    size_t i;

    if (!ctx->initialized || (inl != 0 && in == NULL))
        return 0;
    for (i = 0; i < inl; ++i) {
        ctx->pending[ctx->pending_len++] = in[i];
        if (ctx->pending_len == 8) {
            mac_block(&ctx->block, ctx->state, ctx->pending);
            ctx->pending_len = 0;
            if (ctx->blocks < 2)
                ++ctx->blocks;
        }
    }
    return 1;
}

static int final(void *vctx, unsigned char *out, size_t *outl, size_t outsize)
{
    OZMST_MAC_CTX *ctx = vctx;

    if (outl == NULL || !ctx->initialized)
        return 0;
    *outl = (ctx->tag_bits + 7) / 8;
    if (out == NULL)
        return 1;
    /* Section 7.6.1 requires at least two blocks, including a padded tail. */
    if (outsize < *outl || (ctx->blocks < 2
                       && (ctx->blocks == 0 || ctx->pending_len == 0)))
        return 0;
    if (ctx->pending_len != 0) {
        memset(ctx->pending + ctx->pending_len, 0,
               sizeof(ctx->pending) - ctx->pending_len);
        mac_block(&ctx->block, ctx->state, ctx->pending);
    }
    {
        uint32_t selected = (uint32_t)ctx->state[0] | ((uint32_t)ctx->state[1] << 8)
            | ((uint32_t)ctx->state[2] << 16) | ((uint32_t)ctx->state[3] << 24);
        size_t i;
        selected >>= 32 - ctx->tag_bits;
        for (i = 0; i < *outl; ++i)
            out[i] = (unsigned char)(selected >> (8 * i));
    }
    ctx->initialized = 0;
    return 1;
}

static int get_params(OSSL_PARAM params[])
{
    OSSL_PARAM *p;
    if (((p = OSSL_PARAM_locate(params, OSSL_MAC_PARAM_SIZE)) != NULL
         && !OSSL_PARAM_set_size_t(p, 4))
        || ((p = OSSL_PARAM_locate(params, OSSL_MAC_PARAM_BLOCK_SIZE)) != NULL
            && !OSSL_PARAM_set_size_t(p, 8)))
        return 0;
    return 1;
}

static int get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    OZMST_MAC_CTX *ctx = vctx;
    OSSL_PARAM *p;
    if (!get_params(params))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_MAC_PARAM_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, (ctx->tag_bits + 7) / 8))
        return 0;
    p = OSSL_PARAM_locate(params, OZMST_TAG_BITS_PARAM);
    return p == NULL || OSSL_PARAM_set_uint(p, ctx->tag_bits);
}

static const OSSL_PARAM *gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_END
    };
    (void)provctx;
    return params;
}

static const OSSL_PARAM *gettable_ctx_params(void *mctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_uint(OZMST_TAG_BITS_PARAM, NULL),
        OSSL_PARAM_END
    };
    (void)mctx;
    (void)provctx;
    return params;
}

const OSSL_DISPATCH ozmst270_mac_functions[] = {
    { OSSL_FUNC_MAC_NEWCTX, (void (*)(void))newctx },
    { OSSL_FUNC_MAC_FREECTX, (void (*)(void))freectx },
    { OSSL_FUNC_MAC_DUPCTX, (void (*)(void))dupctx },
    { OSSL_FUNC_MAC_INIT, (void (*)(void))init },
    { OSSL_FUNC_MAC_UPDATE, (void (*)(void))update },
    { OSSL_FUNC_MAC_FINAL, (void (*)(void))final },
    { OSSL_FUNC_MAC_GET_PARAMS, (void (*)(void))get_params },
    { OSSL_FUNC_MAC_GET_CTX_PARAMS, (void (*)(void))get_ctx_params },
    { OSSL_FUNC_MAC_SET_CTX_PARAMS, (void (*)(void))set_ctx_params },
    { OSSL_FUNC_MAC_GETTABLE_PARAMS, (void (*)(void))gettable_params },
    { OSSL_FUNC_MAC_GETTABLE_CTX_PARAMS, (void (*)(void))gettable_ctx_params },
    { OSSL_FUNC_MAC_SETTABLE_CTX_PARAMS, (void (*)(void))settable_ctx_params },
    { 0, NULL }
};
