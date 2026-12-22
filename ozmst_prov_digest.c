/* O'zMSt 285 algorithm 2 with a caller-supplied K1..K8 table. */
#include <string.h>

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>

#include "gosthash.h"

#define OZMST_SBOX_PARAM "ozmst-sbox"
#define OZMST_EMPTY_BLOCK_PARAM "ozmst-empty-block"

typedef struct {
    gost_ctx cipher;
    gost_hash_ctx hash;
    unsigned char sbox[128];
    unsigned int has_sbox : 1;
    unsigned int empty_message_block : 1;
    unsigned int initialized : 1;
} OZMST_DIGEST_CTX;

static void *newctx(void *provctx)
{
    OZMST_DIGEST_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));
    (void)provctx;
    if (ctx != NULL)
        ctx->empty_message_block = 1;
    return ctx;
}

static void freectx(void *vctx)
{
    OZMST_DIGEST_CTX *ctx = vctx;
    if (ctx != NULL)
        OPENSSL_clear_free(ctx, sizeof(*ctx));
}

static void *dupctx(void *vctx)
{
    OZMST_DIGEST_CTX *src = vctx;
    OZMST_DIGEST_CTX *copy;

    if (src == NULL || (copy = OPENSSL_malloc(sizeof(*copy))) == NULL)
        return NULL;
    memcpy(copy, src, sizeof(*copy));
    copy->hash.cipher_ctx = &copy->cipher;
    return copy;
}

static int set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    OZMST_DIGEST_CTX *ctx = vctx;
    const OSSL_PARAM *p, *empty;
    const void *data = NULL;
    size_t len = 0, i;
    unsigned int empty_block = ctx->empty_message_block;

    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate_const(params, OZMST_SBOX_PARAM);
    empty = OSSL_PARAM_locate_const(params, OZMST_EMPTY_BLOCK_PARAM);
    if ((p != NULL || empty != NULL) && ctx->initialized)
        return 0;
    if (empty != NULL && (!OSSL_PARAM_get_uint(empty, &empty_block) || empty_block > 1))
        return 0;
    if (p != NULL) {
        if (!OSSL_PARAM_get_octet_string_ptr(p, &data, &len)
            || data == NULL || len != sizeof(ctx->sbox))
            return 0;
        for (i = 0; i < len; ++i)
            if (((const unsigned char *)data)[i] > 15)
                return 0;
        memcpy(ctx->sbox, data, len);
        ctx->has_sbox = 1;
    }
    ctx->empty_message_block = empty_block;
    return 1;
}

static const OSSL_PARAM *settable_ctx_params(void *ctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OZMST_SBOX_PARAM, NULL, 0),
        OSSL_PARAM_uint(OZMST_EMPTY_BLOCK_PARAM, NULL),
        OSSL_PARAM_END
    };
    (void)ctx;
    (void)provctx;
    return params;
}

static int init_hash(OZMST_DIGEST_CTX *ctx, const gost_subst_block *table)
{
    memset(&ctx->hash, 0, sizeof(ctx->hash));
    memset(&ctx->cipher, 0, sizeof(ctx->cipher));
    gost_init(&ctx->cipher, table);
    ctx->hash.cipher_ctx = &ctx->cipher;
    ctx->initialized = 1;
    return 1;
}

static int init_test(void *vctx, const OSSL_PARAM params[])
{
    (void)params;
    return init_hash(vctx, &GostR3411_94_TestParamSet);
}

static int init(void *vctx, const OSSL_PARAM params[])
{
    OZMST_DIGEST_CTX *ctx = vctx;
    gost_subst_block table;
    unsigned char *rows[8] = {
        table.k1, table.k2, table.k3, table.k4,
        table.k5, table.k6, table.k7, table.k8
    };
    size_t i;

    ctx->initialized = 0;
    if (!set_ctx_params(ctx, params) || !ctx->has_sbox)
        return 0;
    for (i = 0; i < 8; ++i)
        memcpy(rows[i], ctx->sbox + 16 * i, 16);
    return init_hash(ctx, &table);
}

static int update(void *vctx, const unsigned char *in, size_t inl)
{
    OZMST_DIGEST_CTX *ctx = vctx;
    if (!ctx->initialized || (in == NULL && inl != 0))
        return 0;
    return inl == 0 || hash_block(&ctx->hash, in, inl);
}

static int final(void *vctx, unsigned char *out, size_t *outl, size_t outsize)
{
    OZMST_DIGEST_CTX *ctx = vctx;
    if (outl == NULL || !ctx->initialized)
        return 0;
    if (out == NULL) {
        *outl = 32;
        return 1;
    }
    if (outsize < 32 || !finish_hash_ex(&ctx->hash, out, ctx->empty_message_block))
        return 0;
    *outl = 32;
    ctx->initialized = 0;
    return 1;
}

static int get_params(OSSL_PARAM params[])
{
    OSSL_PARAM *p;
    if (((p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_BLOCK_SIZE)) != NULL
         && !OSSL_PARAM_set_size_t(p, 32))
        || ((p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_SIZE)) != NULL
            && !OSSL_PARAM_set_size_t(p, 32))
        || ((p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_XOF)) != NULL
            && !OSSL_PARAM_set_int(p, 0)))
        return 0;
    return 1;
}

static const OSSL_PARAM *gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, NULL),
        OSSL_PARAM_int(OSSL_DIGEST_PARAM_XOF, NULL),
        OSSL_PARAM_END
    };
    (void)provctx;
    return params;
}

const OSSL_DISPATCH ozmst285_test_digest_functions[] = {
    { OSSL_FUNC_DIGEST_NEWCTX, (void (*)(void))newctx },
    { OSSL_FUNC_DIGEST_FREECTX, (void (*)(void))freectx },
    { OSSL_FUNC_DIGEST_DUPCTX, (void (*)(void))dupctx },
    { OSSL_FUNC_DIGEST_INIT, (void (*)(void))init_test },
    { OSSL_FUNC_DIGEST_UPDATE, (void (*)(void))update },
    { OSSL_FUNC_DIGEST_FINAL, (void (*)(void))final },
    { OSSL_FUNC_DIGEST_GET_PARAMS, (void (*)(void))get_params },
    { OSSL_FUNC_DIGEST_GETTABLE_PARAMS, (void (*)(void))gettable_params },
    { 0, NULL }
};

const OSSL_DISPATCH ozmst285_explicit_digest_functions[] = {
    { OSSL_FUNC_DIGEST_NEWCTX, (void (*)(void))newctx },
    { OSSL_FUNC_DIGEST_FREECTX, (void (*)(void))freectx },
    { OSSL_FUNC_DIGEST_DUPCTX, (void (*)(void))dupctx },
    { OSSL_FUNC_DIGEST_INIT, (void (*)(void))init },
    { OSSL_FUNC_DIGEST_UPDATE, (void (*)(void))update },
    { OSSL_FUNC_DIGEST_FINAL, (void (*)(void))final },
    { OSSL_FUNC_DIGEST_GET_PARAMS, (void (*)(void))get_params },
    { OSSL_FUNC_DIGEST_GETTABLE_PARAMS, (void (*)(void))gettable_params },
    { OSSL_FUNC_DIGEST_SET_CTX_PARAMS, (void (*)(void))set_ctx_params },
    { OSSL_FUNC_DIGEST_SETTABLE_CTX_PARAMS, (void (*)(void))settable_ctx_params },
    { 0, NULL }
};
