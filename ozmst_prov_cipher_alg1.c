/* Explicit-interpretation O‘zMSt 270 algorithm 1 EVP prototypes; no production OID. */
#include <stdint.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include "ozmst270_alg1.h"

typedef struct {
    OZMST270_ALG1_CTX block;
    unsigned char key[64], iv[32], feedback[32], pending[32];
    size_t pending_len;
    enum ozmst270_alg1_schedule schedule;
    int cbc, encrypt, has_key, has_iv, initialized;
} ALG1_CTX;

static void invalidate(ALG1_CTX *ctx)
{
    ozmst270_alg1_clear(&ctx->block);
    OPENSSL_cleanse(ctx->key,sizeof(ctx->key)); OPENSSL_cleanse(ctx->iv,sizeof(ctx->iv));
    OPENSSL_cleanse(ctx->feedback,sizeof(ctx->feedback)); OPENSSL_cleanse(ctx->pending,sizeof(ctx->pending));
    ctx->pending_len=0; ctx->has_key=ctx->has_iv=ctx->initialized=0;
}
static void *newctx(int cbc, enum ozmst270_alg1_schedule schedule)
{
    ALG1_CTX *ctx=OPENSSL_zalloc(sizeof(*ctx));
    if (ctx != NULL) { ctx->cbc=cbc; ctx->schedule=schedule; }
    return ctx;
}
#define NEWCTX(name, cbc, schedule) static void *name##_newctx(void *provctx) { (void)provctx; return newctx(cbc,schedule); }
NEWCTX(annex_ecb,0,OZMST270_ALG1_ANNEX_A_LEFT83)
NEWCTX(annex_cbc,1,OZMST270_ALG1_ANNEX_A_LEFT83)
NEWCTX(clause_ecb,0,OZMST270_ALG1_CLAUSE_RIGHT83)
NEWCTX(clause_cbc,1,OZMST270_ALG1_CLAUSE_RIGHT83)
static void freectx(void *vctx) { OPENSSL_clear_free(vctx,sizeof(ALG1_CTX)); }
static void *dupctx(void *vctx) { return OPENSSL_memdup(vctx,sizeof(ALG1_CTX)); }

static int set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    ALG1_CTX *ctx=vctx;
    const OSSL_PARAM *p;
    size_t value;
    unsigned int padding;
    if (params == NULL) return 1;
    p=OSSL_PARAM_locate_const(params,OSSL_CIPHER_PARAM_PADDING);
    if (p != NULL && (!OSSL_PARAM_get_uint(p,&padding) || padding != 0)) return 0;
    p=OSSL_PARAM_locate_const(params,OSSL_CIPHER_PARAM_KEYLEN);
    if (p != NULL && (!OSSL_PARAM_get_size_t(p,&value) || value != 64)) return 0;
    p=OSSL_PARAM_locate_const(params,OSSL_CIPHER_PARAM_IVLEN);
    if (p != NULL && (!OSSL_PARAM_get_size_t(p,&value) || value != (ctx->cbc ? 32u : 0u))) return 0;
    return 1;
}
static int init(void *vctx, const unsigned char *key, size_t keylen,
                const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[], int encrypt)
{
    ALG1_CTX *ctx=vctx;
    ctx->initialized=0;
    ctx->pending_len=0; OPENSSL_cleanse(ctx->pending,sizeof(ctx->pending));
    if (!set_ctx_params(ctx,params)) goto fail;
    if (key != NULL) {
        if (keylen != 64) goto fail;
        memcpy(ctx->key,key,64); ctx->has_key=1;
    }
    if (iv != NULL) {
        if (!ctx->cbc || ivlen != 32) goto fail;
        memcpy(ctx->iv,iv,32); memcpy(ctx->feedback,iv,32); ctx->has_iv=1;
    }
    ctx->encrypt=encrypt;
    /* Permit the ordinary EVP bind/configure phase without a key. */
    if (!ctx->has_key) return 1;
    if ((ctx->cbc && !ctx->has_iv) ||
        !ozmst270_alg1_init(&ctx->block,ctx->key,32,ctx->key+32,32,ctx->schedule)) goto fail;
    if (ctx->cbc) memcpy(ctx->feedback,ctx->iv,32);
    ctx->initialized=1; return 1;
fail:
    invalidate(ctx); return 0;
}
static int encrypt_init(void *ctx, const unsigned char *key, size_t keylen,
                        const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[])
{ return init(ctx,key,keylen,iv,ivlen,params,1); }
static int decrypt_init(void *ctx, const unsigned char *key, size_t keylen,
                        const unsigned char *iv, size_t ivlen, const OSSL_PARAM params[])
{ return init(ctx,key,keylen,iv,ivlen,params,0); }

static int update(void *vctx, unsigned char *out, size_t *outl, size_t outsize,
                  const unsigned char *in, size_t inl)
{
    ALG1_CTX *ctx=vctx;
    unsigned char *saved=NULL, result[32];
    size_t needed, take, written=0, saved_len=inl;
    if (outl == NULL) return 0;
    *outl=0;
    if (!ctx->initialized || (inl != 0 && in == NULL) || inl > SIZE_MAX-ctx->pending_len) return 0;
    needed=((inl+ctx->pending_len)/32u)*32u;
    if (outsize < needed || (needed != 0 && out == NULL)) return 0;
    /* A pending partial block can make output overtake unread exact-in-place input. */
    if (inl != 0 && out == in && ctx->pending_len != 0) {
        saved=OPENSSL_memdup(in,inl);
        if (saved == NULL) return 0;
        in=saved;
    }
    while (inl != 0) {
        take=32u-ctx->pending_len; if (take > inl) take=inl;
        memcpy(ctx->pending+ctx->pending_len,in,take); ctx->pending_len+=take; in+=take; inl-=take;
        if (ctx->pending_len != 32) continue;
        if (ctx->cbc) {
            ozmst270_alg1_cbc(&ctx->block,ctx->pending,result,32,ctx->feedback,ctx->encrypt);
            memcpy(ctx->feedback,ctx->encrypt ? result : ctx->pending,32);
        } else if (ctx->encrypt) ozmst270_alg1_encrypt(&ctx->block,ctx->pending,result);
        else ozmst270_alg1_decrypt(&ctx->block,ctx->pending,result);
        memcpy(out+written,result,32); written+=32; ctx->pending_len=0;
        OPENSSL_cleanse(ctx->pending,sizeof(ctx->pending));
    }
    OPENSSL_cleanse(result,sizeof(result)); OPENSSL_clear_free(saved,saved_len);
    *outl=written; return 1;
}
static int final(void *vctx, unsigned char *out, size_t *outl, size_t outsize)
{
    ALG1_CTX *ctx=vctx;
    int ok;
    (void)out; (void)outsize;
    if (outl == NULL) return 0;
    *outl=0;
    if (!ctx->initialized) return 0;
    ok=ctx->pending_len==0; ctx->initialized=0; ctx->pending_len=0;
    OPENSSL_cleanse(ctx->pending,sizeof(ctx->pending)); return ok;
}
static int cipher(void *vctx, unsigned char *out, size_t *outl, size_t outsize,
                  const unsigned char *in, size_t inl)
{
    ALG1_CTX *ctx=vctx;
    if (outl == NULL) return 0;
    *outl=0;
    if (ctx->pending_len != 0 || inl%32u != 0) return 0;
    return update(vctx,out,outl,outsize,in,inl);
}
static int get_params(OSSL_PARAM params[], int cbc)
{
    OSSL_PARAM *p;
    if (((p=OSSL_PARAM_locate(params,OSSL_CIPHER_PARAM_BLOCK_SIZE)) != NULL && !OSSL_PARAM_set_size_t(p,32)) ||
        ((p=OSSL_PARAM_locate(params,OSSL_CIPHER_PARAM_KEYLEN)) != NULL && !OSSL_PARAM_set_size_t(p,64)) ||
        ((p=OSSL_PARAM_locate(params,OSSL_CIPHER_PARAM_IVLEN)) != NULL && !OSSL_PARAM_set_size_t(p,cbc ? 32 : 0)) ||
        ((p=OSSL_PARAM_locate(params,OSSL_CIPHER_PARAM_MODE)) != NULL && !OSSL_PARAM_set_uint(p,cbc ? EVP_CIPH_CBC_MODE : EVP_CIPH_ECB_MODE))) return 0;
    return 1;
}
static int ecb_get_params(OSSL_PARAM params[]) { return get_params(params,0); }
static int cbc_get_params(OSSL_PARAM params[]) { return get_params(params,1); }
static int get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    ALG1_CTX *ctx=vctx;
    OSSL_PARAM *p;
    if (!get_params(params,ctx->cbc)) return 0;
    p=OSSL_PARAM_locate(params,OSSL_CIPHER_PARAM_PADDING);
    if (p != NULL && !OSSL_PARAM_set_uint(p,0)) return 0;
    p=OSSL_PARAM_locate(params,OSSL_CIPHER_PARAM_IV);
    if (p != NULL && (!ctx->cbc || !ctx->has_iv || !OSSL_PARAM_set_octet_string(p,ctx->iv,32))) return 0;
    p=OSSL_PARAM_locate(params,OSSL_CIPHER_PARAM_UPDATED_IV);
    if (p != NULL && (!ctx->cbc || !ctx->has_iv || !OSSL_PARAM_set_octet_string(p,ctx->feedback,32))) return 0;
    return 1;
}
static const OSSL_PARAM *gettable_params(void *provctx)
{
    static const OSSL_PARAM params[]={
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE,NULL), OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN,NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN,NULL), OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE,NULL), OSSL_PARAM_END};
    (void)provctx; return params;
}
static const OSSL_PARAM *gettable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM params[]={
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE,NULL), OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN,NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN,NULL), OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE,NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING,NULL), OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_IV,NULL,0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_UPDATED_IV,NULL,0), OSSL_PARAM_END};
    (void)cctx; (void)provctx; return params;
}
static const OSSL_PARAM *settable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM params[]={OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING,NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN,NULL), OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN,NULL), OSSL_PARAM_END};
    (void)cctx; (void)provctx; return params;
}
#define DISPATCH(name, mode) \
const OSSL_DISPATCH ozmst270_alg1_##name##_functions[]={ \
    {OSSL_FUNC_CIPHER_NEWCTX,(void (*)(void))name##_newctx}, \
    {OSSL_FUNC_CIPHER_FREECTX,(void (*)(void))freectx}, {OSSL_FUNC_CIPHER_DUPCTX,(void (*)(void))dupctx}, \
    {OSSL_FUNC_CIPHER_ENCRYPT_INIT,(void (*)(void))encrypt_init}, {OSSL_FUNC_CIPHER_DECRYPT_INIT,(void (*)(void))decrypt_init}, \
    {OSSL_FUNC_CIPHER_UPDATE,(void (*)(void))update}, {OSSL_FUNC_CIPHER_FINAL,(void (*)(void))final}, \
    {OSSL_FUNC_CIPHER_CIPHER,(void (*)(void))cipher}, {OSSL_FUNC_CIPHER_GET_PARAMS,(void (*)(void))mode##_get_params}, \
    {OSSL_FUNC_CIPHER_GET_CTX_PARAMS,(void (*)(void))get_ctx_params}, {OSSL_FUNC_CIPHER_SET_CTX_PARAMS,(void (*)(void))set_ctx_params}, \
    {OSSL_FUNC_CIPHER_GETTABLE_PARAMS,(void (*)(void))gettable_params}, \
    {OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,(void (*)(void))gettable_ctx_params}, \
    {OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,(void (*)(void))settable_ctx_params}, {0,NULL}}
DISPATCH(annex_ecb,ecb);
DISPATCH(annex_cbc,cbc);
DISPATCH(clause_ecb,ecb);
DISPATCH(clause_cbc,cbc);
