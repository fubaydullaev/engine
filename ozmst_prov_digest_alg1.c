/* O'zMSt 285 algorithm 1, 256-bit form with explicit public parameters. */
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>
#include "ozmst285_alg1.h"
#include "ozmst285_alg1_checked.h"

typedef struct {
    OZMST285_ALG1_CTX hash;
    unsigned char key[32], compression[256];
    int has_key, has_compression, functional;
    enum ozmst285_alg1_r_source source;
} DIGEST_CTX;

static void *newctx(void *provctx)
{
    DIGEST_CTX *ctx;
    (void)provctx;
    ctx = OPENSSL_zalloc(sizeof(DIGEST_CTX));
    if (ctx != NULL) ctx->source = OZMST285_ALG1_ANNEX_FIRST_R;
    return ctx;
}

static void freectx(void *vctx)
{
    OPENSSL_clear_free(vctx, sizeof(DIGEST_CTX));
}

static void *dupctx(void *vctx)
{
    return OPENSSL_memdup(vctx, sizeof(DIGEST_CTX));
}

static int read_octets(const OSSL_PARAM params[], const char *name,
                       unsigned char *out, size_t size, int *present)
{
    const OSSL_PARAM *p;
    const void *data;
    size_t len;
    if (params == NULL || (p = OSSL_PARAM_locate_const(params, name)) == NULL)
        return 1;
    if (!OSSL_PARAM_get_octet_string_ptr(p, &data, &len) || data == NULL || len != size)
        return 0;
    memcpy(out, data, size);
    *present = 1;
    return 1;
}

static int read_source(const OSSL_PARAM params[], enum ozmst285_alg1_r_source *source)
{
    const OSSL_PARAM *p;
    char text[32], *out = text;
    if (params == NULL || (p = OSSL_PARAM_locate_const(params, "ozmst-r-source")) == NULL)
        return 1;
    if (!OSSL_PARAM_get_utf8_string(p, &out, sizeof(text))) return 0;
    if (strcmp(text, "ANNEX-FIRST") == 0) *source = OZMST285_ALG1_ANNEX_FIRST_R;
    else if (strcmp(text, "CLAUSE-SECOND") == 0) *source = OZMST285_ALG1_CLAUSE_SECOND_R;
    else return 0;
    return 1;
}

/* Policy is explicit and sticky across NULL-parameter reinitialization.
 * FUNCTIONAL requires CLAUSE-SECOND; it never silently changes the R source.
 */
static int read_policy(const OSSL_PARAM params[],int *functional)
{
    const OSSL_PARAM *p;char text[32],*out=text;
    if(params==NULL || (p=OSSL_PARAM_locate_const(params,"ozmst-key-policy"))==NULL)return 1;
    if(!OSSL_PARAM_get_utf8_string(p,&out,sizeof(text)))return 0;
    if(strcmp(text,"EXPLICIT")==0)*functional=0;
    else if(strcmp(text,"FUNCTIONAL")==0)*functional=1;
    else return 0;
    return 1;
}

static int init(void *vctx, const OSSL_PARAM params[])
{
    DIGEST_CTX *ctx = vctx, candidate = *ctx;
    int ok;
    OPENSSL_cleanse(&ctx->hash, sizeof(ctx->hash));
    ok = read_octets(params, "ozmst-hash-key", candidate.key, sizeof(candidate.key), &candidate.has_key)
        && read_octets(params, "ozmst-compression", candidate.compression,
                       sizeof(candidate.compression), &candidate.has_compression)
        && read_source(params, &candidate.source)
        && read_policy(params, &candidate.functional)
        && candidate.has_key && candidate.has_compression
        && (candidate.functional
            ? (candidate.source==OZMST285_ALG1_CLAUSE_SECOND_R
               && ozmst285_alg1_init_checked(&candidate.hash,candidate.key,32,candidate.compression,256))
            : ozmst285_alg1_init_ex(&candidate.hash, candidate.key, candidate.compression, candidate.source));
    if (ok) *ctx = candidate;
    OPENSSL_cleanse(&candidate, sizeof(candidate));
    return ok;
}

static int get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    DIGEST_CTX *ctx = vctx;
    OSSL_PARAM *p = OSSL_PARAM_locate(params, "ozmst-r-source");
    const char *text = ctx->source == OZMST285_ALG1_ANNEX_FIRST_R ? "ANNEX-FIRST" : "CLAUSE-SECOND";
    if(p!=NULL && !OSSL_PARAM_set_utf8_string(p,text))return 0;
    p=OSSL_PARAM_locate(params,"ozmst-key-policy");
    return p==NULL || OSSL_PARAM_set_utf8_string(p,ctx->functional?"FUNCTIONAL":"EXPLICIT");
}

static const OSSL_PARAM *gettable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string("ozmst-r-source", NULL, 0),
        OSSL_PARAM_utf8_string("ozmst-key-policy", NULL, 0), OSSL_PARAM_END
    };
    (void)vctx; (void)provctx;
    return params;
}

static int update(void *vctx, const unsigned char *data, size_t len)
{
    DIGEST_CTX *ctx = vctx;
    return ozmst285_alg1_update(&ctx->hash, data, len);
}

static int final(void *vctx, unsigned char *out, size_t *outl, size_t outsize)
{
    DIGEST_CTX *ctx = vctx;
    if (outl == NULL || !ctx->hash.initialized)
        return 0;
    *outl = 32;
    return out == NULL || (outsize >= 32 && ozmst285_alg1_final(&ctx->hash, out));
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

const OSSL_DISPATCH ozmst285_alg1_digest_functions[] = {
    { OSSL_FUNC_DIGEST_NEWCTX, (void (*)(void))newctx },
    { OSSL_FUNC_DIGEST_FREECTX, (void (*)(void))freectx },
    { OSSL_FUNC_DIGEST_DUPCTX, (void (*)(void))dupctx },
    { OSSL_FUNC_DIGEST_INIT, (void (*)(void))init },
    { OSSL_FUNC_DIGEST_UPDATE, (void (*)(void))update },
    { OSSL_FUNC_DIGEST_FINAL, (void (*)(void))final },
    { OSSL_FUNC_DIGEST_GET_CTX_PARAMS, (void (*)(void))get_ctx_params },
    { OSSL_FUNC_DIGEST_GETTABLE_CTX_PARAMS, (void (*)(void))gettable_ctx_params },
    { OSSL_FUNC_DIGEST_GET_PARAMS, (void (*)(void))get_params },
    { OSSL_FUNC_DIGEST_GETTABLE_PARAMS, (void (*)(void))gettable_params },
    { 0, NULL }
};
