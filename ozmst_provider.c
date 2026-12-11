/* Independently loadable OpenSSL provider for O'zMSt algorithms. */
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>

#include "gost_prov.h"

#define OZMST_PROPERTIES "provider=ozmstprov"

extern const OSSL_DISPATCH ozmst285_test_digest_functions[];
extern const OSSL_DISPATCH ozmst285_alg1_digest_functions[];
extern const OSSL_DISPATCH ozmst285_explicit_digest_functions[];
extern const OSSL_DISPATCH ozmst270_ecb_functions[];
extern const OSSL_DISPATCH ozmst270_alg1_annex_ecb_functions[];
extern const OSSL_DISPATCH ozmst270_alg1_annex_cbc_functions[];
extern const OSSL_DISPATCH ozmst270_alg1_clause_ecb_functions[];
extern const OSSL_DISPATCH ozmst270_alg1_clause_cbc_functions[];
extern const OSSL_DISPATCH ozmst270_gamma_functions[];
extern const OSSL_DISPATCH ozmst270_cfb_functions[];
extern const OSSL_DISPATCH ozmst270_mac_functions[];
extern const OSSL_DISPATCH ozmst286_keymgmt_functions[];
extern const OSSL_DISPATCH ozmst286_explicit_keymgmt_functions[];
extern const OSSL_DISPATCH ozmst286_signature_functions[];

extern const OSSL_DISPATCH ozmst286_alg1_keymgmt_functions[];
extern const OSSL_DISPATCH ozmst286_alg1_signature_functions[];

static const OSSL_ALGORITHM digests[] = {
    { "OZMST285-ALG1-256-EXPLICIT", OZMST_PROPERTIES, ozmst285_alg1_digest_functions },
    { "OZMST285-ALG2-TEST", OZMST_PROPERTIES, ozmst285_test_digest_functions,
      "O'zMSt 285 algorithm 2 Annex C test parameters" },
    { "OZMST285-ALG2-EXPLICIT", OZMST_PROPERTIES, ozmst285_explicit_digest_functions },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM ciphers[] = {
    { "OZMST270-ALG1-ANNEX-A-ECB", OZMST_PROPERTIES, ozmst270_alg1_annex_ecb_functions },
    { "OZMST270-ALG1-ANNEX-A-CBC", OZMST_PROPERTIES, ozmst270_alg1_annex_cbc_functions },
    { "OZMST270-ALG1-CLAUSE-ECB", OZMST_PROPERTIES, ozmst270_alg1_clause_ecb_functions },
    { "OZMST270-ALG1-CLAUSE-CBC", OZMST_PROPERTIES, ozmst270_alg1_clause_cbc_functions },
    { "OZMST270-ALG3-ECB", OZMST_PROPERTIES, ozmst270_ecb_functions },
    { "OZMST270-ALG3-GAMMA", OZMST_PROPERTIES, ozmst270_gamma_functions },
    { "OZMST270-ALG3-CFB", OZMST_PROPERTIES, ozmst270_cfb_functions },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM macs[] = {
    { "OZMST270-ALG3-MAC", OZMST_PROPERTIES, ozmst270_mac_functions },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM keys[] = {
    { "OZMST286-ALG1-EXPLICIT-BE", OZMST_PROPERTIES, ozmst286_alg1_keymgmt_functions },
    { "OZMST286-ALG2-TEST-RAW", OZMST_PROPERTIES, ozmst286_keymgmt_functions },
    { "OZMST286-ALG2-EXPLICIT-RAW", OZMST_PROPERTIES, ozmst286_explicit_keymgmt_functions },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM signatures[] = {
    { "OZMST286-ALG1-EXPLICIT-BE", OZMST_PROPERTIES, ozmst286_alg1_signature_functions },
    { "OZMST286-ALG2-TEST-RAW", OZMST_PROPERTIES, ozmst286_signature_functions },
    { "OZMST286-ALG2-EXPLICIT-RAW", OZMST_PROPERTIES, ozmst286_signature_functions },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *query(void *provctx, int operation, int *no_cache)
{
    (void)provctx;
    *no_cache = 0;
    switch (operation) {
    case OSSL_OP_DIGEST:
        return digests;
    case OSSL_OP_CIPHER:
        return ciphers;
    case OSSL_OP_MAC:
        return macs;
    case OSSL_OP_KEYMGMT:
        return keys;
    case OSSL_OP_SIGNATURE:
        return signatures;
    default:
        return NULL;
    }
}

static const OSSL_PARAM *gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_NAME, NULL, 0),
        OSSL_PARAM_int(OSSL_PROV_PARAM_STATUS, NULL),
        OSSL_PARAM_END
    };
    (void)provctx;
    return params;
}

static int get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    (void)provctx;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "OpenSSL O'zMSt Provider"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
    return p == NULL || OSSL_PARAM_set_int(p, 1);
}

static void teardown(void *vprovctx)
{
    PROV_CTX *ctx = vprovctx;

    OSSL_LIB_CTX_free(ctx->libctx);
    OPENSSL_free(ctx);
}

static const OSSL_DISPATCH functions[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))query },
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))get_params },
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))teardown },
    { 0, NULL }
};

OPENSSL_EXPORT
int OSSL_provider_init(const OSSL_CORE_HANDLE *core, const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out, void **provctx)
{
    PROV_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx == NULL)
        return 0;
    ctx->libctx = OSSL_LIB_CTX_new_child(core, in);
    if (ctx->libctx == NULL) {
        OPENSSL_free(ctx);
        return 0;
    }
    ctx->digest_properties = OZMST_PROPERTIES;
    *provctx = ctx;
    *out = functions;
    return 1;
}
