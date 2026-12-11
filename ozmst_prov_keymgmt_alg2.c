/* SPDX-License-Identifier: Apache-2.0 */
/* Numerical algorithm 2 key lifecycle; no production parameter/PKI assignment. */
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include "gost_prov.h"
#include "ozmst_prov_keymgmt_alg2.h"
#define SCALAR_BYTES 32
#define SIGNATURE_BYTES 64

static OZMST286_KEY *allocate_key(OSSL_LIB_CTX *libctx, int explicit_curve)
{
    OZMST286_KEY *key = OPENSSL_zalloc(sizeof(*key));
    if (key == NULL) return NULL;
    key->libctx = libctx; key->explicit_curve = explicit_curve;
    key->ec = EC_KEY_new_ex(libctx, NULL);
    if (key->ec == NULL) { OPENSSL_free(key); return NULL; }
    return key;
}
static void *key_new(void *provctx)
{ return allocate_key(((PROV_CTX *)provctx)->libctx, 0); }
static void *explicit_key_new(void *provctx)
{ return allocate_key(((PROV_CTX *)provctx)->libctx, 1); }
static void key_free(void *vkey)
{
    OZMST286_KEY *key = vkey;
    if (key != NULL) { EC_KEY_free(key->ec); OPENSSL_clear_free(key, sizeof(*key)); }
}
static int key_has(const void *vkey, int selection)
{
    const OZMST286_KEY *key = vkey;
    return key != NULL && !(selection & ~OSSL_KEYMGMT_SELECT_ALL)
        && key->ec != NULL && EC_KEY_get0_group(key->ec) != NULL
        && (!(selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) || EC_KEY_get0_private_key(key->ec) != NULL)
        && (!(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) || EC_KEY_get0_public_key(key->ec) != NULL);
}
static int import_bn(const OSSL_PARAM params[], const char *name, BIGNUM **bn)
{
    const OSSL_PARAM *param = OSSL_PARAM_locate_const(params, name);

    return param != NULL && param->data_size <= SCALAR_BYTES
        && OSSL_PARAM_get_BN(param, bn);
}

static EC_GROUP *import_explicit_group(const OSSL_PARAM params[])
{
    BIGNUM *p = NULL, *a = NULL, *b = NULL, *order = NULL, *cofactor = NULL;
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *delta = BN_new(), *bound = BN_new(), *cardinality = BN_new();
    BIGNUM *power = BN_new(), *base = BN_new();
    unsigned int i;
    EC_GROUP *group = NULL, *result = NULL;
    EC_POINT *generator = NULL;
    const OSSL_PARAM *param;
    const void *encoded;
    size_t len;

    param = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_EC_GENERATOR);
    if (ctx == NULL || delta == NULL || bound == NULL || cardinality == NULL || power == NULL || base == NULL
        || param == NULL || !OSSL_PARAM_get_octet_string_ptr(param, &encoded, &len)
        || encoded == NULL || len != 65 || ((const unsigned char *)encoded)[0] != 4
        || !import_bn(params, OSSL_PKEY_PARAM_EC_P, &p)
        || !import_bn(params, OSSL_PKEY_PARAM_EC_A, &a)
        || !import_bn(params, OSSL_PKEY_PARAM_EC_B, &b)
        || !import_bn(params, OSSL_PKEY_PARAM_EC_ORDER, &order)
        || !import_bn(params, OSSL_PKEY_PARAM_EC_COFACTOR, &cofactor)
        || BN_num_bits(p) != 256 || BN_num_bits(order) < 255
        || BN_is_zero(a) || BN_is_zero(b) || BN_cmp(a, p) >= 0 || BN_cmp(b, p) >= 0
        || BN_is_zero(cofactor) || BN_num_bits(cofactor) > 3 || BN_get_word(cofactor) > 4
        || BN_check_prime(p, ctx, NULL) != 1 || BN_check_prime(order, ctx, NULL) != 1)
        goto done;

    /* Supplied 1092:2009 section 5.2.3: w != p; J != 0,1728 (the
     * nonzero a,b checks above); and embedding bound B >= 31. The chosen
     * 256-bit p cap with q > 2^254 admits only cofactors 1..4. */
    if (!BN_mul(cardinality, order, cofactor, ctx) || BN_cmp(cardinality, p) == 0
        || !BN_copy(delta, p) || !BN_add_word(delta, 1)
        || !BN_sub(delta, delta, cardinality) || !BN_sqr(delta, delta, ctx)
        || !BN_lshift(bound, p, 2) || BN_cmp(delta, bound) > 0)
        goto done;
    /* q > 4 sqrt(p) under the declared bounds, so the Hasse interval has
     * at most one multiple of q. Group validation below establishes q|w. */
    if (!BN_nnmod(base, p, order, ctx) || !BN_one(power)) goto done;
    for (i = 1; i <= 31; ++i)
        if (!BN_mod_mul(power, power, base, order, ctx) || BN_is_one(power)) goto done;

    group = EC_GROUP_new_curve_GFp(p, a, b, ctx);
    if (group == NULL || (generator = EC_POINT_new(group)) == NULL
        || !EC_POINT_oct2point(group, generator, encoded, len, ctx)
        || !EC_GROUP_set_generator(group, generator, order, cofactor)
        || EC_GROUP_check(group, ctx) != 1)
        goto done;
    result = group;
    group = NULL;
done:
    EC_POINT_free(generator);
    EC_GROUP_free(group);
    BN_free(p);
    BN_free(a);
    BN_free(b);
    BN_free(order);
    BN_free(cofactor);
    BN_free(delta);
    BN_free(bound);
    BN_free(cardinality);
    BN_free(power);
    BN_free(base);
    BN_CTX_free(ctx);
    return result;
}

/* Published Annex B domain for the test-only key type. */
static EC_GROUP *annex_b_group(void)
{
    BIGNUM *p = NULL, *a = NULL, *b = NULL, *order = NULL, *x = NULL, *y = NULL;
    EC_GROUP *group = NULL;
    EC_POINT *generator = NULL;

    if (!BN_hex2bn(&p, "8000000000000000000000000000000000000000000000000000000000000431")
        || !BN_hex2bn(&a, "7")
        || !BN_hex2bn(&b, "5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E")
        || !BN_hex2bn(&order, "8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3")
        || !BN_hex2bn(&x, "2")
        || !BN_hex2bn(&y, "8E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8"))
        goto done;
    group = EC_GROUP_new_curve_GFp(p, a, b, NULL);
    if (group != NULL && ((generator = EC_POINT_new(group)) == NULL
                          || !EC_POINT_set_affine_coordinates(group, generator, x, y, NULL)
                          || !EC_GROUP_set_generator(group, generator, order, BN_value_one()))) {
        EC_GROUP_free(group);
        group = NULL;
    }
done:
    EC_POINT_free(generator);
    BN_free(p);
    BN_free(a);
    BN_free(b);
    BN_free(order);
    BN_free(x);
    BN_free(y);
    return group;
}


static const char *domain_names[] = {
    OSSL_PKEY_PARAM_EC_P, OSSL_PKEY_PARAM_EC_A, OSSL_PKEY_PARAM_EC_B,
    OSSL_PKEY_PARAM_EC_ORDER, OSSL_PKEY_PARAM_EC_COFACTOR,
    OSSL_PKEY_PARAM_EC_GENERATOR
};
static int contains_domain(const OSSL_PARAM params[])
{
    size_t i;
    if (params == NULL) return 0;
    for (i = 0; i < sizeof(domain_names) / sizeof(domain_names[0]); ++i)
        if (OSSL_PARAM_locate_const(params, domain_names[i]) != NULL) return 1;
    return 0;
}
static int parameter_strings_valid(const OSSL_PARAM params[])
{
    const OSSL_PARAM *p;
    const char *value;
    if (params == NULL) return 1;
    if (OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME) != NULL) return 0;
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_EC_FIELD_TYPE);
    if (p != NULL && (!OSSL_PARAM_get_utf8_string_ptr(p, &value) || value == NULL
        || strcmp(value, "prime-field") != 0)) return 0;
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_EC_ENCODING);
    return p == NULL || (OSSL_PARAM_get_utf8_string_ptr(p, &value) && value != NULL
        && strcmp(value, OSSL_PKEY_EC_ENCODING_EXPLICIT) == 0);
}
static EC_GROUP *select_group(int explicit_curve, const OSSL_PARAM params[])
{
    EC_GROUP *group = NULL, *annex = NULL;
    if (!parameter_strings_valid(params)) return NULL;
    if (explicit_curve || contains_domain(params)) group = import_explicit_group(params);
    else group = annex_b_group();
    if (!explicit_curve && group != NULL) {
        annex = annex_b_group();
        if (annex == NULL || EC_GROUP_cmp(group, annex, NULL) != 0) {
            EC_GROUP_free(group); group = NULL;
        }
        EC_GROUP_free(annex);
    }
    return group;
}
static int import_key(void *vkey, int selection, const OSSL_PARAM params[])
{
    OZMST286_KEY *key = vkey;
    EC_KEY *candidate = NULL, *old;
    EC_GROUP *group = NULL;
    EC_POINT *point = NULL, *derived = NULL;
    BIGNUM *d = NULL;
    const OSSL_PARAM *priv, *pub;
    const void *encoded;
    size_t size;
    int ok = 0;
    if (key == NULL || params == NULL || !(selection & (OSSL_KEYMGMT_SELECT_KEYPAIR
        | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS)) || (selection & ~OSSL_KEYMGMT_SELECT_ALL)
        || EC_KEY_get0_group(key->ec) != NULL) return 0;
    group = select_group(key->explicit_curve, params);
    candidate = EC_KEY_new_ex(key->libctx, NULL);
    if (group == NULL || candidate == NULL || !EC_KEY_set_group(candidate, group)) goto done;
    if (!(selection & OSSL_KEYMGMT_SELECT_KEYPAIR)) { ok = 1; goto publish; }
    priv = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)
        ? OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY) : NULL;
    pub = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) && priv == NULL) goto done;
    if (pub != NULL) {
        point = EC_POINT_new(group);
        if (point == NULL || !OSSL_PARAM_get_octet_string_ptr(pub, &encoded, &size)
            || encoded == NULL || size != 65 || ((const unsigned char *)encoded)[0] != 4
            || !EC_POINT_oct2point(group, point, encoded, size, NULL)) goto done;
    }
    if (priv != NULL) {
        d = BN_secure_new(); derived = EC_POINT_new(group);
        if (priv->data_size > 32 || d == NULL || derived == NULL || !OSSL_PARAM_get_BN(priv, &d)
            || BN_is_negative(d) || BN_is_zero(d) || BN_cmp(d, EC_GROUP_get0_order(group)) >= 0) goto done;
        BN_set_flags(d, BN_FLG_CONSTTIME);
        if (!EC_POINT_mul(group, derived, d, NULL, NULL, NULL)
            || (point != NULL && EC_POINT_cmp(group, point, derived, NULL) != 0)
            || !EC_KEY_set_private_key(candidate, d)) goto done;
    }
    if ((point == NULL && derived == NULL) || !EC_KEY_set_public_key(candidate, derived != NULL ? derived : point)
        || EC_KEY_check_key(candidate) != 1) goto done;
    ok = 1;
publish:
    if (ok) { old = key->ec; key->ec = candidate; candidate = NULL; EC_KEY_free(old); }
done:
    EC_KEY_free(candidate); EC_GROUP_free(group); EC_POINT_free(point); EC_POINT_free(derived);
    BN_clear_free(d); return ok;
}
static const OSSL_PARAM *key_types(int selection)
{
    static const OSSL_PARAM types[] = {
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_P, NULL, 0), OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_A, NULL, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_B, NULL, 0), OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_ORDER, NULL, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_COFACTOR, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_EC_GENERATOR, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_FIELD_TYPE, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_ENCODING, NULL, 0), OSSL_PARAM_END
    };
    return (selection & OSSL_KEYMGMT_SELECT_ALL) ? types : NULL;
}

static OSSL_PARAM *make_params(const OZMST286_KEY *key, int selection)
{
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;
    const EC_GROUP *group;
    BIGNUM *p = NULL, *a = NULL, *b = NULL;
    unsigned char generator[65], pub[65];
    if (!key_has(key, selection) || (bld = OSSL_PARAM_BLD_new()) == NULL) goto done;
    group = EC_KEY_get0_group(key->ec);
    if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) {
        p = BN_new(); a = BN_new(); b = BN_new();
        if (p == NULL || a == NULL || b == NULL || !EC_GROUP_get_curve(group,p,a,b,NULL)
            || EC_POINT_point2oct(group,EC_GROUP_get0_generator(group),POINT_CONVERSION_UNCOMPRESSED,
                generator,sizeof(generator),NULL) != sizeof(generator)
            || !OSSL_PARAM_BLD_push_BN(bld,OSSL_PKEY_PARAM_EC_P,p)
            || !OSSL_PARAM_BLD_push_BN(bld,OSSL_PKEY_PARAM_EC_A,a)
            || !OSSL_PARAM_BLD_push_BN(bld,OSSL_PKEY_PARAM_EC_B,b)
            || !OSSL_PARAM_BLD_push_BN(bld,OSSL_PKEY_PARAM_EC_ORDER,EC_GROUP_get0_order(group))
            || !OSSL_PARAM_BLD_push_BN(bld,OSSL_PKEY_PARAM_EC_COFACTOR,EC_GROUP_get0_cofactor(group))
            || !OSSL_PARAM_BLD_push_octet_string(bld,OSSL_PKEY_PARAM_EC_GENERATOR,generator,sizeof(generator))
            || !OSSL_PARAM_BLD_push_utf8_string(bld,OSSL_PKEY_PARAM_EC_FIELD_TYPE,"prime-field",0)
            || !OSSL_PARAM_BLD_push_utf8_string(bld,OSSL_PKEY_PARAM_EC_ENCODING,OSSL_PKEY_EC_ENCODING_EXPLICIT,0)) goto done;
    }
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        if (EC_POINT_point2oct(group,EC_KEY_get0_public_key(key->ec),POINT_CONVERSION_UNCOMPRESSED,
            pub,sizeof(pub),NULL) != sizeof(pub)
            || !OSSL_PARAM_BLD_push_octet_string(bld,OSSL_PKEY_PARAM_PUB_KEY,pub,sizeof(pub))) goto done;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)
        && !OSSL_PARAM_BLD_push_BN(bld,OSSL_PKEY_PARAM_PRIV_KEY,EC_KEY_get0_private_key(key->ec))) goto done;
    params = OSSL_PARAM_BLD_to_param(bld);
done:
    BN_free(p); BN_free(a); BN_free(b); OSSL_PARAM_BLD_free(bld); return params;
}
static int key_export(void *key,int selection,OSSL_CALLBACK *callback,void *argument)
{
    OSSL_PARAM *params;
    int ok;
    if (callback == NULL || (params = make_params(key,selection)) == NULL) return 0;
    ok = callback(params,argument); OSSL_PARAM_free(params); return ok;
}
static int key_validate(const void *vkey,int selection,int checktype)
{
    const OZMST286_KEY *key = vkey;
    OSSL_PARAM *params;
    EC_GROUP *checked;
    const BIGNUM *d;
    int ok;
    if ((checktype != OSSL_KEYMGMT_VALIDATE_FULL_CHECK && checktype != OSSL_KEYMGMT_VALIDATE_QUICK_CHECK)
        || !key_has(key,selection)) return 0;
    params = make_params(key,OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS);
    checked = params != NULL ? select_group(key->explicit_curve,params) : NULL;
    ok = checked != NULL;
    EC_GROUP_free(checked); OSSL_PARAM_free(params);
    if (!ok) return 0;
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        d = EC_KEY_get0_private_key(key->ec);
        if (BN_is_negative(d) || BN_is_zero(d)
            || BN_cmp(d,EC_GROUP_get0_order(EC_KEY_get0_group(key->ec))) >= 0) return 0;
    }
    return !(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) || EC_KEY_check_key(key->ec) == 1;
}
static int key_match(const void *va,const void *vb,int selection)
{
    const OZMST286_KEY *a = va, *b = vb;
    const EC_GROUP *group;
    if (!key_has(a,selection) || !key_has(b,selection)) return 0;
    group = EC_KEY_get0_group(a->ec);
    if (EC_GROUP_cmp(group,EC_KEY_get0_group(b->ec),NULL) != 0) return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
        && EC_POINT_cmp(group,EC_KEY_get0_public_key(a->ec),EC_KEY_get0_public_key(b->ec),NULL) != 0) return 0;
    return !(selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)
        || BN_cmp(EC_KEY_get0_private_key(a->ec),EC_KEY_get0_private_key(b->ec)) == 0;
}
static void *key_dup(const void *vkey,int selection)
{
    const OZMST286_KEY *src = vkey;
    OZMST286_KEY *dst = NULL;
    if (!key_has(src,0) || (selection & ~OSSL_KEYMGMT_SELECT_ALL)) return NULL;
    dst = allocate_key(src->libctx,src->explicit_curve);
    if (dst == NULL || !EC_KEY_set_group(dst->ec,EC_KEY_get0_group(src->ec))) goto error;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) && EC_KEY_get0_public_key(src->ec) != NULL
        && !EC_KEY_set_public_key(dst->ec,EC_KEY_get0_public_key(src->ec))) goto error;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) && EC_KEY_get0_private_key(src->ec) != NULL
        && !EC_KEY_set_private_key(dst->ec,EC_KEY_get0_private_key(src->ec))) goto error;
    return dst;
error:
    key_free(dst); return NULL;
}
static int put_bn(OSSL_PARAM params[],const char *name,const BIGNUM *bn)
{
    OSSL_PARAM *p = OSSL_PARAM_locate(params,name);
    return p == NULL || (bn != NULL && OSSL_PARAM_set_BN(p,bn));
}
static int key_get_params(void *vkey,OSSL_PARAM params[])
{
    OZMST286_KEY *key = vkey;
    const EC_GROUP *group;
    const EC_POINT *point;
    BIGNUM *p = NULL, *a = NULL, *b = NULL, *x = NULL, *y = NULL;
    OSSL_PARAM *param;
    unsigned char bytes[65];
    int ok = 0;
    if (!key_has(key,0) || params == NULL) return 0;
    group = EC_KEY_get0_group(key->ec); point = EC_KEY_get0_public_key(key->ec);
    p=BN_new(); a=BN_new(); b=BN_new(); x=BN_new(); y=BN_new();
    if (p==NULL || a==NULL || b==NULL || x==NULL || y==NULL || !EC_GROUP_get_curve(group,p,a,b,NULL)) goto done;
    param=OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_BITS);
    if (param!=NULL && !OSSL_PARAM_set_int(param,EC_GROUP_order_bits(group))) goto done;
    param=OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_SECURITY_BITS);
    if (param!=NULL && !OSSL_PARAM_set_int(param,0)) goto done;
    param=OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_MAX_SIZE);
    if (param!=NULL && !OSSL_PARAM_set_int(param,SIGNATURE_BYTES)) goto done;
    param=OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_DEFAULT_DIGEST);
    if (param!=NULL && !OSSL_PARAM_set_utf8_string(param,key->explicit_curve?"OZMST285-ALG2-EXPLICIT":"OZMST285-ALG2-TEST")) goto done;
    param=OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_EC_FIELD_TYPE);
    if (param!=NULL && !OSSL_PARAM_set_utf8_string(param,"prime-field")) goto done;
    param=OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_EC_ENCODING);
    if (param!=NULL && !OSSL_PARAM_set_utf8_string(param,OSSL_PKEY_EC_ENCODING_EXPLICIT)) goto done;
    if (!put_bn(params,OSSL_PKEY_PARAM_EC_P,p) || !put_bn(params,OSSL_PKEY_PARAM_EC_A,a)
        || !put_bn(params,OSSL_PKEY_PARAM_EC_B,b) || !put_bn(params,OSSL_PKEY_PARAM_EC_ORDER,EC_GROUP_get0_order(group))
        || !put_bn(params,OSSL_PKEY_PARAM_EC_COFACTOR,EC_GROUP_get0_cofactor(group))
        || !put_bn(params,OSSL_PKEY_PARAM_PRIV_KEY,EC_KEY_get0_private_key(key->ec))) goto done;
    if (OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_EC_PUB_X)!=NULL || OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_EC_PUB_Y)!=NULL) {
        if (point==NULL || !EC_POINT_get_affine_coordinates(group,point,x,y,NULL)
            || !put_bn(params,OSSL_PKEY_PARAM_EC_PUB_X,x) || !put_bn(params,OSSL_PKEY_PARAM_EC_PUB_Y,y)) goto done;
    }
    param=OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_EC_GENERATOR);
    if (param!=NULL && (EC_POINT_point2oct(group,EC_GROUP_get0_generator(group),POINT_CONVERSION_UNCOMPRESSED,
        bytes,sizeof(bytes),NULL)!=sizeof(bytes) || !OSSL_PARAM_set_octet_string(param,bytes,sizeof(bytes)))) goto done;
    if (OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_PUB_KEY)!=NULL || OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)!=NULL) {
        if (point==NULL || EC_POINT_point2oct(group,point,POINT_CONVERSION_UNCOMPRESSED,bytes,sizeof(bytes),NULL)!=sizeof(bytes)) goto done;
        param=OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_PUB_KEY);
        if (param!=NULL && !OSSL_PARAM_set_octet_string(param,bytes,sizeof(bytes))) goto done;
        param=OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
        if (param!=NULL && !OSSL_PARAM_set_octet_string(param,bytes,sizeof(bytes))) goto done;
    }
    ok=1;
done:
    BN_free(p); BN_free(a); BN_free(b); BN_free(x); BN_free(y); return ok;
}
static const OSSL_PARAM *key_gettable(void *provctx)
{
    static const OSSL_PARAM types[]={
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS,NULL),OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS,NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE,NULL),OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_DEFAULT_DIGEST,NULL,0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_FIELD_TYPE,NULL,0),OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_ENCODING,NULL,0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_P,NULL,0),OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_A,NULL,0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_B,NULL,0),OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_ORDER,NULL,0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_COFACTOR,NULL,0),OSSL_PARAM_BN(OSSL_PKEY_PARAM_PRIV_KEY,NULL,0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_PUB_X,NULL,0),OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_PUB_Y,NULL,0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_EC_GENERATOR,NULL,0),OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY,NULL,0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,NULL,0),OSSL_PARAM_END};
    (void)provctx; return types;
}

typedef struct {
    OSSL_LIB_CTX *libctx;
    EC_GROUP *group;
    int explicit_curve;
    int selection;
} ALG2_GEN;
static void gen_cleanup(void *vctx)
{
    ALG2_GEN *ctx=vctx;
    if (ctx!=NULL) { EC_GROUP_free(ctx->group); OPENSSL_clear_free(ctx,sizeof(*ctx)); }
}
static int gen_set_params(void *vctx,const OSSL_PARAM params[])
{
    ALG2_GEN *ctx=vctx;
    EC_GROUP *next;
    const OSSL_PARAM *p;
    size_t i;
    int allowed;
    if (ctx==NULL) return 0;
    if (params==NULL) return 1;
    for (p=params;p->key!=NULL;++p) {
        allowed=strcmp(p->key,OSSL_PKEY_PARAM_EC_FIELD_TYPE)==0 || strcmp(p->key,OSSL_PKEY_PARAM_EC_ENCODING)==0;
        for (i=0;i<sizeof(domain_names)/sizeof(domain_names[0]);++i)
            if (strcmp(p->key,domain_names[i])==0) allowed=1;
        if (!allowed) goto invalid;
    }
    if (!parameter_strings_valid(params)) goto invalid;
    if (!contains_domain(params)) return 1;
    next=select_group(ctx->explicit_curve,params);
    if (next==NULL) goto invalid;
    EC_GROUP_free(ctx->group); ctx->group=next; return 1;
invalid:
    EC_GROUP_free(ctx->group); ctx->group=NULL; return 0;
}
static void *gen_init_common(void *provctx,int selection,const OSSL_PARAM params[],int explicit_curve)
{
    ALG2_GEN *ctx;
    if (!(selection & (OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS|OSSL_KEYMGMT_SELECT_KEYPAIR))
        || (selection & ~OSSL_KEYMGMT_SELECT_ALL)) return NULL;
    ctx=OPENSSL_zalloc(sizeof(*ctx));
    if (ctx==NULL) return NULL;
    ctx->libctx=((PROV_CTX *)provctx)->libctx; ctx->selection=selection; ctx->explicit_curve=explicit_curve;
    if (!explicit_curve && (ctx->group=annex_b_group())==NULL) goto error;
    if (!gen_set_params(ctx,params)) goto error;
    return ctx;
error:
    gen_cleanup(ctx); return NULL;
}
static void *gen_init(void *provctx,int selection,const OSSL_PARAM params[])
{ return gen_init_common(provctx,selection,params,0); }
static void *explicit_gen_init(void *provctx,int selection,const OSSL_PARAM params[])
{ return gen_init_common(provctx,selection,params,1); }
static int gen_set_template(void *vctx,void *vkey)
{
    ALG2_GEN *ctx=vctx;
    OZMST286_KEY *key=vkey;
    EC_GROUP *group=NULL;
    if (ctx!=NULL && key_has(key,0) && ctx->explicit_curve==key->explicit_curve)
        group=EC_GROUP_dup(EC_KEY_get0_group(key->ec));
    if (ctx==NULL) return 0;
    EC_GROUP_free(ctx->group); ctx->group=group;
    return group!=NULL;
}
static const OSSL_PARAM *gen_settable(void *genctx,void *provctx)
{
    static const OSSL_PARAM types[]={
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_P,NULL,0),OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_A,NULL,0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_B,NULL,0),OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_ORDER,NULL,0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_COFACTOR,NULL,0),OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_EC_GENERATOR,NULL,0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_FIELD_TYPE,NULL,0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_ENCODING,NULL,0),OSSL_PARAM_END};
    (void)genctx; (void)provctx; return types;
}
static int progress(OSSL_CALLBACK *cb,void *argument,int iteration)
{
    int potential=0;
    OSSL_PARAM params[]={OSSL_PARAM_int(OSSL_GEN_PARAM_POTENTIAL,&potential),
        OSSL_PARAM_int(OSSL_GEN_PARAM_ITERATION,&iteration),OSSL_PARAM_END};
    return cb==NULL || cb(params,argument);
}
static void *gen_key(void *vctx,OSSL_CALLBACK *cb,void *argument)
{
    ALG2_GEN *ctx=vctx;
    OZMST286_KEY *key=NULL;
    BIGNUM *d=NULL,*range=NULL;
    BN_CTX *bnctx=NULL;
    EC_POINT *point=NULL;
    if (ctx==NULL || ctx->group==NULL || !progress(cb,argument,0)) return NULL;
    key=allocate_key(ctx->libctx,ctx->explicit_curve);
    if (key==NULL || !EC_KEY_set_group(key->ec,ctx->group)) goto error;
    if (ctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) {
        d=BN_secure_new(); range=BN_dup(EC_GROUP_get0_order(ctx->group));
        bnctx=BN_CTX_secure_new_ex(ctx->libctx); point=EC_POINT_new(ctx->group);
        if (d==NULL || range==NULL || bnctx==NULL || point==NULL || !BN_sub_word(range,1)) goto error;
        BN_set_flags(d,BN_FLG_CONSTTIME);
        if (!BN_priv_rand_range_ex(d,range,0,bnctx) || !BN_add_word(d,1)
            || !EC_POINT_mul(ctx->group,point,d,NULL,NULL,bnctx)
            || !EC_KEY_set_private_key(key->ec,d) || !EC_KEY_set_public_key(key->ec,point)
            || EC_KEY_check_key(key->ec)!=1) goto error;
    }
    if (!progress(cb,argument,1)) goto error;
    BN_clear_free(d); BN_clear_free(range); BN_CTX_free(bnctx); EC_POINT_free(point); return key;
error:
    BN_clear_free(d); BN_clear_free(range); BN_CTX_free(bnctx); EC_POINT_free(point); key_free(key); return NULL;
}
static const char *key_query(int operation)
{ return operation==OSSL_OP_SIGNATURE?"OZMST286-ALG2-TEST-RAW":NULL; }
static const char *explicit_key_query(int operation)
{ return operation==OSSL_OP_SIGNATURE?"OZMST286-ALG2-EXPLICIT-RAW":NULL; }
#define DISPATCH(id,fn) { OSSL_FUNC_##id,(void (*)(void))fn }
#define COMMON_KEY_FUNCTIONS \
    DISPATCH(KEYMGMT_FREE,key_free), DISPATCH(KEYMGMT_HAS,key_has), \
    DISPATCH(KEYMGMT_IMPORT,import_key), DISPATCH(KEYMGMT_IMPORT_TYPES,key_types), \
    DISPATCH(KEYMGMT_EXPORT,key_export), DISPATCH(KEYMGMT_EXPORT_TYPES,key_types), \
    DISPATCH(KEYMGMT_DUP,key_dup), DISPATCH(KEYMGMT_VALIDATE,key_validate), DISPATCH(KEYMGMT_MATCH,key_match), \
    DISPATCH(KEYMGMT_GET_PARAMS,key_get_params), DISPATCH(KEYMGMT_GETTABLE_PARAMS,key_gettable), \
    DISPATCH(KEYMGMT_GEN_SET_PARAMS,gen_set_params), DISPATCH(KEYMGMT_GEN_SET_TEMPLATE,gen_set_template), \
    DISPATCH(KEYMGMT_GEN_SETTABLE_PARAMS,gen_settable), DISPATCH(KEYMGMT_GEN,gen_key), \
    DISPATCH(KEYMGMT_GEN_CLEANUP,gen_cleanup)
const OSSL_DISPATCH ozmst286_keymgmt_functions[]={
    DISPATCH(KEYMGMT_NEW,key_new), DISPATCH(KEYMGMT_GEN_INIT,gen_init),
    DISPATCH(KEYMGMT_QUERY_OPERATION_NAME,key_query),COMMON_KEY_FUNCTIONS,{0,NULL}};
const OSSL_DISPATCH ozmst286_explicit_keymgmt_functions[]={
    DISPATCH(KEYMGMT_NEW,explicit_key_new), DISPATCH(KEYMGMT_GEN_INIT,explicit_gen_init),
    DISPATCH(KEYMGMT_QUERY_OPERATION_NAME,explicit_key_query),COMMON_KEY_FUNCTIONS,{0,NULL}};
