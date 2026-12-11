#include <stdio.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/err.h>

#include "ozmst286_alg2.h"

static BIGNUM *from_hex(const char *hex)
{
    BIGNUM *value = NULL;
    if (BN_hex2bn(&value, hex) == 0)
        return NULL;
    return value;
}

/* Invalid output aliases must not clear the input scalar or digest. */
static int rejects_input_aliases(const EC_GROUP *group, BIGNUM *private_key,
                                 BIGNUM *digest)
{
    BIGNUM *saved_key = BN_dup(private_key), *saved_digest = BN_dup(digest);
    BIGNUM *other = BN_new();
    int ok = 0, i;
    if (saved_key == NULL || saved_digest == NULL || other == NULL)
        goto done;
    for (i = 0; i < 4; ++i) {
        BIGNUM *alias = i < 2 ? private_key : digest;
        BIGNUM *r = i % 2 == 0 ? alias : other;
        BIGNUM *s = i % 2 == 0 ? other : alias;
        if (!BN_set_word(other, 37)
            || ozmst286_alg2_sign(group, private_key, digest, r, s) != 0
            || BN_cmp(private_key, saved_key) != 0
            || BN_cmp(digest, saved_digest) != 0
            || !BN_is_word(other, 37)) {
            fprintf(stderr, "Algorithm 2 output alias corrupted an input or output sentinel\n");
            goto done;
        }
    }
    ok = 1;
done:
    BN_clear_free(saved_key);
    BN_clear_free(saved_digest);
    BN_clear_free(other);
    return ok;
}

/* Selected-context failure clears outputs; another context cannot rescue it. */
static int explicit_rng_context(const EC_GROUP *group, const EC_POINT *public_key,
                                const BIGNUM *private_key, const BIGNUM *digest)
{
    OSSL_LIB_CTX *broken = OSSL_LIB_CTX_new(), *healthy = OSSL_LIB_CTX_new(), *previous = NULL;
    OSSL_PROVIDER *bad_provider = NULL, *good_provider = NULL;
    BIGNUM *r = BN_new(), *s = BN_new();
    int switched = 0, ok = 0;
    if (broken == NULL || healthy == NULL || r == NULL || s == NULL
        || !EVP_set_default_properties(broken, "provider=OZMST-UNAVAILABLE-RNG")
        || (bad_provider = OSSL_PROVIDER_load(broken, "default")) == NULL
        || (good_provider = OSSL_PROVIDER_load(healthy, "default")) == NULL
        || !BN_set_word(r, 37) || !BN_set_word(s, 41)
        || ozmst286_alg2_sign_ex(group, private_key, digest, r, s, broken) != 0
        || !BN_is_zero(r) || !BN_is_zero(s)) goto done;
    ERR_clear_error();
    previous = OSSL_LIB_CTX_set0_default(broken); switched = 1;
    if (ozmst286_alg2_sign(group, private_key, digest, r, s) != 0
        || !BN_is_zero(r) || !BN_is_zero(s)) goto done;
    ERR_clear_error();
    if (!ozmst286_alg2_sign_ex(group, private_key, digest, r, s, healthy)) goto done;
    OSSL_LIB_CTX_set0_default(previous); switched = 0;
    if (!ozmst286_alg2_verify(group, public_key, digest, r, s)) goto done;
    ok = 1;
done:
    if (switched) OSSL_LIB_CTX_set0_default(previous);
    OSSL_PROVIDER_unload(bad_provider); OSSL_PROVIDER_unload(good_provider);
    OSSL_LIB_CTX_free(broken); OSSL_LIB_CTX_free(healthy);
    BN_free(r); BN_free(s);
    if (!ok) fprintf(stderr, "Algorithm 2 RNG library-context isolation failed\n");
    return ok;
}

/* O'zMSt 286 algorithm 2, Annex B explicit curve and signature pair. */
int main(void)
{
    BIGNUM *p = from_hex("8000000000000000000000000000000000000000000000000000000000000431");
    BIGNUM *a = from_hex("7");
    BIGNUM *b = from_hex("5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E");
    BIGNUM *q = from_hex("8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3");
    BIGNUM *gx = from_hex("2");
    BIGNUM *gy = from_hex("8E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8");
    BIGNUM *d = from_hex("7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28");
    BIGNUM *e = from_hex("2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5");
    BIGNUM *k = from_hex("77105C9B20BCD3122823C8CF6FCC7B956DE33814E95B7FE64FED924594DCEAB3");
    BIGNUM *r = from_hex("41AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493");
    BIGNUM *s = from_hex("1456C64BA4642A1653C235A98A60249BCD6D3F746B631DF928014F6C5BF9C40");
    BIGNUM *qx = from_hex("7F2B49E270DB6D90D8595BEC458B50C58585BA1D4E9B788F6689DBD8E56FD80B");
    BIGNUM *qy = from_hex("26F1B489D6701DD185C8413A977B3CBBAF64D1C593D26627DFFB101A87FF77DA");
    BIGNUM *x = BN_new(), *tmp = BN_new(), *sr = BN_new(), *ss = BN_new();
    BN_CTX *ctx = BN_CTX_new();
    EC_GROUP *group = NULL;
    EC_POINT *g = NULL, *public_key = NULL, *nonce_point = NULL;
    int ok = 0;

    if (p == NULL || a == NULL || b == NULL || q == NULL || gx == NULL
        || gy == NULL || d == NULL || e == NULL || k == NULL
        || r == NULL || s == NULL || qx == NULL || qy == NULL
        || x == NULL || tmp == NULL || sr == NULL || ss == NULL
        || ctx == NULL)
        goto done;
    group = EC_GROUP_new_curve_GFp(p, a, b, ctx);
    if (group == NULL)
        goto done;
    g = EC_POINT_new(group);
    public_key = EC_POINT_new(group);
    nonce_point = EC_POINT_new(group);
    if (g == NULL || public_key == NULL || nonce_point == NULL
        || !EC_POINT_set_affine_coordinates(group, g, gx, gy, ctx)
        || !EC_GROUP_set_generator(group, g, q, BN_value_one())
        || EC_GROUP_check(group, ctx) != 1
        || !EC_POINT_mul(group, public_key, d, NULL, NULL, ctx)
        || !EC_POINT_get_affine_coordinates(group, public_key, x, tmp, ctx)
        || BN_cmp(x, qx) != 0 || BN_cmp(tmp, qy) != 0
        || !EC_POINT_mul(group, nonce_point, k, NULL, NULL, ctx)
        || !EC_POINT_get_affine_coordinates(group, nonce_point, x, NULL, ctx)
        || !BN_nnmod(x, x, q, ctx) || BN_cmp(x, r) != 0
        || !BN_mod_mul(tmp, r, d, q, ctx)
        || !BN_mod_mul(x, k, e, q, ctx)
        || !BN_mod_add(tmp, tmp, x, q, ctx)
        || BN_cmp(tmp, s) != 0
        || !ozmst286_alg2_verify(group, public_key, e, r, s)
        || !ozmst286_alg2_sign(group, d, e, sr, ss)
        || !ozmst286_alg2_verify(group, public_key, e, sr, ss))
        goto done;
    if (!rejects_input_aliases(group, d, e) || !explicit_rng_context(group, public_key, d, e))
        goto done;
    BN_add_word(ss, 1);
    if (ozmst286_alg2_verify(group, public_key, e, sr, ss))
        goto done;
    ok = 1;

done:
    if (!ok)
        fprintf(stderr, "O'zMSt 286 Annex B signature vector failed\n");
    EC_POINT_free(g);
    EC_POINT_free(public_key);
    EC_POINT_free(nonce_point);
    EC_GROUP_free(group);
    BN_free(p);
    BN_free(a);
    BN_free(b);
    BN_free(q);
    BN_free(gx);
    BN_free(gy);
    BN_clear_free(d);
    BN_free(e);
    BN_clear_free(k);
    BN_free(r);
    BN_free(s);
    BN_free(qx);
    BN_free(qy);
    BN_free(x);
    BN_free(tmp);
    BN_free(sr);
    BN_free(ss);
    BN_CTX_free(ctx);
    return ok ? 0 : 1;
}
