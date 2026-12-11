/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/rand.h>

static int checks;
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr,"line %d: %s\n",__LINE__,#x); ERR_print_errors_fp(stderr); goto done; } } while (0)
static const char *names[] = {"OZMST286-ALG2-TEST-RAW", "OZMST286-ALG2-EXPLICIT-RAW"};
static EVP_PKEY *from_params(OSSL_LIB_CTX *libctx,const char *name,int selection,OSSL_PARAM *params)
{
    EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new_from_name(libctx,name,NULL);
    EVP_PKEY *key=NULL;
    if (ctx!=NULL && EVP_PKEY_fromdata_init(ctx)==1)
        if (EVP_PKEY_fromdata(ctx,&key,selection,params)!=1) { EVP_PKEY_free(key); key=NULL; }
    EVP_PKEY_CTX_free(ctx); return key;
}
static int cancel_generation(EVP_PKEY_CTX *ctx)
{
    int *calls=EVP_PKEY_CTX_get_app_data(ctx);
    ++*calls; return *calls < 0;
}
/* Independently reconstruct Q=dG with the OpenSSL numerical EC API. */
static int reference_public(EVP_PKEY *key)
{
    BIGNUM *p=NULL,*a=NULL,*b=NULL,*q=NULL,*h=NULL,*d=NULL;
    EC_GROUP *group=NULL;
    EC_POINT *g=NULL,*pub=NULL;
    unsigned char generator[65],actual[65],expected[65];
    size_t n=0;
    int ok=0;
    if (!EVP_PKEY_get_bn_param(key,OSSL_PKEY_PARAM_EC_P,&p)
        || !EVP_PKEY_get_bn_param(key,OSSL_PKEY_PARAM_EC_A,&a)
        || !EVP_PKEY_get_bn_param(key,OSSL_PKEY_PARAM_EC_B,&b)
        || !EVP_PKEY_get_bn_param(key,OSSL_PKEY_PARAM_EC_ORDER,&q)
        || !EVP_PKEY_get_bn_param(key,OSSL_PKEY_PARAM_EC_COFACTOR,&h)
        || !EVP_PKEY_get_bn_param(key,OSSL_PKEY_PARAM_PRIV_KEY,&d)
        || BN_is_zero(d) || BN_is_negative(d) || BN_cmp(d,q)>=0
        || !EVP_PKEY_get_octet_string_param(key,OSSL_PKEY_PARAM_EC_GENERATOR,generator,65,&n) || n!=65
        || !EVP_PKEY_get_octet_string_param(key,OSSL_PKEY_PARAM_PUB_KEY,actual,65,&n) || n!=65
        || (group=EC_GROUP_new_curve_GFp(p,a,b,NULL))==NULL
        || (g=EC_POINT_new(group))==NULL || (pub=EC_POINT_new(group))==NULL
        || !EC_POINT_oct2point(group,g,generator,65,NULL)
        || !EC_GROUP_set_generator(group,g,q,h)
        || !EC_POINT_mul(group,pub,d,NULL,NULL,NULL)
        || EC_POINT_point2oct(group,pub,POINT_CONVERSION_UNCOMPRESSED,expected,65,NULL)!=65) goto done;
    ok=memcmp(actual,expected,65)==0;
done:
    BN_free(p); BN_free(a); BN_free(b); BN_free(q); BN_free(h); BN_clear_free(d);
    EC_POINT_free(g); EC_POINT_free(pub); EC_GROUP_free(group); return ok;
}
static int lifecycle(OSSL_LIB_CTX *libctx,OSSL_PARAM *domain,int family)
{
    EVP_PKEY_CTX *gen=NULL,*validate=NULL,*sign=NULL,*verify=NULL;
    EVP_PKEY *key=NULL,*copy=NULL,*public_key=NULL,*reimport=NULL,*parameters=NULL,*other=NULL;
    OSSL_PARAM *all=NULL,*public_params=NULL,*domain_export=NULL,*scalar_param=NULL;
    BIGNUM *secret=NULL,*order=NULL;
    unsigned char digest[32]={1},signature[64];
    size_t siglen=sizeof(signature);
    int ok=0,calls=0;
    unsigned char saved_scalar[32];
    char unknown[]="unknown";
    OSSL_PARAM invalid[]={OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,unknown,0),OSSL_PARAM_END};
    gen=EVP_PKEY_CTX_new_from_name(libctx,names[family],NULL);
    CHECK(gen!=NULL && EVP_PKEY_keygen_init(gen)==1);
    if (family) {
        CHECK(EVP_PKEY_generate(gen,&key)<=0 && key==NULL);
        CHECK(EVP_PKEY_CTX_set_params(gen,domain)==1);
    }
    CHECK(EVP_PKEY_generate(gen,&key)==1);
    CHECK(EVP_PKEY_get_bits(key)==256 && EVP_PKEY_get_size(key)==64 && EVP_PKEY_get_security_bits(key)==0);
    CHECK(reference_public(key));
    validate=EVP_PKEY_CTX_new_from_pkey(libctx,key,NULL);
    CHECK(validate!=NULL && EVP_PKEY_param_check(validate)==1 && EVP_PKEY_public_check(validate)==1
        && EVP_PKEY_private_check(validate)==1 && EVP_PKEY_pairwise_check(validate)==1);
    CHECK((copy=EVP_PKEY_dup(key))!=NULL && EVP_PKEY_eq(key,copy)==1);
    CHECK(EVP_PKEY_todata(key,EVP_PKEY_KEYPAIR,&all)==1);
    CHECK((reimport=from_params(libctx,names[family],EVP_PKEY_KEYPAIR,all))!=NULL && EVP_PKEY_eq(key,reimport)==1);
    /* Reject both scalar boundaries and a valid scalar paired with the wrong Q. */
    scalar_param=OSSL_PARAM_locate(all,OSSL_PKEY_PARAM_PRIV_KEY);
    CHECK(scalar_param!=NULL && scalar_param->data_size==32);
    memcpy(saved_scalar,scalar_param->data,32);
    memset(scalar_param->data,0,32);
    CHECK((other=from_params(libctx,names[family],EVP_PKEY_KEYPAIR,all))==NULL);
    CHECK(EVP_PKEY_get_bn_param(key,OSSL_PKEY_PARAM_EC_ORDER,&order)==1);
    CHECK(OSSL_PARAM_set_BN(scalar_param,order)==1);
    CHECK((other=from_params(libctx,names[family],EVP_PKEY_KEYPAIR,all))==NULL);
    memset(scalar_param->data,0,32); ((unsigned char *)scalar_param->data)[0]=1;
    CHECK((other=from_params(libctx,names[family],EVP_PKEY_KEYPAIR,all))==NULL);
    memcpy(scalar_param->data,saved_scalar,32);
    CHECK(EVP_PKEY_todata(key,EVP_PKEY_PUBLIC_KEY,&public_params)==1);
    CHECK(OSSL_PARAM_locate(public_params,OSSL_PKEY_PARAM_PRIV_KEY)==NULL);
    CHECK((public_key=from_params(libctx,names[family],EVP_PKEY_PUBLIC_KEY,public_params))!=NULL);
    CHECK(EVP_PKEY_eq(key,public_key)==1 && !EVP_PKEY_get_bn_param(public_key,OSSL_PKEY_PARAM_PRIV_KEY,&secret));
    CHECK(EVP_PKEY_todata(key,EVP_PKEY_KEY_PARAMETERS,&domain_export)==1);
    CHECK((parameters=from_params(libctx,names[family],EVP_PKEY_KEY_PARAMETERS,domain_export))!=NULL);
    CHECK(EVP_PKEY_parameters_eq(key,parameters)==1);
    EVP_PKEY_free(copy); copy=EVP_PKEY_dup(parameters);
    CHECK(copy!=NULL && EVP_PKEY_parameters_eq(copy,parameters)==1);
    /* Verify public export remains useful after original and private copies die. */
    sign=EVP_PKEY_CTX_new_from_pkey(libctx,key,NULL);
    CHECK(sign!=NULL && EVP_PKEY_sign_init(sign)==1 && EVP_PKEY_sign(sign,signature,&siglen,digest,32)==1);
    EVP_PKEY_free(key); key=NULL; EVP_PKEY_free(reimport); reimport=NULL;
    EVP_PKEY_CTX_free(sign); sign=NULL; EVP_PKEY_CTX_free(validate); validate=NULL;
    verify=EVP_PKEY_CTX_new_from_pkey(libctx,public_key,NULL);
    CHECK(verify!=NULL && EVP_PKEY_verify_init(verify)==1 && EVP_PKEY_verify(verify,signature,siglen,digest,32)==1);
    digest[0]^=2;
    CHECK(EVP_PKEY_verify(verify,signature,siglen,digest,32)==0);
    EVP_PKEY_CTX_set_app_data(gen,&calls); EVP_PKEY_CTX_set_cb(gen,cancel_generation);
    CHECK(EVP_PKEY_generate(gen,&other)<=0 && other==NULL && calls==1);
    EVP_PKEY_CTX_set_cb(gen,NULL);
    calls=-1; EVP_PKEY_CTX_set_cb(gen,cancel_generation);
    CHECK(EVP_PKEY_generate(gen,&other)<=0 && other==NULL && calls==0);
    EVP_PKEY_CTX_set_cb(gen,NULL);
    CHECK(EVP_PKEY_CTX_set_params(gen,invalid)<=0);
    CHECK(EVP_PKEY_generate(gen,&other)<=0 && other==NULL);
    CHECK(EVP_PKEY_CTX_set_params(gen,domain)==1 && EVP_PKEY_generate(gen,&other)==1);
    CHECK(reference_public(other));
    /* Template ownership survives freeing the original parameter object. */
    EVP_PKEY_CTX_free(gen); gen=EVP_PKEY_CTX_new_from_pkey(libctx,parameters,NULL);
    CHECK(gen!=NULL && EVP_PKEY_keygen_init(gen)==1);
    EVP_PKEY_free(parameters); parameters=NULL;
    EVP_PKEY_free(other); other=NULL;
    CHECK(EVP_PKEY_generate(gen,&other)==1 && reference_public(other));
    ok=1;
done:
    EVP_PKEY_CTX_free(gen); EVP_PKEY_CTX_free(validate); EVP_PKEY_CTX_free(sign); EVP_PKEY_CTX_free(verify);
    EVP_PKEY_free(key); EVP_PKEY_free(copy); EVP_PKEY_free(public_key); EVP_PKEY_free(reimport);
    EVP_PKEY_free(parameters); EVP_PKEY_free(other); BN_clear_free(secret); BN_free(order);
    OSSL_PARAM_free(all); OSSL_PARAM_free(public_params); OSSL_PARAM_free(domain_export); return ok;
}
/* An explicit healthy provider must not use the thread's unrelated default RNG. */
static int signing_rng_isolation(OSSL_LIB_CTX *healthy, OSSL_LIB_CTX *broken, OSSL_PARAM *domain)
{
    EVP_PKEY_CTX *import = NULL, *sign = NULL, *verify = NULL;
    EVP_MD_CTX *message = NULL, *message_verify = NULL;
    EVP_PKEY *key = NULL;
    OSSL_LIB_CTX *previous = NULL;
    OSSL_PARAM *params = NULL;
    unsigned char one = 1, digest[32] = {1}, signature[64], probe;
    OSSL_PARAM scalar[] = { OSSL_PARAM_BN(OSSL_PKEY_PARAM_PRIV_KEY, &one, 1), OSSL_PARAM_END };
    size_t length = sizeof(signature);
    int family, switched = 0, ok = 0;

    CHECK((params = OSSL_PARAM_merge(domain, scalar)) != NULL);
    for (family = 0; family < 2; ++family) {
        import = EVP_PKEY_CTX_new_from_name(healthy, names[family], "provider=ozmstprov");
        CHECK(import != NULL && EVP_PKEY_fromdata_init(import) == 1);
        CHECK(EVP_PKEY_fromdata(import, &key, EVP_PKEY_KEYPAIR, params) == 1);
        CHECK(reference_public(key));
        sign = EVP_PKEY_CTX_new_from_pkey(healthy, key, "provider=ozmstprov");
        verify = EVP_PKEY_CTX_new_from_pkey(healthy, key, "provider=ozmstprov");
        CHECK(sign != NULL && EVP_PKEY_sign_init(sign) == 1);
        CHECK(verify != NULL && EVP_PKEY_verify_init(verify) == 1);
        CHECK(EVP_PKEY_sign(sign, NULL, &length, digest, sizeof(digest)) == 1 && length == 64);
        previous = OSSL_LIB_CTX_set0_default(broken); switched = 1;
        CHECK(RAND_priv_bytes(&probe, 1) <= 0);
        ERR_clear_error();
        CHECK(EVP_PKEY_sign(sign, signature, &length, digest, sizeof(digest)) == 1 && length == 64);
        OSSL_LIB_CTX_set0_default(previous); switched = 0;
        CHECK(EVP_PKEY_verify(verify, signature, length, digest, sizeof(digest)) == 1);
        message = EVP_MD_CTX_new(); message_verify = EVP_MD_CTX_new();
        CHECK(message != NULL && message_verify != NULL);
        CHECK(EVP_DigestSignInit_ex(message, NULL, "OZMST285-ALG2-TEST", healthy,
                                   "provider=ozmstprov", key, NULL) == 1);
        previous = OSSL_LIB_CTX_set0_default(broken); switched = 1;
        CHECK(RAND_priv_bytes(&probe, 1) <= 0);
        ERR_clear_error();
        CHECK(EVP_DigestSignUpdate(message, digest, sizeof(digest)) == 1
              && EVP_DigestSignFinal(message, NULL, &length) == 1 && length == 64);
        CHECK(EVP_DigestSignFinal(message, signature, &length) == 1 && length == 64);
        OSSL_LIB_CTX_set0_default(previous); switched = 0;
        CHECK(EVP_DigestVerifyInit_ex(message_verify, NULL, "OZMST285-ALG2-TEST", healthy,
                                     "provider=ozmstprov", key, NULL) == 1
              && EVP_DigestVerifyUpdate(message_verify, digest, sizeof(digest)) == 1
              && EVP_DigestVerifyFinal(message_verify, signature, length) == 1);
        EVP_MD_CTX_free(message); message = NULL;
        EVP_MD_CTX_free(message_verify); message_verify = NULL;
        EVP_PKEY_CTX_free(import); import = NULL;
        EVP_PKEY_CTX_free(sign); sign = NULL;
        EVP_PKEY_CTX_free(verify); verify = NULL;
        EVP_PKEY_free(key); key = NULL;
    }
    ok = 1;
done:
    if (switched) OSSL_LIB_CTX_set0_default(previous);
    EVP_MD_CTX_free(message); EVP_MD_CTX_free(message_verify);
    OSSL_PARAM_free(params); EVP_PKEY_CTX_free(import); EVP_PKEY_CTX_free(sign);
    EVP_PKEY_CTX_free(verify); EVP_PKEY_free(key);
    return ok;
}
int main(void)
{
    OSSL_LIB_CTX *libctx=OSSL_LIB_CTX_new(),*broken=NULL;
    OSSL_PROVIDER *provider=NULL,*def=NULL,*broken_provider=NULL,*broken_def=NULL;
    EVP_PKEY_CTX *ctx=NULL,*broken_gen=NULL;
    EVP_PKEY *parameters=NULL,*unexpected=NULL;
    OSSL_PARAM *domain=NULL;
    int ok=0;
    CHECK(libctx!=NULL);
    CHECK((def=OSSL_PROVIDER_load(libctx,"default"))!=NULL);
    CHECK((provider=OSSL_PROVIDER_load(libctx,"ozmstprov"))!=NULL);
    ctx=EVP_PKEY_CTX_new_from_name(libctx,names[0],NULL);
    CHECK(ctx!=NULL && EVP_PKEY_paramgen_init(ctx)==1 && EVP_PKEY_generate(ctx,&parameters)==1);
    CHECK(EVP_PKEY_todata(parameters,EVP_PKEY_KEY_PARAMETERS,&domain)==1);
    CHECK(lifecycle(libctx,domain,0) && lifecycle(libctx,domain,1));
    /* Child contexts mirror fetch properties, not parent DRBG configuration. */
    CHECK((broken=OSSL_LIB_CTX_new())!=NULL);
    CHECK(EVP_set_default_properties(broken,"provider=OZMST-UNAVAILABLE-RNG")==1);
    CHECK((broken_def=OSSL_PROVIDER_load(broken,"default"))!=NULL);
    CHECK((broken_provider=OSSL_PROVIDER_load(broken,"ozmstprov"))!=NULL);
    broken_gen=EVP_PKEY_CTX_new_from_name(broken,names[0],"provider=ozmstprov");
    CHECK(broken_gen!=NULL && EVP_PKEY_keygen_init(broken_gen)==1);
    CHECK(EVP_PKEY_generate(broken_gen,&unexpected)<=0 && unexpected==NULL);
    CHECK(signing_rng_isolation(libctx,broken,domain));
    ok=1;
done:
    EVP_PKEY_CTX_free(ctx); EVP_PKEY_CTX_free(broken_gen); EVP_PKEY_free(parameters); EVP_PKEY_free(unexpected);
    OSSL_PARAM_free(domain); OSSL_PROVIDER_unload(provider); OSSL_PROVIDER_unload(def);
    OSSL_PROVIDER_unload(broken_provider); OSSL_PROVIDER_unload(broken_def);
    OSSL_LIB_CTX_free(libctx); OSSL_LIB_CTX_free(broken);
    if (ok) printf("Algorithm 2 lifecycle: %d checks passed\n",checks);
    return ok?0:1;
}