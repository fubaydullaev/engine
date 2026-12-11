/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/provider.h>

static int checks, failures;
#define REQUIRE(x) do { ++checks; if (!(x)) { fprintf(stderr,"line %d: %s\n",__LINE__,#x); ERR_print_errors_fp(stderr); goto done; } } while (0)
static const char *explicit_name="OZMST286-ALG2-EXPLICIT-RAW";
static const char *test_name="OZMST286-ALG2-TEST-RAW";
static const char *names[]={"ANNEX-B","COFACTOR4-TEST","FIELD255-TEST","ANOMALOUS-TEST","EMBEDDING2-TEST","J1728-TEST","J0-SECP256K1-TEST"};
static OSSL_PARAM *parameters(const EC_GROUP *group,const unsigned char *public_key)
{
    BIGNUM *p=BN_new(),*a=BN_new(),*b=BN_new();
    OSSL_PARAM_BLD *builder=OSSL_PARAM_BLD_new();
    OSSL_PARAM *result=NULL;
    unsigned char generator[65];
    if (!p||!a||!b||!builder||!EC_GROUP_get_curve(group,p,a,b,NULL)
        || EC_POINT_point2oct(group,EC_GROUP_get0_generator(group),POINT_CONVERSION_UNCOMPRESSED,generator,65,NULL)!=65
        || !OSSL_PARAM_BLD_push_BN(builder,OSSL_PKEY_PARAM_EC_P,p)
        || !OSSL_PARAM_BLD_push_BN(builder,OSSL_PKEY_PARAM_EC_A,a)
        || !OSSL_PARAM_BLD_push_BN(builder,OSSL_PKEY_PARAM_EC_B,b)
        || !OSSL_PARAM_BLD_push_BN(builder,OSSL_PKEY_PARAM_EC_ORDER,EC_GROUP_get0_order(group))
        || !OSSL_PARAM_BLD_push_BN(builder,OSSL_PKEY_PARAM_EC_COFACTOR,EC_GROUP_get0_cofactor(group))
        || !OSSL_PARAM_BLD_push_octet_string(builder,OSSL_PKEY_PARAM_EC_GENERATOR,generator,65)
        || (public_key!=NULL && !OSSL_PARAM_BLD_push_octet_string(builder,OSSL_PKEY_PARAM_PUB_KEY,public_key,65))) goto done;
    result=OSSL_PARAM_BLD_to_param(builder);
done:
    BN_free(p);BN_free(a);BN_free(b);OSSL_PARAM_BLD_free(builder);return result;
}
static int import_domain(const char *name,int selection,OSSL_PARAM *params)
{
    EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new_from_name(NULL,name,NULL);
    EVP_PKEY *key=NULL;
    int result=0;
    if (ctx && EVP_PKEY_fromdata_init(ctx)==1)
        result=EVP_PKEY_fromdata(ctx,&key,selection,params)==1;
    EVP_PKEY_CTX_free(ctx);EVP_PKEY_free(key);return result;
}
static int generated_key_valid(EVP_PKEY *key,const EC_GROUP *group)
{
    BIGNUM *d=NULL;
    EC_POINT *point=EC_POINT_new(group);
    EVP_PKEY_CTX *sign=NULL,*verify=NULL,*validate=NULL;
    unsigned char actual[65],expected[65],digest[32]={1},signature[64];
    size_t n=0,length=64;
    int ok=0;
    if (!point || !EVP_PKEY_get_bn_param(key,OSSL_PKEY_PARAM_PRIV_KEY,&d)
        || BN_is_zero(d) || BN_cmp(d,EC_GROUP_get0_order(group))>=0
        || !EC_POINT_mul(group,point,d,NULL,NULL,NULL)
        || EC_POINT_point2oct(group,point,POINT_CONVERSION_UNCOMPRESSED,expected,65,NULL)!=65
        || !EVP_PKEY_get_octet_string_param(key,OSSL_PKEY_PARAM_PUB_KEY,actual,65,&n)
        || n!=65 || memcmp(actual,expected,65)!=0) goto done;
    validate=EVP_PKEY_CTX_new_from_pkey(NULL,key,NULL);
    sign=EVP_PKEY_CTX_new_from_pkey(NULL,key,NULL);
    verify=EVP_PKEY_CTX_new_from_pkey(NULL,key,NULL);
    if (!validate||!sign||!verify||EVP_PKEY_param_check(validate)!=1||EVP_PKEY_pairwise_check(validate)!=1
        || EVP_PKEY_sign_init(sign)!=1 || EVP_PKEY_verify_init(verify)!=1
        || EVP_PKEY_sign(sign,signature,&length,digest,32)!=1
        || EVP_PKEY_verify(verify,signature,length,digest,32)!=1) goto done;
    digest[0]^=2;ok=EVP_PKEY_verify(verify,signature,length,digest,32)==0;
done:
    BN_clear_free(d);EC_POINT_free(point);EVP_PKEY_CTX_free(sign);EVP_PKEY_CTX_free(verify);EVP_PKEY_CTX_free(validate);return ok;
}
int main(int argc,char **argv)
{
    FILE *input=NULL;
    OSSL_PROVIDER *def=NULL,*provider=NULL;
    EVP_PKEY_CTX *gen=NULL;
    EVP_PKEY *key=NULL;
    BIGNUM *values[7]={NULL,NULL,NULL,NULL,NULL,NULL,NULL};
    EC_GROUP *group=NULL,*saved_group=NULL;
    EC_POINT *generator=NULL,*outside=NULL,*multiple=NULL;
    OSSL_PARAM *params=NULL,*saved=NULL,*public_params=NULL;
    unsigned char *outside_bytes=NULL;
    char line[2048],*fields[9],*token;
    size_t row=0,i,count;
    int ok=0,expected,actual;
    def=OSSL_PROVIDER_load(NULL,"default");provider=OSSL_PROVIDER_load(NULL,"ozmstprov");
    REQUIRE(def && provider);
    REQUIRE(argc==1 || argc==2);
    input=fopen(argc==2?argv[1]:OZMST_DOMAIN_CORPUS,"rb");REQUIRE(input!=NULL);
    gen=EVP_PKEY_CTX_new_from_name(NULL,explicit_name,NULL);
    REQUIRE(gen && EVP_PKEY_keygen_init(gen)==1);
    while (fgets(line,sizeof(line),input)!=NULL) {
        if (line[0]=='#') continue;
        line[strcspn(line,"\r\n")]=0;
        REQUIRE(row<7 && strlen(line)>0);
        count=0;token=strtok(line,"|");
        while (token!=NULL && count<9) {fields[count++]=token;token=strtok(NULL,"|");}
        REQUIRE(count==9 && token==NULL && strcmp(fields[0],names[row])==0);
        expected=row<2;REQUIRE(strcmp(fields[1],expected?"1":"0")==0);
        for (i=0;i<7;++i) REQUIRE(strlen(fields[i+2])==64 && BN_hex2bn(&values[i],fields[i+2])==64);
        /* Every fixture is a genuine prime-field prime-subgroup group, even
         * when the supplied Ozmst domain policy must exclude it. */
        REQUIRE(BN_check_prime(values[0],NULL,NULL)==1 && BN_check_prime(values[3],NULL,NULL)==1);
        group=EC_GROUP_new_curve_GFp(values[0],values[1],values[2],NULL);
        REQUIRE(group!=NULL && (generator=EC_POINT_new(group))!=NULL);
        REQUIRE(EC_POINT_set_affine_coordinates(group,generator,values[5],values[6],NULL)==1
            && EC_GROUP_set_generator(group,generator,values[3],values[4])==1
            && EC_GROUP_check(group,NULL)==1);
        REQUIRE((params=parameters(group,NULL))!=NULL);
        actual=import_domain(explicit_name,EVP_PKEY_KEY_PARAMETERS,params);
        printf("%s mathematical_group=valid import=%d expected=%d\n",names[row],actual,expected);
        if (actual!=expected) ++failures;
        actual=EVP_PKEY_CTX_set_params(gen,params)==1;
        if (actual!=expected) ++failures;
        if (expected && actual) {
            REQUIRE(EVP_PKEY_generate(gen,&key)==1 && generated_key_valid(key,group));
            EVP_PKEY_free(key);key=NULL;
        } else if (!expected && !actual) {
            REQUIRE(EVP_PKEY_generate(gen,&key)<=0 && key==NULL);
        }
        if (row==0) REQUIRE(import_domain(test_name,EVP_PKEY_KEY_PARAMETERS,params)==1);
        if (row==1) {
            REQUIRE(import_domain(test_name,EVP_PKEY_KEY_PARAMETERS,params)==0);
            saved=OSSL_PARAM_dup(params);saved_group=EC_GROUP_dup(group);REQUIRE(saved && saved_group);
            outside_bytes=OPENSSL_hexstr2buf("040000000000000000000000000000000000000000000000000000000000000008ed3581bec3a800b4e42f823268b76d5802ff206853353b55a2b91452f2adfd07",NULL);
            outside=EC_POINT_new(group);multiple=EC_POINT_new(group);
            REQUIRE(outside_bytes && outside && multiple && EC_POINT_oct2point(group,outside,outside_bytes,65,NULL)==1
                && EC_POINT_is_on_curve(group,outside,NULL)==1
                && EC_POINT_mul(group,multiple,NULL,outside,values[3],NULL)==1
                && EC_POINT_is_at_infinity(group,multiple)==0);
            public_params=parameters(group,outside_bytes);REQUIRE(public_params!=NULL);
            REQUIRE(import_domain(explicit_name,EVP_PKEY_PUBLIC_KEY,public_params)==0);
            OSSL_PARAM_free(public_params);public_params=NULL;
            EC_POINT_free(outside);outside=NULL;EC_POINT_free(multiple);multiple=NULL;
            OPENSSL_free(outside_bytes);outside_bytes=NULL;
        }
        OSSL_PARAM_free(params);params=NULL;EC_POINT_free(generator);generator=NULL;
        EC_GROUP_free(group);group=NULL;
        for (i=0;i<7;++i) {BN_free(values[i]);values[i]=NULL;}
        ERR_clear_error();++row;
    }
    REQUIRE(!ferror(input) && row==7);
    REQUIRE(EVP_PKEY_CTX_set_params(gen,saved)==1 && EVP_PKEY_generate(gen,&key)==1
        && generated_key_valid(key,saved_group));
    REQUIRE(failures==0);
    ok=1;
done:
    if (input) fclose(input);
    EVP_PKEY_free(key);EVP_PKEY_CTX_free(gen);
    for (i=0;i<7;++i) BN_free(values[i]);
    EC_POINT_free(generator);EC_POINT_free(outside);EC_POINT_free(multiple);EC_GROUP_free(group);EC_GROUP_free(saved_group);
    OSSL_PARAM_free(params);OSSL_PARAM_free(saved);OSSL_PARAM_free(public_params);OPENSSL_free(outside_bytes);
    OSSL_PROVIDER_unload(provider);OSSL_PROVIDER_unload(def);
    if (ok) printf("Algorithm 2 domain policy: %d checks passed\n",checks);
    return ok?0:1;
}