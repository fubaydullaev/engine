/* Experimental explicit-BE prototype, not a production ASN.1/PKI profile. */
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/proverr.h>
#include "ozmst286_alg1_generate.h"
#include "gost_prov.h"
#include "ozmst286_alg1.h"
#define ALG "OZMST286-ALG1-EXPLICIT-BE"
#define MD "OZMST285-ALG2-EXPLICIT"
static const char *const names[8] = {
    "ozmst-p", "ozmst-q", "ozmst-R", "ozmst-g", "ozmst-x", "ozmst-u", "ozmst-y", "ozmst-z"
};
typedef struct {
    BIGNUM *v[8];
    OZMST286_ALG1_DOMAIN *domain;
} ALG1_KEY;
typedef struct {
    ALG1_KEY *key;
    OSSL_LIB_CTX *libctx;
    EVP_MD *md;
    EVP_MD_CTX *message;
    BIGNUM *control;
    unsigned char sbox[128];
    int has_sbox, encoding, signing, started, ended;
} ALG1_CTX;
static void *key_new(void *provctx)
{
    (void)provctx;
    return OPENSSL_zalloc(sizeof(ALG1_KEY));
}
static void key_free(void *vkey)
{
    ALG1_KEY *key = vkey;
    int i;
    if (key == NULL) return;
    for (i=0;i<8;++i) BN_clear_free(key->v[i]);
    ozmst286_alg1_domain_free(key->domain);
    OPENSSL_clear_free(key,sizeof(*key));
}
static int key_has(const void *vkey, int selection)
{
    const ALG1_KEY *key = vkey;
    return key != NULL && key->domain != NULL
        && (!(selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) || (key->v[4] && key->v[5]))
        && (!(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) || (key->v[6] && key->v[7]));
}
static void *key_dup(const void *vkey, int selection)
{
    const ALG1_KEY *src = vkey;
    ALG1_KEY *dst = key_new(NULL);
    int i;
    if (src == NULL || dst == NULL) goto error;
    for (i=0;i<8;++i) {
        if ((i==4 || i==5) && !(selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)) continue;
        if ((i==6 || i==7) && !(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY)) continue;
        if (src->v[i] && ((dst->v[i]=BN_secure_new()) == NULL || BN_copy(dst->v[i],src->v[i]) == NULL)) goto error;
    }
    if (src->domain != NULL) {
        dst->domain=ozmst286_alg1_domain_new(dst->v[0],dst->v[1],dst->v[2],dst->v[3]);
        if (dst->domain == NULL) goto error;
    }
    return dst;
error:
    key_free(dst);return NULL;
}
static int key_import(void *vkey, int selection, const OSSL_PARAM params[])
{
    ALG1_KEY *key=vkey, *next=key_new(NULL), old;
    BN_CTX *bnctx=NULL;
    BIGNUM *y=NULL,*z=NULL;
    const OSSL_PARAM *p;
    int i,ok=0,priv=selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY;
    if (key == NULL || next == NULL || params == NULL) goto done;
    for (i=0;i<8;++i) {
        p=OSSL_PARAM_locate_const(params,names[i]);
        if (p == NULL) { if (i<4) goto done; continue; }
        if ((i==4 || i==5) && !priv) goto done;
        if (p->data_type != OSSL_PARAM_UNSIGNED_INTEGER || p->data_size==0 || p->data_size>512
            || (next->v[i]=BN_secure_new()) == NULL || !OSSL_PARAM_get_BN(p,&next->v[i])) goto done;
    }
    if ((next->v[4]==NULL)!=(next->v[5]==NULL) || (next->v[6]==NULL)!=(next->v[7]==NULL)
        || (priv && next->v[4]==NULL) || BN_num_bits(next->v[0])<256
        || BN_num_bits(next->v[1])<255 || BN_num_bits(next->v[1])>256) goto done;
    bnctx=BN_CTX_secure_new();
    if (bnctx == NULL || BN_check_prime(next->v[0],bnctx,NULL)!=1
        || BN_check_prime(next->v[1],bnctx,NULL)!=1
        || (next->domain=ozmst286_alg1_domain_new(next->v[0],next->v[1],next->v[2],next->v[3])) == NULL) goto done;
    if (priv) {
        y=BN_new();z=BN_new();
        if (y==NULL || z==NULL || !ozmst286_alg1_public_key(next->domain,next->v[4],next->v[5],y,z)) goto done;
        if (next->v[6] && (BN_cmp(y,next->v[6])!=0 || BN_cmp(z,next->v[7])!=0)) goto done;
        if (next->v[6]==NULL) { next->v[6]=y;next->v[7]=z;y=z=NULL; }
    }
    if (!key_has(next,selection) || (next->v[6]
        && !ozmst286_alg1_check_public(next->domain,next->v[6],next->v[7]))) goto done;
    old=*key;*key=*next;*next=old;ok=1;
done:
    BN_free(y);BN_free(z);BN_CTX_free(bnctx);key_free(next);return ok;
}
/* Generation operates only inside a fully explicit imported domain. */
typedef struct {
    ALG1_KEY *domain;
    OSSL_LIB_CTX *libctx;
    int mode; /* 0 unset, 1 public generator (u=1), 2 private generator */
    int parameter_generation;
    unsigned int config_fields;
    OZMST286_ALG1_GENERATION_CONFIG config;
} ALG1_GEN;
static void gen_cleanup(void *vctx)
{
    ALG1_GEN *ctx=vctx;
    if(ctx) { key_free(ctx->domain);OPENSSL_clear_free(ctx,sizeof(*ctx)); }
}
static const char *const generation_names[]={"ozmst-p-bits","ozmst-q-bits","ozmst-module-policy",
    "ozmst-max-candidates","ozmst-max-modulus-candidates","ozmst-max-random-draws"};
static int domain_gen_set_params(ALG1_GEN *ctx,const OSSL_PARAM params[])
{
    OZMST286_ALG1_GENERATION_CONFIG next=ctx->config;
    unsigned int fields=ctx->config_fields,seen=0;
    const OSSL_PARAM *p;
    char *policy=NULL;
    int i,index,ok=0;
    if(params==NULL) return 1;
    for(p=params;p->key!=NULL;++p) {
        index=-1;for(i=0;i<6;++i) if(strcmp(p->key,generation_names[i])==0) index=i;
        if(index<0 || (seen & (1U<<index))) goto done;
        seen|=1U<<index;fields|=1U<<index;
        if(index==0) { if(!OSSL_PARAM_get_int(p,&next.p_bits) || next.p_bits<256 || next.p_bits>4096) goto done; }
        else if(index==1) { if(!OSSL_PARAM_get_int(p,&next.q_bits) || (next.q_bits!=255 && next.q_bits!=256)) goto done; }
        else if(index==2) {
            if(p->data_type!=OSSL_PARAM_UTF8_STRING || p->data_size==0 || p->data_size>32
                || !OSSL_PARAM_get_utf8_string(p,&policy,0)) goto done;
            if(strcmp(policy,"SOFTWARE-HYBRID-HARDWARE")==0) next.module_policy=OZMST286_ALG1_MODULE_SOFTWARE;
            else if(strcmp(policy,"SPECIAL-HARDWARE")==0) next.module_policy=OZMST286_ALG1_MODULE_SPECIAL_HARDWARE;
            else goto done;
            OPENSSL_free(policy);policy=NULL;
        } else if(index==3) { if(!OSSL_PARAM_get_uint(p,&next.max_candidates) || next.max_candidates==0 || next.max_candidates>65536) goto done; }
        else if(index==4) { if(!OSSL_PARAM_get_uint(p,&next.max_modulus_candidates) || next.max_modulus_candidates==0 || next.max_modulus_candidates>65536) goto done; }
        else if(!OSSL_PARAM_get_uint(p,&next.max_random_draws) || next.max_random_draws==0 || next.max_random_draws>4194304) goto done;
    }
    if(fields==63 && !ozmst286_alg1_generation_config_valid(&next)) goto done;
    ctx->config=next;ctx->config_fields=fields;ok=1;
done:
    OPENSSL_free(policy);return ok;
}
static int gen_set_params(void *vctx,const OSSL_PARAM params[])
{
    ALG1_GEN *ctx=vctx;
    ALG1_KEY *next=NULL;
    OSSL_PARAM_BLD *bld=NULL;
    OSSL_PARAM *merged=NULL;
    const OSSL_PARAM *p;
    BIGNUM *values[4]={NULL,NULL,NULL,NULL};
    char *text=NULL;
    unsigned int seen=0;
    int i,index,changed=0,mode,ok=0;
    if(ctx==NULL) return 0;
    if(ctx->parameter_generation) return domain_gen_set_params(ctx,params);
    if(params==NULL) return 1;
    mode=ctx->mode;
    for(p=params;p->key!=NULL;++p) {
        index=-1;
        for(i=0;i<4;++i) if(strcmp(p->key,names[i])==0) index=i;
        if(index>=0) {
            if((seen & (1U<<index)) || p->data_type!=OSSL_PARAM_UNSIGNED_INTEGER
                || p->data_size==0 || p->data_size>512 || (values[index]=BN_secure_new())==NULL
                || !OSSL_PARAM_get_BN(p,&values[index])) goto done;
            seen|=1U<<index;changed=1;
        } else if(strcmp(p->key,"ozmst-generator-mode")==0) {
            if((seen & 16U) || p->data_type!=OSSL_PARAM_UTF8_STRING || p->data_size>8
                || !OSSL_PARAM_get_utf8_string(p,&text,0)) goto done;
            if(strcmp(text,"PUBLIC")==0) mode=1;
            else if(strcmp(text,"PRIVATE")==0) mode=2;
            else goto done;
            OPENSSL_free(text);text=NULL;seen|=16U;
        } else goto done;
    }
    if(changed) {
        bld=OSSL_PARAM_BLD_new();next=key_new(NULL);
        if(bld==NULL || next==NULL) goto done;
        for(i=0;i<4;++i) {
            const BIGNUM *value=values[i]?values[i]:(ctx->domain?ctx->domain->v[i]:NULL);
            if(value==NULL || !OSSL_PARAM_BLD_push_BN(bld,names[i],value)) goto done;
        }
        merged=OSSL_PARAM_BLD_to_param(bld);
        if(merged==NULL || !key_import(next,OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS,merged)) goto done;
        key_free(ctx->domain);ctx->domain=next;next=NULL;
    }
    ctx->mode=mode;ok=1;
done:
    for(i=0;i<4;++i) BN_clear_free(values[i]);
    OPENSSL_free(text);OSSL_PARAM_free(merged);OSSL_PARAM_BLD_free(bld);key_free(next);return ok;
}
static void *gen_init(void *provctx,int selection,const OSSL_PARAM params[])
{
    ALG1_GEN *ctx;
    int parameters=(selection & OSSL_KEYMGMT_SELECT_KEYPAIR)==0 && (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS);
    if(!parameters && (selection & OSSL_KEYMGMT_SELECT_KEYPAIR)!=OSSL_KEYMGMT_SELECT_KEYPAIR) return NULL;
    ctx=OPENSSL_zalloc(sizeof(*ctx));
    if(ctx==NULL) return NULL;
    ctx->libctx=((PROV_CTX *)provctx)->libctx;ctx->parameter_generation=parameters!=0;
    if(!gen_set_params(ctx,params)) { gen_cleanup(ctx);return NULL; }
    return ctx;
}
static int gen_set_template(void *vctx,void *template_key)
{
    ALG1_GEN *ctx=vctx;
    ALG1_KEY *next;
    if(ctx==NULL || ctx->parameter_generation || !key_has(template_key,OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS)) return 0;
    next=key_dup(template_key,OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS);
    if(next==NULL) return 0;
    key_free(ctx->domain);ctx->domain=next;return 1;
}
static const OSSL_PARAM *gen_settable(void *ctx,void *provctx)
{
    static const OSSL_PARAM types[]={
        OSSL_PARAM_BN("ozmst-p",NULL,0),OSSL_PARAM_BN("ozmst-q",NULL,0),
        OSSL_PARAM_BN("ozmst-R",NULL,0),OSSL_PARAM_BN("ozmst-g",NULL,0),
        OSSL_PARAM_utf8_string("ozmst-generator-mode",NULL,0),OSSL_PARAM_END
    };
    static const OSSL_PARAM generation_types[]={
        OSSL_PARAM_int("ozmst-p-bits",NULL),OSSL_PARAM_int("ozmst-q-bits",NULL),
        OSSL_PARAM_utf8_string("ozmst-module-policy",NULL,0),OSSL_PARAM_uint("ozmst-max-candidates",NULL),
        OSSL_PARAM_uint("ozmst-max-modulus-candidates",NULL),OSSL_PARAM_uint("ozmst-max-random-draws",NULL),OSSL_PARAM_END
    };
    (void)provctx;return ctx && ((ALG1_GEN *)ctx)->parameter_generation?generation_types:types;
}
static int gen_progress(OSSL_CALLBACK *cb,void *argument,int iteration)
{
    int potential=0;
    OSSL_PARAM params[]={OSSL_PARAM_int(OSSL_GEN_PARAM_POTENTIAL,&potential),
        OSSL_PARAM_int(OSSL_GEN_PARAM_ITERATION,&iteration),OSSL_PARAM_END};
    return cb==NULL || cb(params,argument);
}
typedef struct { OSSL_CALLBACK *callback;void *argument; } DOMAIN_PROGRESS;
static int domain_random(unsigned char *bytes,size_t len,void *argument)
{ return RAND_priv_bytes_ex((OSSL_LIB_CTX *)argument,bytes,len,0); }
static int domain_progress(unsigned int candidates,unsigned int draws,void *argument)
{
    DOMAIN_PROGRESS *p=argument;
    (void)draws;return gen_progress(p->callback,p->argument,(int)candidates)!=0;
}
static void *gen_domain_key(ALG1_GEN *ctx,OSSL_CALLBACK *callback,void *argument)
{
    OZMST286_ALG1_GENERATED *generated=NULL;
    OZMST286_ALG1_GENERATION_STATUS status;
    DOMAIN_PROGRESS progress;
    ALG1_KEY *key=NULL;
    if(ctx->config_fields!=63) return NULL;
    progress.callback=callback;progress.argument=argument;
    generated=ozmst286_alg1_generate(&ctx->config,domain_random,ctx->libctx,domain_progress,&progress,&status);
    if(generated==NULL) {
        ERR_raise_data(ERR_LIB_PROV,PROV_R_GENERATE_ERROR,"OZMST domain generation status=%d",(int)status);return NULL;
    }
    key=key_new(NULL);
    if(key==NULL) goto error;
    key->v[0]=generated->p;generated->p=NULL;key->v[1]=generated->q;generated->q=NULL;
    key->v[2]=generated->parameter;generated->parameter=NULL;key->v[3]=generated->generator;generated->generator=NULL;
    key->domain=ozmst286_alg1_domain_new(key->v[0],key->v[1],key->v[2],key->v[3]);
    if(key->domain==NULL || !gen_progress(callback,argument,(int)generated->candidates)) goto error;
    ozmst286_alg1_generated_free(generated);return key;
error:
    ozmst286_alg1_generated_free(generated);key_free(key);return NULL;
}
static void *gen_key(void *vctx,OSSL_CALLBACK *cb,void *argument)
{
    ALG1_GEN *ctx=vctx;
    ALG1_KEY *key=NULL;
    BN_CTX *bnctx=NULL;
    BIGNUM *range=NULL;
    if(ctx && ctx->parameter_generation) return gen_domain_key(ctx,cb,argument);
    if(ctx==NULL || ctx->domain==NULL || ctx->mode==0 || !gen_progress(cb,argument,0)) goto error;
    key=key_dup(ctx->domain,OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS);
    bnctx=BN_CTX_secure_new_ex(ctx->libctx);range=BN_dup(ctx->domain->v[1]);
    if(key==NULL || bnctx==NULL || range==NULL || !BN_sub_word(range,2)
        || (key->v[4]=BN_secure_new())==NULL || (key->v[5]=BN_secure_new())==NULL
        || (key->v[6]=BN_new())==NULL || (key->v[7]=BN_new())==NULL
        || !BN_priv_rand_range_ex(key->v[4],range,0,bnctx) || !BN_add_word(key->v[4],2)) goto error;
    if(ctx->mode==1) {
        if(!BN_one(key->v[5])) goto error;
    } else if(!BN_priv_rand_range_ex(key->v[5],range,0,bnctx) || !BN_add_word(key->v[5],2)) goto error;
    if(!ozmst286_alg1_public_key(key->domain,key->v[4],key->v[5],key->v[6],key->v[7])
        || !ozmst286_alg1_check_public(key->domain,key->v[6],key->v[7])
        || !gen_progress(cb,argument,1)) goto error;
    BN_CTX_free(bnctx);BN_clear_free(range);return key;
error:
    BN_CTX_free(bnctx);BN_clear_free(range);key_free(key);return NULL;
}
static const OSSL_PARAM *key_types(int selection)
{
    static const OSSL_PARAM types[] = {
        OSSL_PARAM_BN("ozmst-p",NULL,0),OSSL_PARAM_BN("ozmst-q",NULL,0),
        OSSL_PARAM_BN("ozmst-R",NULL,0),OSSL_PARAM_BN("ozmst-g",NULL,0),
        OSSL_PARAM_BN("ozmst-x",NULL,0),OSSL_PARAM_BN("ozmst-u",NULL,0),
        OSSL_PARAM_BN("ozmst-y",NULL,0),OSSL_PARAM_BN("ozmst-z",NULL,0),OSSL_PARAM_END
    };
    (void)selection;return types;
}
static int key_export(void *vkey, int selection, OSSL_CALLBACK *callback, void *argument)
{
    ALG1_KEY *key=vkey;
    OSSL_PARAM_BLD *bld=NULL;
    OSSL_PARAM *params=NULL;
    int i,ok=0;
    if (!key_has(key,selection) || callback==NULL || (bld=OSSL_PARAM_BLD_new())==NULL) goto done;
    for(i=0;i<8;++i) {
        if ((i<4 && !(selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS))
            || ((i==4 || i==5) && !(selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY))
            || ((i==6 || i==7) && !(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY))) continue;
        if (key->v[i] && !OSSL_PARAM_BLD_push_BN(bld,names[i],key->v[i])) goto done;
    }
    params=OSSL_PARAM_BLD_to_param(bld);
    if(params) ok=callback(params,argument);
done:
    OSSL_PARAM_free(params);OSSL_PARAM_BLD_free(bld);return ok;
}
static int key_validate(const void *key, int selection, int checktype)
{
    const ALG1_KEY *k=key;
    (void)checktype;
    return key_has(key,selection) && (!(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
        || ozmst286_alg1_check_public(k->domain,k->v[6],k->v[7]));
}
static int key_match(const void *va, const void *vb, int selection)
{
    const ALG1_KEY *a=va,*b=vb;
    int i;
    if(!key_has(a,selection) || !key_has(b,selection)) return 0;
    for(i=0;i<8;++i) {
        if ((i<4 && !(selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS))
            || ((i==4 || i==5) && !(selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY))
            || ((i==6 || i==7) && !(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY))) continue;
        if(a->v[i]==NULL || b->v[i]==NULL || BN_cmp(a->v[i],b->v[i])!=0) return 0;
    }
    return 1;
}
static int key_get_params(void *vkey, OSSL_PARAM params[])
{
    ALG1_KEY *key=vkey;
    OSSL_PARAM *p;
    if(!key_has(key,0)) return 0;
    p=OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_BITS);
    if(p && !OSSL_PARAM_set_int(p,BN_num_bits(key->v[0]))) return 0;
    p=OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_SECURITY_BITS);
    if(p && !OSSL_PARAM_set_int(p,0)) return 0;
    p=OSSL_PARAM_locate(params,OSSL_PKEY_PARAM_MAX_SIZE);
    return p==NULL || OSSL_PARAM_set_int(p,2*BN_num_bytes(key->v[0])+BN_num_bytes(key->v[1]));
}
static const OSSL_PARAM *key_gettable(void *ctx)
{
    static const OSSL_PARAM types[]={OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS,NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS,NULL),OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE,NULL),OSSL_PARAM_END};
    (void)ctx;return types;
}
static const char *key_query(int operation)
{
    return operation==OSSL_OP_SIGNATURE?ALG:NULL;
}
static void reset(ALG1_CTX *ctx)
{
    key_free(ctx->key);ctx->key=NULL;
    BN_clear_free(ctx->control);ctx->control=NULL;
    EVP_MD_free(ctx->md);ctx->md=NULL;
    EVP_MD_CTX_free(ctx->message);ctx->message=NULL;
    OPENSSL_cleanse(ctx->sbox,sizeof(ctx->sbox));
    ctx->has_sbox=ctx->encoding=ctx->signing=ctx->started=ctx->ended=0;
}
static void *signature_new(void *provctx,const char *properties)
{
    ALG1_CTX *ctx=OPENSSL_zalloc(sizeof(*ctx));
    (void)properties;
    if(ctx) ctx->libctx=((PROV_CTX *)provctx)->libctx;
    return ctx;
}
static void signature_free(void *vctx)
{
    ALG1_CTX *ctx=vctx;
    if(ctx) { reset(ctx);OPENSSL_clear_free(ctx,sizeof(*ctx)); }
}
static void *signature_dup(void *vctx)
{
    ALG1_CTX *src=vctx,*dst=OPENSSL_zalloc(sizeof(*dst));
    if(dst==NULL) return NULL;
    *dst=*src;dst->key=NULL;dst->control=NULL;dst->message=NULL;dst->md=NULL;
    if(src->key && (dst->key=key_dup(src->key,OSSL_KEYMGMT_SELECT_ALL))==NULL) goto error;
    if(src->control && ((dst->control=BN_secure_new())==NULL || BN_copy(dst->control,src->control)==NULL)) goto error;
    if(src->md) { if(!EVP_MD_up_ref(src->md)) goto error;dst->md=src->md; }
    if(src->message && ((dst->message=EVP_MD_CTX_new())==NULL || !EVP_MD_CTX_copy_ex(dst->message,src->message))) goto error;
    return dst;
error:
    signature_free(dst);return NULL;
}
static int set_params(void *vctx,const OSSL_PARAM params[])
{
    ALG1_CTX *ctx=vctx;
    const OSSL_PARAM *p;
    BIGNUM *control=NULL;
    const void *data;
    size_t len,i;
    char *encoding=NULL;
    unsigned char table[128];
    int mode=ctx->control!=NULL,has_table=ctx->has_sbox,has_encoding=ctx->encoding,control_set=0,ok=0;
    if(params==NULL) return 1;
    if(ctx->message != NULL || ctx->started || ctx->ended) return 0;
    memcpy(table,ctx->sbox,sizeof(table));
    if(ctx->control && ((control=BN_secure_new())==NULL || BN_copy(control,ctx->control)==NULL)) goto done;
    for(p=params;p->key!=NULL;++p) {
        if(strcmp(p->key,"ozmst-sbox")==0) {
            if(!OSSL_PARAM_get_octet_string_ptr(p,&data,&len) || len!=128 || data==NULL) goto done;
            for(i=0;i<128;++i) if(((const unsigned char *)data)[i]>15) goto done;
            memcpy(table,data,128);has_table=1;
        } else if(strcmp(p->key,"ozmst-nonce-encoding")==0) {
            if(!OSSL_PARAM_get_utf8_string(p,&encoding,0) || strcmp(encoding,"BE-MINIMAL")!=0) goto done;
            OPENSSL_free(encoding);encoding=NULL;has_encoding=1;
        } else if(strcmp(p->key,"ozmst-session-mode")==0) {
            if(!OSSL_PARAM_get_int(p,&mode) || (mode!=0 && mode!=1)) goto done;
        } else if(strcmp(p->key,"ozmst-control")==0) {
            if(p->data_type != OSSL_PARAM_UNSIGNED_INTEGER || p->data_size==0 || p->data_size>32
                || (control==NULL && (control=BN_secure_new())==NULL) || !OSSL_PARAM_get_BN(p,&control)) goto done;
            control_set=1;
        } else goto done;
    }
    if(control_set && !mode) goto done;
    if(mode && (control==NULL || ctx->key==NULL || BN_is_negative(control) || BN_is_zero(control)
        || BN_cmp(control,ctx->key->v[1])>=0)) goto done;
    if(!mode) { BN_clear_free(control);control=NULL; }
    BN_clear_free(ctx->control);ctx->control=control;control=NULL;
    memcpy(ctx->sbox,table,sizeof(table));ctx->has_sbox=has_table;ctx->encoding=has_encoding;ok=1;
done:
    OPENSSL_cleanse(table,sizeof(table));OPENSSL_free(encoding);BN_clear_free(control);return ok;
}
static const OSSL_PARAM *settable(void *ctx,void *provctx)
{
    static const OSSL_PARAM types[]={OSSL_PARAM_octet_string("ozmst-sbox",NULL,0),
        OSSL_PARAM_utf8_string("ozmst-nonce-encoding",NULL,0),OSSL_PARAM_int("ozmst-session-mode",NULL),
        OSSL_PARAM_BN("ozmst-control",NULL,0),OSSL_PARAM_END};
    (void)ctx;(void)provctx;return types;
}
static int signature_init(ALG1_CTX *ctx,void *key,const OSSL_PARAM params[],int signing)
{
    reset(ctx);
    if(!key_has(key,signing?OSSL_KEYMGMT_SELECT_KEYPAIR:OSSL_KEYMGMT_SELECT_PUBLIC_KEY)) return 0;
    ctx->key=key_dup(key,signing?OSSL_KEYMGMT_SELECT_ALL:OSSL_KEYMGMT_SELECT_PUBLIC_KEY);
    if(ctx->key==NULL) return 0;
    ctx->signing=signing;
    if(!set_params(ctx,params)) { reset(ctx);return 0; }
    return 1;
}
static int sign_init(void *ctx,void *key,const OSSL_PARAM params[])
{ return signature_init(ctx,key,params,1); }
static int verify_init(void *ctx,void *key,const OSSL_PARAM params[])
{ return signature_init(ctx,key,params,0); }
static int initialize_md(ALG1_CTX *ctx,EVP_MD_CTX *message)
{
    OSSL_PARAM params[2];
    if(!ctx->has_sbox) return 0;
    if(ctx->md==NULL) ctx->md=EVP_MD_fetch(ctx->libctx,MD,"provider=ozmstprov");
    params[0]=OSSL_PARAM_construct_octet_string("ozmst-sbox",ctx->sbox,128);
    params[1]=OSSL_PARAM_construct_end();
    return ctx->md && EVP_DigestInit_ex2(message,ctx->md,params);
}
static int nonce_hash(BIGNUM *out,const BIGNUM *integer,void *argument)
{
    ALG1_CTX *ctx=argument;
    EVP_MD_CTX *md=EVP_MD_CTX_new();
    unsigned char digest[32],*bytes=NULL;
    unsigned int len=0;
    int size=BN_num_bytes(integer),ok=0;
    /* Minimal unsigned BE represents integer zero by one zero octet. */
    if(size==0) size=1;
    if(size>1024 || (bytes=OPENSSL_secure_zalloc((size_t)size))==NULL || md==NULL) goto done;
    if((!BN_is_zero(integer) && BN_bn2binpad(integer,bytes,size)!=size)
        || !initialize_md(ctx,md) || !EVP_DigestUpdate(md,bytes,(size_t)size)
        || !EVP_DigestFinal_ex(md,digest,&len) || len!=32 || BN_bin2bn(digest,32,out)==NULL) goto done;
    ok=1;
done:
    OPENSSL_cleanse(digest,sizeof(digest));OPENSSL_secure_clear_free(bytes,(size_t)size);EVP_MD_CTX_free(md);return ok;
}
static size_t signature_size(const ALG1_CTX *ctx)
{
    return (size_t)BN_num_bytes(ctx->key->v[0])*(ctx->control?2:1)+(size_t)BN_num_bytes(ctx->key->v[1]);
}
static int sign_raw(void *vctx,unsigned char *sig,size_t *siglen,size_t capacity,const unsigned char *digest,size_t len)
{
    ALG1_CTX *ctx=vctx;
    BIGNUM *m=NULL,*r=NULL,*s=NULL,*session=NULL;
    unsigned char *staged=NULL;
    size_t required;
    int pbytes,qbytes,ok=0;
    if(!ctx->signing || ctx->key==NULL || siglen==NULL || ctx->ended) return 0;
    required=signature_size(ctx);
    if(sig==NULL) { *siglen=required;return 1; }
    *siglen=0;
    if(capacity<required || digest==NULL || len!=32 || !ctx->encoding || !ctx->has_sbox) return 0;
    m=BN_bin2bn(digest,32,NULL);r=BN_new();s=BN_new();session=BN_new();staged=OPENSSL_malloc(required);
    pbytes=BN_num_bytes(ctx->key->v[0]);qbytes=BN_num_bytes(ctx->key->v[1]);
    if(m==NULL || r==NULL || s==NULL || session==NULL || staged==NULL
        || !ozmst286_alg1_sign(ctx->key->domain,m,ctx->key->v[4],ctx->key->v[5],nonce_hash,ctx,128,
            ctx->control,r,s,ctx->control?session:NULL)
        || BN_bn2binpad(r,staged,pbytes)!=pbytes || BN_bn2binpad(s,staged+pbytes,qbytes)!=qbytes
        || (ctx->control && BN_bn2binpad(session,staged+pbytes+qbytes,pbytes)!=pbytes)) goto done;
    memcpy(sig,staged,required);*siglen=required;ok=1;
done:
    BN_free(m);BN_free(r);BN_free(s);BN_free(session);OPENSSL_clear_free(staged,required);return ok;
}
static int verify_raw(void *vctx,const unsigned char *sig,size_t siglen,const unsigned char *digest,size_t len)
{
    ALG1_CTX *ctx=vctx;
    BIGNUM *m=NULL,*r=NULL,*s=NULL,*session=NULL;
    int pbytes,qbytes,ok=0;
    if(ctx->signing || ctx->key==NULL || ctx->ended || digest==NULL || len!=32
        || sig==NULL || siglen!=signature_size(ctx)) return 0;
    pbytes=BN_num_bytes(ctx->key->v[0]);qbytes=BN_num_bytes(ctx->key->v[1]);
    m=BN_bin2bn(digest,32,NULL);r=BN_bin2bn(sig,pbytes,NULL);s=BN_bin2bn(sig+pbytes,qbytes,NULL);
    if(ctx->control) session=BN_bin2bn(sig+pbytes+qbytes,pbytes,NULL);
    if(m && r && s && (!ctx->control || session))
        ok=ozmst286_alg1_verify(ctx->key->domain,m,ctx->key->v[6],ctx->key->v[7],r,s,ctx->control,session);
    BN_free(m);BN_free(r);BN_free(s);BN_free(session);return ok;
}
static int message_init(ALG1_CTX *ctx,const char *mdname,void *key,const OSSL_PARAM params[],int signing)
{
    ALG1_KEY *retained=NULL;
    OSSL_PARAM_BLD *builder=NULL;
    OSSL_PARAM *saved=NULL;
    const OSSL_PARAM *effective=params;
    int ok=0;
    if(mdname==NULL && ctx->md!=NULL) mdname=MD;
    if(mdname==NULL || OPENSSL_strcasecmp(mdname,MD)!=0) goto done;
    retained=key_dup(key!=NULL?key:ctx->key,signing?OSSL_KEYMGMT_SELECT_ALL:OSSL_KEYMGMT_SELECT_PUBLIC_KEY);
    if(retained==NULL) goto done;
    /* NULL/empty options reuse only previously explicit choices, never defaults. */
    if((params==NULL || params[0].key==NULL) && ctx->has_sbox) {
        builder=OSSL_PARAM_BLD_new();
        if(builder==NULL || !OSSL_PARAM_BLD_push_octet_string(builder,"ozmst-sbox",ctx->sbox,128)
            || !OSSL_PARAM_BLD_push_int(builder,"ozmst-session-mode",ctx->control!=NULL)
            || (ctx->control && !OSSL_PARAM_BLD_push_BN(builder,"ozmst-control",ctx->control))
            || (ctx->encoding && !OSSL_PARAM_BLD_push_utf8_string(builder,"ozmst-nonce-encoding","BE-MINIMAL",0))
            || (saved=OSSL_PARAM_BLD_to_param(builder))==NULL) goto done;
        effective=saved;
    }
    if(!signature_init(ctx,retained,effective,signing) || !ctx->has_sbox || (signing && !ctx->encoding)
        || (ctx->message=EVP_MD_CTX_new())==NULL || !initialize_md(ctx,ctx->message)) goto done;
    ok=1;
done:
    if(!ok) reset(ctx);
    key_free(retained);OSSL_PARAM_free(saved);OSSL_PARAM_BLD_free(builder);return ok;
}
static int message_sign_init(void *ctx,const char *mdname,void *key,const OSSL_PARAM params[])
{ return message_init(ctx,mdname,key,params,1); }
static int message_verify_init(void *ctx,const char *mdname,void *key,const OSSL_PARAM params[])
{ return message_init(ctx,mdname,key,params,0); }
static int message_update(void *vctx,const unsigned char *data,size_t len)
{
    ALG1_CTX *ctx=vctx;
    if(ctx->message==NULL || ctx->ended || (len && data==NULL)) return 0;
    if(len==0) return 1;
    ctx->started=1;
    if(!EVP_DigestUpdate(ctx->message,data,len)) { ctx->ended=1;return 0; }
    return 1;
}
static int message_sign_final(void *vctx,unsigned char *sig,size_t *siglen,size_t capacity)
{
    ALG1_CTX *ctx=vctx;
    unsigned char digest[32];unsigned int len=0;
    int ok=0;
    if(ctx->message==NULL || ctx->ended || siglen==NULL) return 0;
    if(sig==NULL) return sign_raw(ctx,NULL,siglen,0,NULL,0);
    if(capacity<signature_size(ctx)) { *siglen=0;return 0; }
    if(EVP_DigestFinal_ex(ctx->message,digest,&len)) ok=sign_raw(ctx,sig,siglen,capacity,digest,len);
    ctx->ended=1;OPENSSL_cleanse(digest,sizeof(digest));return ok;
}
static int message_verify_final(void *vctx,const unsigned char *sig,size_t siglen)
{
    ALG1_CTX *ctx=vctx;
    unsigned char digest[32];unsigned int len=0;
    int ok=0;
    if(ctx->message==NULL || ctx->ended) return 0;
    if(EVP_DigestFinal_ex(ctx->message,digest,&len)) ok=verify_raw(ctx,sig,siglen,digest,len);
    ctx->ended=1;OPENSSL_cleanse(digest,sizeof(digest));return ok;
}
#define D(id,fn) { OSSL_FUNC_##id,(void (*)(void))fn }
const OSSL_DISPATCH ozmst286_alg1_keymgmt_functions[]={
    D(KEYMGMT_NEW,key_new),D(KEYMGMT_FREE,key_free),D(KEYMGMT_DUP,key_dup),D(KEYMGMT_HAS,key_has),
    D(KEYMGMT_GEN_INIT,gen_init),D(KEYMGMT_GEN_SET_TEMPLATE,gen_set_template),
    D(KEYMGMT_GEN_SET_PARAMS,gen_set_params),D(KEYMGMT_GEN_SETTABLE_PARAMS,gen_settable),
    D(KEYMGMT_GEN,gen_key),D(KEYMGMT_GEN_CLEANUP,gen_cleanup),
    D(KEYMGMT_IMPORT,key_import),D(KEYMGMT_IMPORT_TYPES,key_types),D(KEYMGMT_EXPORT,key_export),
    D(KEYMGMT_EXPORT_TYPES,key_types),D(KEYMGMT_GET_PARAMS,key_get_params),D(KEYMGMT_GETTABLE_PARAMS,key_gettable),
    D(KEYMGMT_VALIDATE,key_validate),D(KEYMGMT_MATCH,key_match),D(KEYMGMT_QUERY_OPERATION_NAME,key_query),{0,NULL}
};
const OSSL_DISPATCH ozmst286_alg1_signature_functions[]={
    D(SIGNATURE_NEWCTX,signature_new),D(SIGNATURE_FREECTX,signature_free),D(SIGNATURE_DUPCTX,signature_dup),
    D(SIGNATURE_SIGN_INIT,sign_init),D(SIGNATURE_SIGN,sign_raw),D(SIGNATURE_VERIFY_INIT,verify_init),D(SIGNATURE_VERIFY,verify_raw),
    D(SIGNATURE_SET_CTX_PARAMS,set_params),D(SIGNATURE_SETTABLE_CTX_PARAMS,settable),
    D(SIGNATURE_DIGEST_SIGN_INIT,message_sign_init),D(SIGNATURE_DIGEST_SIGN_UPDATE,message_update),D(SIGNATURE_DIGEST_SIGN_FINAL,message_sign_final),
    D(SIGNATURE_DIGEST_VERIFY_INIT,message_verify_init),D(SIGNATURE_DIGEST_VERIFY_UPDATE,message_update),D(SIGNATURE_DIGEST_VERIFY_FINAL,message_verify_final),{0,NULL}
};
