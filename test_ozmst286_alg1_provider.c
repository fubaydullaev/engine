#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/param_build.h>
#include <openssl/core_names.h>
#include "ozmst286_alg1.h"
#include "gost89.h"
#define ALG "OZMST286-ALG1-EXPLICIT-BE"
#define MD "OZMST285-ALG2-EXPLICIT"
#ifndef OZMST286_CORPUS
#define OZMST286_CORPUS "test/ozmst286-alg1.vec"
#endif
#define CHECK(c) do { if(!(c)) { fprintf(stderr,"Failure line %d: %s\n",__LINE__,#c);goto done; } } while(0)
static int require_be_oracle;
static FILE *generated_output;
static const char *names[]={"ozmst-p","ozmst-q","ozmst-R","ozmst-g","ozmst-x","ozmst-u","ozmst-y","ozmst-z"};
static EVP_PKEY *import_key(BIGNUM *domain[4],BIGNUM *x,BIGNUM *u,BIGNUM *y,BIGNUM *z)
{
    EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new_from_name(NULL,ALG,"provider=ozmstprov");
    EVP_PKEY *key=NULL;
    OSSL_PARAM_BLD *bld=OSSL_PARAM_BLD_new();OSSL_PARAM *params=NULL;
    BIGNUM *values[8];int i;
    for(i=0;i<4;++i) values[i]=domain[i];
    values[4]=x;values[5]=u;values[6]=y;values[7]=z;
    if(!ctx || !bld) goto done;
    for(i=0;i<8;++i) if(values[i] && !OSSL_PARAM_BLD_push_BN(bld,names[i],values[i])) goto done;
    if((params=OSSL_PARAM_BLD_to_param(bld)) && EVP_PKEY_fromdata_init(ctx)>0)
        EVP_PKEY_fromdata(ctx,&key,x?EVP_PKEY_KEYPAIR:EVP_PKEY_PUBLIC_KEY,params);
done:
    OSSL_PARAM_free(params);OSSL_PARAM_BLD_free(bld);EVP_PKEY_CTX_free(ctx);return key;
}
static OSSL_PARAM *options(unsigned char table[128],const BIGNUM *control,const char *encoding)
{
    OSSL_PARAM_BLD *bld=OSSL_PARAM_BLD_new();OSSL_PARAM *params=NULL;
    if(!bld || !OSSL_PARAM_BLD_push_octet_string(bld,"ozmst-sbox",table,128)
        || !OSSL_PARAM_BLD_push_int(bld,"ozmst-session-mode",control!=NULL)
        || (control && !OSSL_PARAM_BLD_push_BN(bld,"ozmst-control",control))
        || (encoding && !OSSL_PARAM_BLD_push_utf8_string(bld,"ozmst-nonce-encoding",encoding,0))) goto done;
    params=OSSL_PARAM_BLD_to_param(bld);
done:
    OSSL_PARAM_BLD_free(bld);return params;
}
static int expected_nonce(BIGNUM *k,const BIGNUM *m,const BIGNUM *x,const BIGNUM *parameter,unsigned char table[128])
{
    BN_CTX *bnctx=BN_CTX_secure_new();BIGNUM *input=BN_secure_new();
    EVP_MD *md=EVP_MD_fetch(NULL,MD,"provider=ozmstprov");EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    OSSL_PARAM params[]={OSSL_PARAM_octet_string("ozmst-sbox",table,128),OSSL_PARAM_END};
    unsigned char bytes[128],digest[32];unsigned int len=0;int size,ok=0;
    if(!bnctx || !input || !md || !ctx || !BN_mul(input,m,parameter,bnctx)
        || !BN_add_word(input,1) || !BN_mul(input,input,x,bnctx) || !BN_add(input,input,m)) goto done;
    size=BN_num_bytes(input);if(size==0) size=1;
    if(size>(int)sizeof(bytes) || BN_bn2binpad(input,bytes,size)!=size
        || !EVP_DigestInit_ex2(ctx,md,params) || !EVP_DigestUpdate(ctx,bytes,(size_t)size)
        || !EVP_DigestFinal_ex(ctx,digest,&len) || len!=32 || !BN_bin2bn(digest,32,k)) goto done;
    ok=1;
done:
    OPENSSL_cleanse(bytes,sizeof(bytes));OPENSSL_cleanse(digest,sizeof(digest));
    BN_CTX_free(bnctx);BN_clear_free(input);EVP_MD_CTX_free(ctx);EVP_MD_free(md);return ok;
}
static int run_case(BIGNUM *d[4],BIGNUM *v[11],unsigned char table[128],int first)
{
    EVP_PKEY *pair=NULL,*pub=NULL,*duplicate=NULL,*roundtrip=NULL;
    EVP_PKEY_CTX *signer=NULL,*verifier=NULL,*copy=NULL,*check=NULL;
    EVP_MD_CTX *message=NULL,*message_copy=NULL,*verify_message=NULL;
    EVP_MD *md=NULL;
    OSSL_PARAM *params=NULL,*exported=NULL,*bad=NULL;
    OZMST286_ALG1_DOMAIN *domain=NULL;
    BIGNUM *k=BN_secure_new(),*r=BN_new(),*s=BN_new(),*y1=BN_new();
    unsigned char digest[32],known[1024],sig[1024],again[1024],expected[1024],prehash[32];
    const unsigned char text[]="Algorithm one streaming message";
    size_t size=0,len=sizeof(sig),other=sizeof(again),msglen;unsigned int mdlen=0;
    unsigned char original=table[0];
    int pb=BN_num_bytes(d[0]),qb=BN_num_bytes(d[1]),ok=0;
    CHECK(k && r && s && y1);
    CHECK((pair=import_key(d,v[2],v[3],NULL,NULL)) && (pub=import_key(d,NULL,NULL,v[6],v[7])));
    CHECK(EVP_PKEY_get_bits(pair)==BN_num_bits(d[0]) && EVP_PKEY_get_security_bits(pair)==0
        && EVP_PKEY_get_size(pair)==2*pb+qb);
    CHECK((check=EVP_PKEY_CTX_new_from_pkey(NULL,pair,NULL)) && EVP_PKEY_check(check)>0);
    CHECK((duplicate=EVP_PKEY_dup(pair)) && EVP_PKEY_eq(duplicate,pair)==1 && EVP_PKEY_eq(pub,pair)==1);
    CHECK(EVP_PKEY_todata(pair,EVP_PKEY_PUBLIC_KEY,&exported)>0);
    CHECK(OSSL_PARAM_locate(exported,"ozmst-x")==NULL && OSSL_PARAM_locate(exported,"ozmst-u")==NULL);
    OSSL_PARAM_free(exported);exported=NULL;
    CHECK(EVP_PKEY_todata(pair,EVP_PKEY_KEYPAIR,&exported)>0);
    {
        EVP_PKEY_CTX *restore=EVP_PKEY_CTX_new_from_name(NULL,ALG,NULL);
        int restored=restore && EVP_PKEY_fromdata_init(restore)>0 && EVP_PKEY_fromdata(restore,&roundtrip,EVP_PKEY_KEYPAIR,exported)>0;
        EVP_PKEY_CTX_free(restore);CHECK(restored && EVP_PKEY_eq(roundtrip,pair)==1);
    }
    CHECK((params=options(table,v[5],"BE-MINIMAL")) && (signer=EVP_PKEY_CTX_new_from_pkey(NULL,pair,NULL))
        && (verifier=EVP_PKEY_CTX_new_from_pkey(NULL,pub,NULL)));
    CHECK(EVP_PKEY_sign_init_ex(signer,params)>0 && EVP_PKEY_verify_init_ex(verifier,params)>0);
    CHECK(BN_bn2binpad(v[1],digest,32)==32 && BN_bn2binpad(v[8],known,pb)==pb
        && BN_bn2binpad(v[9],known+pb,qb)==qb);
    if(v[5]) CHECK(BN_bn2binpad(v[10],known+pb+qb,pb)==pb);
    msglen=(size_t)(pb+qb+(v[5]?pb:0));
    CHECK(EVP_PKEY_verify(verifier,known,msglen,digest,32)==1);
    CHECK(EVP_PKEY_verify(verifier,known,msglen-1,digest,32)==0);
    known[0]^=1;CHECK(EVP_PKEY_verify(verifier,known,msglen,digest,32)==0);known[0]^=1;
    known[msglen-1]^=1;CHECK(EVP_PKEY_verify(verifier,known,msglen,digest,32)==0);known[msglen-1]^=1;
    CHECK(EVP_PKEY_sign(signer,NULL,&size,digest,32)>0 && size==msglen);
    memset(sig,0xa5,sizeof(sig));len=size-1;
    CHECK(EVP_PKEY_sign(signer,sig,&len,digest,32)<=0 && len==0 && sig[0]==0xa5);
    len=sizeof(sig);CHECK(EVP_PKEY_sign(signer,sig,&len,digest,32)>0 && len==size);
    CHECK(EVP_PKEY_verify(verifier,sig,len,digest,32)==1);
    CHECK((domain=ozmst286_alg1_domain_new(d[0],d[1],d[2],d[3])) && expected_nonce(k,v[1],v[2],d[2],table));
    CHECK(ozmst286_alg1_sign_nonce(domain,v[1],v[2],v[3],k,v[5],r,s,v[5]?y1:NULL)==1);
    CHECK(BN_bn2binpad(r,expected,pb)==pb && BN_bn2binpad(s,expected+pb,qb)==qb);
    if(v[5]) CHECK(BN_bn2binpad(y1,expected+pb+qb,pb)==pb);
    CHECK(memcmp(sig,expected,len)==0);
    if(require_be_oracle) CHECK(BN_cmp(k,v[4])==0 && memcmp(sig,known,len)==0);
    CHECK((copy=EVP_PKEY_CTX_dup(signer)) && EVP_PKEY_sign(copy,again,&other,digest,32)>0
        && other==len && memcmp(sig,again,len)==0);
    if(first) {
        unsigned char one=1;
        int mode=1;
        OSSL_PARAM missing_control[]={OSSL_PARAM_int("ozmst-session-mode",&mode),OSSL_PARAM_END};
        OSSL_PARAM control_without_mode[]={OSSL_PARAM_BN("ozmst-control",&one,1),OSSL_PARAM_END};
        OSSL_PARAM no_table[]={OSSL_PARAM_utf8_string("ozmst-nonce-encoding","BE-MINIMAL",sizeof("BE-MINIMAL")),OSSL_PARAM_END};
        EVP_PKEY *invalid;
        BIGNUM *wrong=BN_dup(v[6]);
        CHECK(wrong && BN_add_word(wrong,1));
        invalid=import_key(d,v[2],v[3],wrong,v[7]);
        BN_free(wrong);CHECK(invalid==NULL);
        invalid=import_key(d,v[2],NULL,NULL,NULL);CHECK(invalid==NULL);
        {
            BIGNUM *oversize=BN_dup(d[0]),*bad_domain[4]={NULL,NULL,NULL,NULL};
            int i;
            CHECK(oversize && BN_set_bit(oversize,4096));
            for(i=0;i<4;++i) bad_domain[i]=d[i];
            bad_domain[0]=oversize;invalid=import_key(bad_domain,v[2],v[3],NULL,NULL);
            BN_free(oversize);CHECK(invalid==NULL);
            bad_domain[0]=d[0];bad_domain[2]=NULL;
            invalid=import_key(bad_domain,v[2],v[3],NULL,NULL);CHECK(invalid==NULL);
        }

        CHECK(EVP_PKEY_CTX_set_params(signer,missing_control)<=0);
        CHECK(EVP_PKEY_CTX_set_params(signer,control_without_mode)<=0);
        CHECK(EVP_PKEY_verify(verifier,sig,len,digest,31)==0);
        CHECK(EVP_PKEY_sign_init_ex(signer,no_table)>0);
        other=sizeof(again);memset(again,0xa5,sizeof(again));
        CHECK(EVP_PKEY_sign(signer,again,&other,digest,32)<=0 && other==0 && again[0]==0xa5);
        CHECK(EVP_PKEY_sign_init_ex(signer,params)>0);
        CHECK((bad=options(table,v[5],"UNKNOWN")) && EVP_PKEY_CTX_set_params(signer,bad)<=0);
        other=sizeof(again);CHECK(EVP_PKEY_sign(signer,again,&other,digest,32)>0 && memcmp(sig,again,len)==0);
        OSSL_PARAM_free(bad);bad=options(table,v[5],NULL);CHECK(bad);
        CHECK(EVP_PKEY_sign_init_ex(signer,bad)>0);
        other=sizeof(again);CHECK(EVP_PKEY_sign(signer,again,&other,digest,32)<=0);
        CHECK(EVP_PKEY_sign_init_ex(signer,params)>0);
        table[0]=16;
        OSSL_PARAM_free(bad);bad=options(table,v[5],"BE-MINIMAL");CHECK(bad && EVP_PKEY_CTX_set_params(signer,bad)<=0);
        table[0]=original;
        table[0]=table[1];table[1]=original;
        OSSL_PARAM_free(bad);bad=options(table,v[5],"BE-MINIMAL");
        CHECK(bad && EVP_PKEY_CTX_set_params(signer,bad)>0);
        other=sizeof(again);CHECK(EVP_PKEY_sign(signer,again,&other,digest,32)>0
            && other==len && memcmp(again,sig,len)!=0 && EVP_PKEY_verify(verifier,again,other,digest,32)==1);
        table[1]=table[0];table[0]=original;
        CHECK(EVP_PKEY_sign_init_ex(signer,params)>0);
    }
    CHECK((message=EVP_MD_CTX_new()) && (message_copy=EVP_MD_CTX_new()) && (verify_message=EVP_MD_CTX_new()));
    CHECK(EVP_DigestSignInit_ex(message,NULL,MD,NULL,"provider=ozmstprov",pair,params)>0);
    CHECK(EVP_DigestSignUpdate(message,text,7)>0 && EVP_MD_CTX_copy_ex(message_copy,message)>0);
    CHECK(EVP_DigestSignUpdate(message,text+7,sizeof(text)-1-7)>0
        && EVP_DigestSignUpdate(message_copy,text+7,sizeof(text)-1-7)>0);
    CHECK(EVP_DigestSignFinal(message,NULL,&size)>0 && size==msglen);
    len=sizeof(sig);other=sizeof(again);
    CHECK(EVP_DigestSignFinal(message,sig,&len)>0 && EVP_DigestSignFinal(message_copy,again,&other)>0
        && len==other && memcmp(sig,again,len)==0);
    CHECK(EVP_DigestVerifyInit_ex(verify_message,NULL,MD,NULL,"provider=ozmstprov",pub,params)>0
        && EVP_DigestVerifyUpdate(verify_message,text,sizeof(text)-1)>0
        && EVP_DigestVerifyFinal(verify_message,sig,len)==1);
    md=EVP_MD_fetch(NULL,MD,"provider=ozmstprov");
    {
        EVP_MD_CTX *hash=EVP_MD_CTX_new();
        int hashed=hash && EVP_DigestInit_ex2(hash,md,params) && EVP_DigestUpdate(hash,text,sizeof(text)-1)
            && EVP_DigestFinal_ex(hash,prehash,&mdlen);
        EVP_MD_CTX_free(hash);CHECK(hashed && mdlen==32);
    }
    CHECK(EVP_PKEY_verify(verifier,sig,len,prehash,32)==1);
    if(first) {
        CHECK(EVP_DigestSignInit_ex(message,NULL,"SHA256",NULL,"provider=ozmstprov",pair,params)<=0);
        CHECK(EVP_DigestSignInit_ex(message,NULL,MD,NULL,"provider=ozmstprov",pair,params)>0);
        CHECK(EVP_PKEY_CTX_set_params(EVP_MD_CTX_get_pkey_ctx(message),params)<=0);
        CHECK(EVP_DigestSignUpdate(message,text,sizeof(text)-1)>0);
        EVP_MD_CTX_clear_flags(message,EVP_MD_CTX_FLAG_FINALISE);
        other=msglen-1;
        CHECK(EVP_DigestSignFinal(message,again,&other)<=0 && other==0);
        other=sizeof(again);CHECK(EVP_DigestSignFinal(message,again,&other)>0);
        EVP_MD_CTX_set_flags(message,EVP_MD_CTX_FLAG_FINALISE);
        other=sizeof(again);CHECK(EVP_DigestSignFinal(message,again,&other)>0);
        other=sizeof(again);CHECK(EVP_DigestSignFinal(message,again,&other)<=0);
        CHECK(EVP_DigestSignUpdate(message,text,1)<=0);
    }
    /* Reinitialization resets the message; explicit parameters are supplied again. */
    CHECK(EVP_DigestSignInit_ex(message,NULL,MD,NULL,"provider=ozmstprov",pair,params)>0
        && EVP_DigestSignUpdate(message,NULL,0)>0);
    other=sizeof(again);CHECK(EVP_DigestSignFinal(message,again,&other)>0);
    CHECK(EVP_DigestVerifyInit_ex(verify_message,NULL,MD,NULL,"provider=ozmstprov",pub,params)>0
        && EVP_DigestVerifyUpdate(verify_message,NULL,0)>0 && EVP_DigestVerifyFinal(verify_message,again,other)==1);
    CHECK(EVP_DigestSignInit_ex(message,NULL,NULL,NULL,NULL,NULL,NULL)>0
        && EVP_DigestSignUpdate(message,text,sizeof(text)-1)>0);
    other=sizeof(again);CHECK(EVP_DigestSignFinal(message,again,&other)>0
        && EVP_PKEY_verify(verifier,again,other,prehash,32)==1);
    EVP_PKEY_free(pair);pair=NULL;
    len=sizeof(sig);CHECK(EVP_PKEY_sign(copy,sig,&len,digest,32)>0);
    ok=1;
done:
    if(!ok) ERR_print_errors_fp(stderr);
    EVP_PKEY_free(pair);EVP_PKEY_free(pub);EVP_PKEY_free(duplicate);EVP_PKEY_free(roundtrip);
    EVP_PKEY_CTX_free(signer);EVP_PKEY_CTX_free(verifier);EVP_PKEY_CTX_free(copy);EVP_PKEY_CTX_free(check);
    EVP_MD_CTX_free(message);EVP_MD_CTX_free(message_copy);EVP_MD_CTX_free(verify_message);EVP_MD_free(md);
    OSSL_PARAM_free(params);OSSL_PARAM_free(exported);OSSL_PARAM_free(bad);ozmst286_alg1_domain_free(domain);
    BN_clear_free(k);BN_free(r);BN_free(s);BN_free(y1);return ok;
}
static OSSL_PARAM *generation_options(BIGNUM *d[4],const char *mode)
{
    OSSL_PARAM_BLD *bld=OSSL_PARAM_BLD_new();OSSL_PARAM *params=NULL;
    int i;
    if(bld==NULL) return NULL;
    if(d) for(i=0;i<4;++i) if(!OSSL_PARAM_BLD_push_BN(bld,names[i],d[i])) goto done;
    if(mode && !OSSL_PARAM_BLD_push_utf8_string(bld,"ozmst-generator-mode",mode,0)) goto done;
    params=OSSL_PARAM_BLD_to_param(bld);
done:
    OSSL_PARAM_BLD_free(bld);return params;
}
static int cancel_generation(EVP_PKEY_CTX *ctx)
{
    int *state=EVP_PKEY_CTX_get_app_data(ctx);
    ++state[0];return state[0]!=state[1];
}
static int generation(BIGNUM *d[4],unsigned char table[128])
{
    EVP_PKEY_CTX *ctx=NULL,*sign=NULL,*verify=NULL,*templ=NULL,*isolated_gen=NULL;
    EVP_PKEY *pair=NULL,*pub=NULL,*another=NULL,*isolated_pair=NULL;
    OSSL_LIB_CTX *isolated=NULL;
    OSSL_PROVIDER *def=NULL,*provider=NULL;
    OSSL_PARAM *params=NULL,*exported=NULL,*sigparams=NULL,*invalid=NULL;
    OSSL_PARAM_BLD *bld=NULL;
    BIGNUM *x=NULL,*u=NULL,*y=NULL,*z=NULL,*control=BN_new(),*m=BN_new(),*nonce=BN_new();
    BIGNUM *r=NULL,*sv=NULL,*session=NULL,*badp=BN_dup(d[0]),*oldx=NULL;
    unsigned char digest[32],sig[1024];
    size_t len;
    int i,j,count=generated_output?40:4,ok=0,state[2]={0,0};
    CHECK(control && m && nonce && badp && BN_set_word(control,3));
    CHECK((ctx=EVP_PKEY_CTX_new_from_name(NULL,ALG,"provider=ozmstprov")));
    CHECK(EVP_PKEY_paramgen_init(ctx)>0 && EVP_PKEY_generate(ctx,&pair)<=0 && pair==NULL
        && EVP_PKEY_keygen_init(ctx)>0);
    CHECK(EVP_PKEY_generate(ctx,&pair)<=0 && pair==NULL); /* no domain/mode defaults */
    {
        unsigned char one=1;
        OSSL_PARAM incomplete[]={OSSL_PARAM_BN("ozmst-q",&one,1),OSSL_PARAM_END};
        OSSL_PARAM wrong_type[]={OSSL_PARAM_int("ozmst-generator-mode",&state[0]),OSSL_PARAM_END};
        CHECK(EVP_PKEY_CTX_set_params(ctx,incomplete)<=0 && EVP_PKEY_CTX_set_params(ctx,wrong_type)<=0);
        CHECK(EVP_PKEY_generate(ctx,&pair)<=0 && pair==NULL);
    }
    CHECK((params=generation_options(d,NULL)) && EVP_PKEY_CTX_set_params(ctx,params)>0);
    OSSL_PARAM_free(params);params=NULL;
    CHECK(EVP_PKEY_generate(ctx,&pair)<=0 && pair==NULL); /* no mode default */
    CHECK(OSSL_PARAM_locate_const(EVP_PKEY_CTX_settable_params(ctx),"ozmst-generator-mode")!=NULL);
    if(generated_output) {
        CHECK(fputs("# Derived OpenSSL generated test keys, not production material\n",generated_output)>=0);
        CHECK(fputc('D',generated_output)!=EOF);
        for(j=0;j<4;++j) { CHECK(fputc('|',generated_output)!=EOF);CHECK(BN_print_fp(generated_output,d[j])); }
        CHECK(fputc('\n',generated_output)!=EOF);
    }
    for(i=0;i<count;++i) {
        const BIGNUM *active_control=(i%4>=2)?control:NULL;
        CHECK((params=generation_options(NULL,i%2?"PRIVATE":"PUBLIC")) && EVP_PKEY_CTX_set_params(ctx,params)>0);
        OSSL_PARAM_free(params);params=NULL;
        CHECK(EVP_PKEY_generate(ctx,&pair)>0 && pair);
        CHECK(EVP_PKEY_todata(pair,EVP_PKEY_KEYPAIR,&exported)>0);
        CHECK(OSSL_PARAM_get_BN(OSSL_PARAM_locate(exported,"ozmst-x"),&x)
            && OSSL_PARAM_get_BN(OSSL_PARAM_locate(exported,"ozmst-u"),&u)
            && OSSL_PARAM_get_BN(OSSL_PARAM_locate(exported,"ozmst-y"),&y)
            && OSSL_PARAM_get_BN(OSSL_PARAM_locate(exported,"ozmst-z"),&z));
        OSSL_PARAM_free(exported);exported=NULL;
        CHECK(BN_cmp(x,BN_value_one())>0 && BN_cmp(x,d[1])<0 && BN_cmp(u,d[1])<0);
        if(i%2) CHECK(BN_cmp(u,BN_value_one())>0);
        else CHECK(BN_is_one(u) && BN_cmp(z,d[3])==0);
        if(oldx) CHECK(BN_cmp(x,oldx)!=0);
        BN_clear_free(oldx);oldx=BN_dup(x);CHECK(oldx);
        CHECK((pub=import_key(d,NULL,NULL,y,z)) && (sigparams=options(table,active_control,"BE-MINIMAL"))
            && (sign=EVP_PKEY_CTX_new_from_pkey(NULL,pair,NULL)) && (verify=EVP_PKEY_CTX_new_from_pkey(NULL,pub,NULL)));
        CHECK(EVP_PKEY_sign_init_ex(sign,sigparams)>0 && EVP_PKEY_verify_init_ex(verify,sigparams)>0);
        CHECK(BN_set_word(m,(BN_ULONG)(i+1)) && BN_bn2binpad(m,digest,32)==32);
        len=sizeof(sig);CHECK(EVP_PKEY_sign(sign,sig,&len,digest,32)>0 && EVP_PKEY_verify(verify,sig,len,digest,32)==1);
        sig[len-1]^=1;CHECK(EVP_PKEY_verify(verify,sig,len,digest,32)==0);sig[len-1]^=1;
        if(generated_output) {
            int pb=BN_num_bytes(d[0]),qb=BN_num_bytes(d[1]);
            const BIGNUM *values[10];
            CHECK(expected_nonce(nonce,m,x,d[2],table));
            r=BN_bin2bn(sig,pb,NULL);sv=BN_bin2bn(sig+pb,qb,NULL);
            if(active_control) session=BN_bin2bn(sig+pb+qb,pb,NULL);
            CHECK(r && sv && (!active_control || session));
            values[0]=m;values[1]=x;values[2]=u;values[3]=nonce;values[4]=active_control;
            values[5]=y;values[6]=z;values[7]=r;values[8]=sv;values[9]=session;
            CHECK(fputc('V',generated_output)!=EOF);
            for(j=0;j<10;++j) {
                CHECK(fputc('|',generated_output)!=EOF);
                if(values[j]) CHECK(BN_print_fp(generated_output,values[j]));
                else CHECK(fputc('-',generated_output)!=EOF);
            }
            CHECK(fputc('\n',generated_output)!=EOF);
            BN_free(r);r=NULL;BN_free(sv);sv=NULL;BN_free(session);session=NULL;
        }
        if(i==0) {
            CHECK((templ=EVP_PKEY_CTX_new_from_pkey(NULL,pair,"provider=ozmstprov")) && EVP_PKEY_keygen_init(templ)>0);
            CHECK(EVP_PKEY_generate(templ,&another)<=0 && another==NULL); /* template mode not inferred */
            CHECK((params=generation_options(NULL,"PRIVATE")) && EVP_PKEY_CTX_set_params(templ,params)>0);
            OSSL_PARAM_free(params);params=NULL;
        }
        EVP_PKEY_CTX_free(sign);sign=NULL;EVP_PKEY_CTX_free(verify);verify=NULL;
        OSSL_PARAM_free(sigparams);sigparams=NULL;
        EVP_PKEY_free(pair);pair=NULL;EVP_PKEY_free(pub);pub=NULL;
        BN_clear_free(x);x=NULL;BN_clear_free(u);u=NULL;BN_free(y);y=NULL;BN_free(z);z=NULL;
    }
    /* The template context owns only the domain; its source key was freed. */
    CHECK(EVP_PKEY_generate(templ,&another)>0 && another && EVP_PKEY_todata(another,EVP_PKEY_KEYPAIR,&exported)>0);
    CHECK(OSSL_PARAM_get_BN(OSSL_PARAM_locate(exported,"ozmst-u"),&u) && BN_cmp(u,BN_value_one())>0);
    BN_clear_free(u);u=NULL;OSSL_PARAM_free(exported);exported=NULL;
    /* Unknown/duplicate/private parameters and a composite domain update reject atomically. */
    CHECK((params=generation_options(NULL,"PUBLIC")) && EVP_PKEY_CTX_set_params(ctx,params)>0);
    OSSL_PARAM_free(params);params=NULL;
    {
        int wrong=1;
        unsigned char oversized[513];
        OSSL_PARAM too_large[]={OSSL_PARAM_BN("ozmst-p",oversized,sizeof(oversized)),OSSL_PARAM_END};
        OSSL_PARAM bad[]={OSSL_PARAM_int("unknown",&wrong),OSSL_PARAM_END};
        OSSL_PARAM duplicate[]={OSSL_PARAM_utf8_string("ozmst-generator-mode","PRIVATE",sizeof("PRIVATE")),
            OSSL_PARAM_utf8_string("ozmst-generator-mode","PUBLIC",sizeof("PUBLIC")),OSSL_PARAM_END};
        OSSL_PARAM secret[]={OSSL_PARAM_BN("ozmst-x",digest,32),OSSL_PARAM_END};
        CHECK(BN_bn2nativepad(d[0],oversized,sizeof(oversized))==(int)sizeof(oversized));
        CHECK(EVP_PKEY_CTX_set_params(ctx,too_large)<=0);
        CHECK(EVP_PKEY_CTX_set_params(ctx,bad)<=0 && EVP_PKEY_CTX_set_params(ctx,duplicate)<=0
            && EVP_PKEY_CTX_set_params(ctx,secret)<=0);
    }
    CHECK(BN_add_word(badp,1) && (bld=OSSL_PARAM_BLD_new())
        && OSSL_PARAM_BLD_push_BN(bld,"ozmst-p",badp)
        && OSSL_PARAM_BLD_push_utf8_string(bld,"ozmst-generator-mode","PRIVATE",0)
        && (invalid=OSSL_PARAM_BLD_to_param(bld)) && EVP_PKEY_CTX_set_params(ctx,invalid)<=0);
    CHECK((params=generation_options(NULL,"INVALID")) && EVP_PKEY_CTX_set_params(ctx,params)<=0);
    OSSL_PARAM_free(params);params=NULL;
    CHECK(EVP_PKEY_generate(ctx,&pair)>0 && EVP_PKEY_todata(pair,EVP_PKEY_KEYPAIR,&exported)>0);
    CHECK(OSSL_PARAM_get_BN(OSSL_PARAM_locate(exported,"ozmst-u"),&u) && BN_is_one(u));
    BN_clear_free(u);u=NULL;OSSL_PARAM_free(exported);exported=NULL;EVP_PKEY_free(pair);pair=NULL;
    /* Cancellation before RNG and after deriving a staged pair must publish no key. */
    EVP_PKEY_CTX_set_app_data(ctx,state);EVP_PKEY_CTX_set_cb(ctx,cancel_generation);
    for(i=1;i<=2;++i) { state[0]=0;state[1]=i;CHECK(EVP_PKEY_generate(ctx,&pair)<=0 && pair==NULL && state[0]==i); }
    EVP_PKEY_CTX_set_cb(ctx,NULL);
    CHECK(EVP_PKEY_generate(ctx,&pair)>0);EVP_PKEY_free(pair);pair=NULL;
    /* An unavailable private DRBG in a separate context cannot fall back globally. */
    CHECK((isolated=OSSL_LIB_CTX_new()) && (def=OSSL_PROVIDER_load(isolated,"default"))
        && (provider=OSSL_PROVIDER_load(isolated,"ozmstprov"))
        && (isolated_gen=EVP_PKEY_CTX_new_from_name(isolated,ALG,"provider=ozmstprov"))
        && EVP_PKEY_keygen_init(isolated_gen)>0 && (params=generation_options(d,"PRIVATE"))
        && EVP_PKEY_CTX_set_params(isolated_gen,params)>0);
    OSSL_PARAM_free(params);params=NULL;
    CHECK(EVP_set_default_properties(isolated,"provider=unavailable")>0);
    CHECK(EVP_PKEY_generate(isolated_gen,&isolated_pair)<=0 && isolated_pair==NULL);
    CHECK(EVP_set_default_properties(isolated,NULL)>0 && EVP_PKEY_generate(isolated_gen,&isolated_pair)>0);
    ok=1;
done:
    if(!ok) ERR_print_errors_fp(stderr);
    EVP_PKEY_free(pair);EVP_PKEY_free(pub);EVP_PKEY_free(another);EVP_PKEY_free(isolated_pair);
    EVP_PKEY_CTX_free(ctx);EVP_PKEY_CTX_free(sign);EVP_PKEY_CTX_free(verify);EVP_PKEY_CTX_free(templ);EVP_PKEY_CTX_free(isolated_gen);
    OSSL_PROVIDER_unload(provider);OSSL_PROVIDER_unload(def);OSSL_LIB_CTX_free(isolated);
    OSSL_PARAM_free(params);OSSL_PARAM_free(exported);OSSL_PARAM_free(sigparams);OSSL_PARAM_free(invalid);OSSL_PARAM_BLD_free(bld);
    BN_clear_free(x);BN_clear_free(u);BN_free(y);BN_free(z);BN_free(control);BN_free(m);BN_clear_free(nonce);
    BN_free(r);BN_free(sv);BN_free(session);BN_free(badp);BN_clear_free(oldx);OPENSSL_cleanse(digest,sizeof(digest));
    OPENSSL_cleanse(sig,sizeof(sig));return ok;
}
static int parameter_generation(unsigned char table[128])
{
    EVP_PKEY_CTX *ctx=NULL,*keygen=NULL,*check=NULL,*sign=NULL,*verify=NULL,*isolated_gen=NULL;
    EVP_PKEY *parameters=NULL,*second=NULL,*pair=NULL,*pub=NULL,*isolated_parameters=NULL;
    EVP_MD_CTX *message=NULL,*verify_message=NULL;
    OSSL_LIB_CTX *isolated=NULL;OSSL_PROVIDER *def=NULL,*provider=NULL;
    BN_CTX *bnctx=BN_CTX_secure_new();
    OSSL_PARAM *exported=NULL,*mode=NULL,*signature_options=NULL;
    BIGNUM *d[4]={NULL,NULL,NULL,NULL},*y=NULL,*z=NULL,*u=NULL;
    unsigned char digest[32],sig[1024];size_t len;int i,ok=0,state[2]={0,1};
    int pbits=1024,qbits=256,badbits=1023,otherbits=1025;
    unsigned int candidates=65536,per_order=2048,draws=1048576,one=1,zero=0;
    char policy[]="SOFTWARE-HYBRID-HARDWARE";
    OSSL_PARAM configuration[]={OSSL_PARAM_int("ozmst-p-bits",&pbits),OSSL_PARAM_int("ozmst-q-bits",&qbits),
        OSSL_PARAM_utf8_string("ozmst-module-policy",policy,sizeof(policy)),
        OSSL_PARAM_uint("ozmst-max-candidates",&candidates),OSSL_PARAM_uint("ozmst-max-modulus-candidates",&per_order),
        OSSL_PARAM_uint("ozmst-max-random-draws",&draws),OSSL_PARAM_END};
    OSSL_PARAM partial[]={OSSL_PARAM_int("ozmst-p-bits",&pbits),OSSL_PARAM_END};
    OSSL_PARAM bad[]={OSSL_PARAM_int("ozmst-p-bits",&badbits),OSSL_PARAM_END};
    OSSL_PARAM duplicate[]={OSSL_PARAM_int("ozmst-p-bits",&otherbits),OSSL_PARAM_int("ozmst-p-bits",&pbits),OSSL_PARAM_END};
    OSSL_PARAM invalid_limit[]={OSSL_PARAM_uint("ozmst-max-candidates",&zero),OSSL_PARAM_END};
    OSSL_PARAM limited[]={OSSL_PARAM_uint("ozmst-max-candidates",&one),OSSL_PARAM_END};
    OSSL_PARAM wrong_policy[]={OSSL_PARAM_utf8_string("ozmst-module-policy","UNKNOWN",sizeof("UNKNOWN")),OSSL_PARAM_END};
    OSSL_PARAM wrong_type[]={OSSL_PARAM_utf8_string("ozmst-q-bits","256",sizeof("256")),OSSL_PARAM_END};
    OSSL_PARAM unknown[]={OSSL_PARAM_uint("unknown",&one),OSSL_PARAM_END};
    OSSL_PARAM private_value[]={OSSL_PARAM_BN("ozmst-x",digest,32),OSSL_PARAM_END};
    OSSL_PARAM special[]={OSSL_PARAM_utf8_string("ozmst-module-policy","SPECIAL-HARDWARE",sizeof("SPECIAL-HARDWARE")),OSSL_PARAM_END};
    CHECK(bnctx && (ctx=EVP_PKEY_CTX_new_from_name(NULL,ALG,"provider=ozmstprov")) && EVP_PKEY_paramgen_init(ctx)>0);
    CHECK(EVP_PKEY_generate(ctx,&parameters)<=0 && parameters==NULL);
    CHECK(EVP_PKEY_CTX_set_params(ctx,partial)>0 && EVP_PKEY_generate(ctx,&parameters)<=0 && parameters==NULL);
    CHECK(OSSL_PARAM_locate_const(EVP_PKEY_CTX_settable_params(ctx),"ozmst-module-policy")!=NULL);
    CHECK(EVP_PKEY_CTX_set_params(ctx,configuration)>0);
    CHECK(EVP_PKEY_CTX_set_params(ctx,bad)<=0 && EVP_PKEY_CTX_set_params(ctx,duplicate)<=0
        && EVP_PKEY_CTX_set_params(ctx,invalid_limit)<=0 && EVP_PKEY_CTX_set_params(ctx,wrong_policy)<=0
        && EVP_PKEY_CTX_set_params(ctx,wrong_type)<=0 && EVP_PKEY_CTX_set_params(ctx,unknown)<=0
        && EVP_PKEY_CTX_set_params(ctx,private_value)<=0);
    CHECK(EVP_PKEY_CTX_set_params(ctx,limited)>0 && EVP_PKEY_generate(ctx,&parameters)<=0 && parameters==NULL);
    CHECK(!ERR_FATAL_ERROR(ERR_peek_last_error()));
    CHECK(EVP_PKEY_CTX_set_params(ctx,configuration)>0);
    EVP_PKEY_CTX_set_app_data(ctx,state);EVP_PKEY_CTX_set_cb(ctx,cancel_generation);
    CHECK(EVP_PKEY_generate(ctx,&parameters)<=0 && parameters==NULL && state[0]==1);
    EVP_PKEY_CTX_set_cb(ctx,NULL);
    CHECK(EVP_PKEY_generate(ctx,&parameters)>0 && EVP_PKEY_get_bits(parameters)==1024 && EVP_PKEY_get_security_bits(parameters)==0);
    CHECK((check=EVP_PKEY_CTX_new_from_pkey(NULL,parameters,NULL)) && EVP_PKEY_param_check(check)>0);
    CHECK(EVP_PKEY_todata(parameters,EVP_PKEY_KEY_PARAMETERS,&exported)>0);
    for(i=0;i<4;++i) CHECK(OSSL_PARAM_get_BN(OSSL_PARAM_locate(exported,names[i]),&d[i]));
    CHECK(OSSL_PARAM_locate(exported,"ozmst-x")==NULL && OSSL_PARAM_locate(exported,"ozmst-y")==NULL
        && BN_check_prime(d[0],bnctx,NULL)==1 && BN_check_prime(d[1],bnctx,NULL)==1 && BN_num_bits(d[1])==256);
    OSSL_PARAM_free(exported);exported=NULL;
    CHECK((keygen=EVP_PKEY_CTX_new_from_pkey(NULL,parameters,"provider=ozmstprov")) && EVP_PKEY_keygen_init(keygen)>0);
    EVP_PKEY_CTX_free(check);check=NULL;EVP_PKEY_free(parameters);parameters=NULL;
    memset(digest,1,sizeof(digest));
    for(i=0;i<2;++i) {
        CHECK((mode=generation_options(NULL,i?"PRIVATE":"PUBLIC")) && EVP_PKEY_CTX_set_params(keygen,mode)>0
            && EVP_PKEY_generate(keygen,&pair)>0 && EVP_PKEY_todata(pair,EVP_PKEY_KEYPAIR,&exported)>0);
        CHECK(OSSL_PARAM_get_BN(OSSL_PARAM_locate(exported,"ozmst-y"),&y)
            && OSSL_PARAM_get_BN(OSSL_PARAM_locate(exported,"ozmst-z"),&z)
            && OSSL_PARAM_get_BN(OSSL_PARAM_locate(exported,"ozmst-u"),&u));
        CHECK(i?BN_cmp(u,BN_value_one())>0:(BN_is_one(u) && BN_cmp(z,d[3])==0));
        CHECK((pub=import_key(d,NULL,NULL,y,z)) && (signature_options=options(table,NULL,"BE-MINIMAL"))
            && (sign=EVP_PKEY_CTX_new_from_pkey(NULL,pair,NULL)) && (verify=EVP_PKEY_CTX_new_from_pkey(NULL,pub,NULL))
            && EVP_PKEY_sign_init_ex(sign,signature_options)>0 && EVP_PKEY_verify_init_ex(verify,signature_options)>0);
        len=sizeof(sig);CHECK(EVP_PKEY_sign(sign,sig,&len,digest,sizeof(digest))>0 && EVP_PKEY_verify(verify,sig,len,digest,sizeof(digest))==1);
        sig[len-1]^=1;CHECK(EVP_PKEY_verify(verify,sig,len,digest,sizeof(digest))==0);
        CHECK((message=EVP_MD_CTX_new()) && (verify_message=EVP_MD_CTX_new())
            && EVP_DigestSignInit_ex(message,NULL,MD,NULL,"provider=ozmstprov",pair,signature_options)>0
            && EVP_DigestSignUpdate(message,"fresh domain",12)>0);
        len=sizeof(sig);CHECK(EVP_DigestSignFinal(message,sig,&len)>0
            && EVP_DigestVerifyInit_ex(verify_message,NULL,MD,NULL,"provider=ozmstprov",pub,signature_options)>0
            && EVP_DigestVerifyUpdate(verify_message,"fresh domain",12)>0 && EVP_DigestVerifyFinal(verify_message,sig,len)==1);
        EVP_PKEY_CTX_free(sign);sign=NULL;EVP_PKEY_CTX_free(verify);verify=NULL;EVP_PKEY_free(pair);pair=NULL;EVP_PKEY_free(pub);pub=NULL;
        EVP_MD_CTX_free(message);message=NULL;EVP_MD_CTX_free(verify_message);verify_message=NULL;
        OSSL_PARAM_free(exported);exported=NULL;OSSL_PARAM_free(mode);mode=NULL;OSSL_PARAM_free(signature_options);signature_options=NULL;
        BN_free(y);y=NULL;BN_free(z);z=NULL;BN_clear_free(u);u=NULL;
    }
    /* Numeric SPECIAL-HARDWARE policy selects bounds, not a hardware hash profile. */
    CHECK(EVP_PKEY_CTX_set_params(ctx,special)>0 && EVP_PKEY_generate(ctx,&second)>0 && EVP_PKEY_get_bits(second)==1024);
    CHECK(EVP_PKEY_todata(second,EVP_PKEY_KEY_PARAMETERS,&exported)>0
        && OSSL_PARAM_get_BN(OSSL_PARAM_locate(exported,"ozmst-q"),&u) && BN_cmp(u,d[1])!=0);
    CHECK((isolated=OSSL_LIB_CTX_new()) && (def=OSSL_PROVIDER_load(isolated,"default"))
        && (provider=OSSL_PROVIDER_load(isolated,"ozmstprov"))
        && (isolated_gen=EVP_PKEY_CTX_new_from_name(isolated,ALG,"provider=ozmstprov"))
        && EVP_PKEY_paramgen_init(isolated_gen)>0 && EVP_PKEY_CTX_set_params(isolated_gen,configuration)>0);
    CHECK(EVP_set_default_properties(isolated,"provider=unavailable")>0
        && EVP_PKEY_generate(isolated_gen,&isolated_parameters)<=0 && isolated_parameters==NULL);
    CHECK(EVP_set_default_properties(isolated,NULL)>0 && EVP_PKEY_generate(isolated_gen,&isolated_parameters)>0);ok=1;
done:
    if(!ok) ERR_print_errors_fp(stderr);
    EVP_PKEY_CTX_free(ctx);EVP_PKEY_CTX_free(keygen);EVP_PKEY_CTX_free(check);EVP_PKEY_CTX_free(sign);EVP_PKEY_CTX_free(verify);EVP_PKEY_CTX_free(isolated_gen);
    EVP_PKEY_free(parameters);EVP_PKEY_free(second);EVP_PKEY_free(pair);EVP_PKEY_free(pub);EVP_PKEY_free(isolated_parameters);
    EVP_MD_CTX_free(message);EVP_MD_CTX_free(verify_message);
    OSSL_PROVIDER_unload(provider);OSSL_PROVIDER_unload(def);OSSL_LIB_CTX_free(isolated);
    OSSL_PARAM_free(exported);OSSL_PARAM_free(mode);OSSL_PARAM_free(signature_options);BN_CTX_free(bnctx);
    for(i=0;i<4;++i) BN_clear_free(d[i]);
    BN_free(y);BN_free(z);BN_clear_free(u);OPENSSL_cleanse(digest,sizeof(digest));OPENSSL_cleanse(sig,sizeof(sig));return ok;
}
static int corpus(const char *path)
{
    FILE *file=fopen(path,"rb");
    char line[16384],*fields[11],*cursor,*end;
    BIGNUM *d[4]={NULL},*v[11]={NULL};
    unsigned char table[128];
    const gost_subst_block *test=&GostR3411_94_TestParamSet;
    const unsigned char *rows[]={test->k1,test->k2,test->k3,test->k4,test->k5,test->k6,test->k7,test->k8};
    int i,n,count=0,ok=0;
    CHECK(file);
    for(i=0;i<8;++i) memcpy(table+16*i,rows[i],16);
    while(fgets(line,sizeof(line),file)) {
        CHECK(strchr(line,'\n'));line[strcspn(line,"\r\n")]=0;
        if(line[0]=='#') continue;
        cursor=line;n=0;
        while(cursor) { CHECK(n<11);fields[n++]=cursor;end=strchr(cursor,'|');if(end) {*end=0;cursor=end+1;} else cursor=NULL; }
        if(n==5 && strcmp(fields[0],"D")==0 && d[0]==NULL) {
            for(i=0;i<4;++i) { CHECK(fields[i+1][0] && strspn(fields[i+1],"0123456789abcdefABCDEF")==strlen(fields[i+1]));
                CHECK(BN_hex2bn(&d[i],fields[i+1])==(int)strlen(fields[i+1])); }
            continue;
        }
        CHECK(n==11 && strcmp(fields[0],"V")==0 && d[0]);
        for(i=1;i<11;++i) {
            if(strcmp(fields[i],"-")==0) { CHECK(i==5 || i==10);continue; }
            CHECK(fields[i][0] && strspn(fields[i],"0123456789abcdefABCDEF")==strlen(fields[i]));
            CHECK(BN_hex2bn(&v[i],fields[i])==(int)strlen(fields[i]));
        }
        CHECK((v[5]==NULL)==(v[10]==NULL));
        CHECK(run_case(d,v,table,count==0));
        for(i=0;i<8;++i) memcpy(table+16*i,rows[i],16);
        for(i=1;i<11;++i) { BN_clear_free(v[i]);v[i]=NULL; }
        ++count;
    }
    CHECK(!ferror(file) && count==40 && generation(d,table) && parameter_generation(table));ok=1;
done:
    if(file) fclose(file);
    for(i=0;i<4;++i) BN_clear_free(d[i]);
    for(i=0;i<11;++i) BN_clear_free(v[i]);
    return ok;
}
int main(int argc,char **argv)
{
    OSSL_PROVIDER *def=OSSL_PROVIDER_load(NULL,"default"),*provider=OSSL_PROVIDER_load(NULL,"ozmstprov");
    int ok,dump=argc==4 && strcmp(argv[2],"--keygen-output")==0;
    if(dump) generated_output=fopen(argv[3],"wb");
    require_be_oracle=argc==3 && strcmp(argv[2],"--be-oracle")==0;
    ok=def && provider && ((argc<=3 && (argc!=3 || require_be_oracle)) || (dump && generated_output))
        && corpus(argc>=2?argv[1]:OZMST286_CORPUS);
    if(generated_output && fclose(generated_output)!=0) ok=0;
    OSSL_PROVIDER_unload(provider);OSSL_PROVIDER_unload(def);
    if(ok) puts("40 algorithm 1 EVP raw/message, key and lifecycle cases passed");
    return ok?0:1;
}
