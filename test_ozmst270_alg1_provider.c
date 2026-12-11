/* EVP lifecycle tests plus Annex A known answer and derived core comparisons. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include "ozmst270_alg1.h"
static unsigned int checks=0;
#define CHECK(c) do { ++checks; if (!(c)) { fprintf(stderr,"Failure at line %d\n",__LINE__); return 0; } } while (0)
static void decode(const char *hex, unsigned char *out, size_t len)
{ size_t i; unsigned int v; for (i=0;i<len;++i) { sscanf(hex+2*i,"%2x",&v);out[i]=(unsigned char)v; } }
static int process(EVP_CIPHER_CTX *ctx, EVP_CIPHER *cipher, const unsigned char key[64], const unsigned char *iv,
                   const unsigned char *input, size_t len, int encrypt, size_t split, unsigned char *out)
{
    size_t offset=0; int n=0, total=0;
    CHECK(EVP_CipherInit_ex2(ctx,cipher,key,iv,encrypt,NULL)==1);
    CHECK(EVP_CIPHER_CTX_set_padding(ctx,0)==1);
    while (offset<len) {
        size_t take=len-offset; if (take>split) take=split;
        CHECK(EVP_CipherUpdate(ctx,out+total,&n,input+offset,(int)take)==1);
        total+=n;offset+=take;
    }
    CHECK(EVP_CipherFinal_ex(ctx,out+total,&n)==1);total+=n;CHECK((size_t)total==len);return 1;
}
static int matrix(OSSL_LIB_CTX *lib)
{
    const char *names[]={"OZMST270-ALG1-ANNEX-A-ECB","OZMST270-ALG1-ANNEX-A-CBC",
                         "OZMST270-ALG1-CLAUSE-ECB","OZMST270-ALG1-CLAUSE-CBC"};
    const size_t sizes[]={0,32,64,96,128,1024};
    unsigned char key[64],iv[32],plain[1024],expected[1056],actual[1056],recovered[1056];
    unsigned int mode,seed,i,j; size_t offset;
    for (mode=0;mode<4;++mode) {
        EVP_CIPHER *cipher=EVP_CIPHER_fetch(lib,names[mode],"provider=ozmstprov");
        EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new();
        CHECK(cipher!=NULL && ctx!=NULL);CHECK(EVP_CIPHER_get_block_size(cipher)==32);
        CHECK(EVP_CIPHER_get_key_length(cipher)==64);CHECK(EVP_CIPHER_get_iv_length(cipher)==(mode%2 ? 32 : 0));
        for (seed=0;seed<8;++seed) {
            OZMST270_ALG1_CTX core;
            for(i=0;i<64;++i) key[i]=(unsigned char)(i*19u+seed*7u+128u);
            key[0]|=128;key[32]|=128;key[40]|=128;
            for(i=0;i<32;++i) iv[i]=(unsigned char)(i*13u+seed);
            for(i=0;i<1024;++i) plain[i]=(unsigned char)(i*37u+seed);
            CHECK(ozmst270_alg1_init(&core,key,32,key+32,32,mode<2 ? OZMST270_ALG1_ANNEX_A_LEFT83 : OZMST270_ALG1_CLAUSE_RIGHT83));
            for(j=0;j<6;++j) {
                size_t len=sizes[j];
                if (mode%2) CHECK(ozmst270_alg1_cbc(&core,plain,expected,len,iv,1));
                else for(offset=0;offset<len;offset+=32) CHECK(ozmst270_alg1_encrypt(&core,plain+offset,expected+offset));
                CHECK(process(ctx,cipher,key,mode%2 ? iv : NULL,plain,len,1,7,actual));CHECK(memcmp(actual,expected,len)==0);
                CHECK(process(ctx,cipher,key,mode%2 ? iv : NULL,actual,len,0,11,recovered));CHECK(memcmp(recovered,plain,len)==0);
            }
            ozmst270_alg1_clear(&core);
        }
        EVP_CIPHER_CTX_free(ctx);EVP_CIPHER_free(cipher);
    }
    return 1;
}
static int lifecycle(OSSL_LIB_CTX *lib)
{
    unsigned char key[64],iv[32],plain[96],expected[128],actual[128],local[128],copied[128],recovered[128],updated[32];
    EVP_CIPHER *cipher=EVP_CIPHER_fetch(lib,"OZMST270-ALG1-ANNEX-A-CBC","provider=ozmstprov");
    EVP_CIPHER *generic=EVP_CIPHER_fetch(lib,"OZMST270-ALG1-CBC","provider=ozmstprov");
    EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new(), *copy=EVP_CIPHER_CTX_new();
    int n,extra; unsigned int i;
    CHECK(cipher!=NULL && generic==NULL && ctx!=NULL && copy!=NULL);
    decode("37b60bba0ab160cfdc18f50cdee8e04530b3f8af1432fe511fbb2029112f2143",key,32);
    decode("47e7694669c546b6fe163a89b0d896d6238b231532c404349cb0c7aa813df96d",key+32,32);
    decode("2654bb5fa375d89854ea489f9aa88416fd4debbd9b3b40334829f9ee5234c37a",iv,32);
    memcpy(plain,"0123456789ABCDEF0123456789ABCDEF",32);
    for(i=32;i<96;++i) plain[i]=(unsigned char)i;
    CHECK(process(ctx,cipher,key,iv,plain,96,1,96,expected));
    decode("39e22ff63f771865de95d4c9f6b3fec76cd12d1c5fd0de1a2ebadbd5a3b2fab8",actual,32);
    CHECK(memcmp(expected,actual,32)==0);
    CHECK(EVP_CIPHER_CTX_get_updated_iv(ctx,updated,32)==1);CHECK(memcmp(updated,expected+64,32)==0);
    CHECK(EVP_EncryptUpdate(ctx,actual,&n,plain,32)==0);CHECK(EVP_EncryptFinal_ex(ctx,actual,&n)==0);
    CHECK(EVP_EncryptInit_ex2(ctx,NULL,NULL,NULL,NULL)==1);
    CHECK(EVP_EncryptUpdate(ctx,actual,&n,plain,31)==1 && n==0);
    CHECK(EVP_CIPHER_CTX_copy(copy,ctx)==1);
    CHECK(EVP_EncryptUpdate(ctx,actual,&n,plain+31,65)==1 && n==96);
    CHECK(EVP_EncryptFinal_ex(ctx,actual+n,&extra)==1 && extra==0);
    CHECK(EVP_EncryptUpdate(copy,copied,&n,plain+31,65)==1 && n==96);
    CHECK(EVP_EncryptFinal_ex(copy,copied+n,&extra)==1);CHECK(memcmp(actual,expected,96)==0 && memcmp(copied,expected,96)==0);
    /* Pending=31, then exact-in-place input=65: first output must not overwrite unread input. */
    CHECK(EVP_EncryptInit_ex2(ctx,NULL,NULL,NULL,NULL)==1);
    CHECK(EVP_EncryptUpdate(ctx,actual,&n,plain,31)==1 && n==0);
    memcpy(local,plain+31,65);CHECK(EVP_EncryptUpdate(ctx,local,&n,local,65)==1 && n==96);
    CHECK(EVP_EncryptFinal_ex(ctx,local+n,&extra)==1);CHECK(memcmp(local,expected,96)==0);
    CHECK(EVP_DecryptInit_ex2(ctx,NULL,NULL,NULL,NULL)==1);
    CHECK(EVP_DecryptUpdate(ctx,recovered,&n,expected,31)==1 && n==0);
    memcpy(local,expected+31,65);CHECK(EVP_DecryptUpdate(ctx,local,&n,local,65)==1 && n==96);
    CHECK(EVP_DecryptFinal_ex(ctx,local+n,&extra)==1);CHECK(memcmp(local,plain,96)==0);
    CHECK(EVP_EncryptInit_ex2(ctx,NULL,NULL,NULL,NULL)==1);CHECK(EVP_CIPHER_CTX_set_padding(ctx,1)==0);
    CHECK(EVP_EncryptUpdate(ctx,actual,&n,plain,31)==1);CHECK(EVP_EncryptFinal_ex(ctx,actual,&n)==0);
    CHECK(EVP_EncryptUpdate(ctx,actual,&n,plain,1)==0);
    /* Standard two-stage binding is supported; key and CBC IV must still be supplied. */
    CHECK(EVP_CIPHER_CTX_reset(ctx)==1);CHECK(EVP_EncryptInit_ex2(ctx,cipher,NULL,NULL,NULL)==1);
    CHECK(EVP_CIPHER_CTX_set_key_length(ctx,32)==0);CHECK(EVP_CIPHER_CTX_set_key_length(ctx,64)==1);
    CHECK(EVP_EncryptInit_ex2(ctx,NULL,key,NULL,NULL)==0);CHECK(EVP_EncryptUpdate(ctx,actual,&n,plain,32)==0);
    CHECK(EVP_EncryptInit_ex2(ctx,NULL,key,iv,NULL)==1);
    memset(key,0,64);CHECK(EVP_EncryptInit_ex2(ctx,NULL,key,iv,NULL)==0);
    CHECK(EVP_EncryptUpdate(ctx,actual,&n,plain,32)==0);
    EVP_CIPHER_CTX_free(copy);EVP_CIPHER_CTX_free(ctx);EVP_CIPHER_free(cipher);return 1;
}
static int raw_capacity(OSSL_PROVIDER *provider)
{
    const OSSL_ALGORITHM *algorithms, *a; const OSSL_DISPATCH *p; int cache;
    OSSL_FUNC_cipher_newctx_fn *create=NULL;OSSL_FUNC_cipher_freectx_fn *destroy=NULL;
    OSSL_FUNC_cipher_encrypt_init_fn *initialize=NULL; OSSL_FUNC_cipher_update_fn *update=NULL;
    OSSL_FUNC_cipher_final_fn *finish=NULL;
    unsigned char key[64],iv[32],in[32],out[64],expected[32];size_t n;void *ctx;
    OZMST270_ALG1_CTX core;
    algorithms=OSSL_PROVIDER_query_operation(provider,OSSL_OP_CIPHER,&cache);CHECK(algorithms!=NULL);
    for(a=algorithms;a->algorithm_names!=NULL;++a) if(strcmp(a->algorithm_names,"OZMST270-ALG1-ANNEX-A-CBC")==0) break;
    CHECK(a->algorithm_names!=NULL);
    for(p=a->implementation;p->function_id!=0;++p) switch(p->function_id) {
    case OSSL_FUNC_CIPHER_NEWCTX:create=OSSL_FUNC_cipher_newctx(p);break;
    case OSSL_FUNC_CIPHER_FREECTX:destroy=OSSL_FUNC_cipher_freectx(p);break;
    case OSSL_FUNC_CIPHER_ENCRYPT_INIT:initialize=OSSL_FUNC_cipher_encrypt_init(p);break;
    case OSSL_FUNC_CIPHER_UPDATE:update=OSSL_FUNC_cipher_update(p);break;
    case OSSL_FUNC_CIPHER_FINAL:finish=OSSL_FUNC_cipher_final(p);break;
    }
    CHECK(create!=NULL && destroy!=NULL && initialize!=NULL && update!=NULL && finish!=NULL);
    memset(key,0xe7,64);memset(iv,0x12,32);memset(in,0x34,32);memset(out,0xa5,64);
    CHECK(ozmst270_alg1_init(&core,key,32,key+32,32,OZMST270_ALG1_ANNEX_A_LEFT83));
    CHECK(ozmst270_alg1_cbc(&core,in,expected,32,iv,1));ozmst270_alg1_clear(&core);
    ctx=create(OSSL_PROVIDER_get0_provider_ctx(provider));CHECK(ctx!=NULL);CHECK(initialize(ctx,key,64,iv,32,NULL)==1);
    CHECK(update(ctx,out,&n,0,in,32)==0 && n==0 && out[0]==0xa5);
    CHECK(update(ctx,out,&n,64,in,31)==1 && n==0);
    CHECK(update(ctx,out,&n,64,in,SIZE_MAX)==0 && n==0);
    CHECK(update(ctx,out,&n,31,in+31,1)==0 && n==0 && out[0]==0xa5);
    CHECK(update(ctx,out,&n,32,in+31,1)==1 && n==32);CHECK(memcmp(out,expected,32)==0);
    CHECK(finish(ctx,out,&n,64)==1 && n==0);CHECK(finish(ctx,out,&n,64)==0 && n==0);
    CHECK(initialize(ctx,key,63,iv,32,NULL)==0);CHECK(update(ctx,out,&n,64,in,32)==0);
    destroy(ctx);OSSL_PROVIDER_unquery_operation(provider,OSSL_OP_CIPHER,algorithms);return 1;
}
int main(void)
{
    OSSL_LIB_CTX *lib=OSSL_LIB_CTX_new();OSSL_PROVIDER *provider;const char *directory=getenv("OPENSSL_MODULES");int ok;
    if(lib==NULL || directory==NULL || !OSSL_PROVIDER_set_default_search_path(lib,directory)) return 1;
    provider=OSSL_PROVIDER_load(lib,"ozmstprov");if(provider==NULL) return 1;
    ok=matrix(lib) && lifecycle(lib) && raw_capacity(provider);
    OSSL_PROVIDER_unload(provider);OSSL_LIB_CTX_free(lib);
    if(ok) printf("%u EVP checks passed (192 ECB/CBC cases, both directions)\n",checks);
    return ok ? 0 : 1;
}
