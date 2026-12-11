/* Mandatory independent dual-R corpus, core and optional EVP validation. */
#include "ozmst285_alg1_checked.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/params.h>
#define CHECK(c) do { ++checks; if(!(c)){fprintf(stderr,"Checked digest failure at line %d: %s\n",__LINE__,#c);goto done;} } while(0)
static int decode(const char *text,unsigned char *out,size_t capacity,size_t *length)
{
    size_t n=strlen(text),i;const char *hex="0123456789abcdef",*a,*b;
    if(n%2 || n/2>capacity)return 0;
    for(i=0;i<n;i+=2){a=strchr(hex,tolower((unsigned char)text[i]));b=strchr(hex,tolower((unsigned char)text[i+1]));if(!a || !b)return 0;out[i/2]=(unsigned char)(((a-hex)<<4)|(b-hex));}
    *length=n/2;return 1;
}
int main(int argc,char **argv)
{
    FILE *file=NULL;char line[4096],*f[5],*p,*separator,reported[32],policy[32];
    unsigned char key[32],table[256],message[1024],expected[32],out[32],before[32];
    size_t n,length=0,prefix,offset,written;unsigned int checks=0,count=0,i,size;
    enum ozmst285_alg1_r_source source=OZMST285_ALG1_CLAUSE_SECOND_R;
    OZMST285_ALG1_CTX ctx,copy;
    OSSL_LIB_CTX *libctx=NULL;OSSL_PROVIDER *provider=NULL;EVP_MD *md=NULL;
    EVP_MD_CTX *evp=NULL,*clone=NULL;
    int ok=0;
    memset(&ctx,0,sizeof(ctx));memset(&copy,0,sizeof(copy));
    CHECK(argc==2 || argc==3);file=fopen(argv[1],"rb");CHECK(file!=NULL);
    if(argc==3){
        libctx=OSSL_LIB_CTX_new();evp=EVP_MD_CTX_new();clone=EVP_MD_CTX_new();CHECK(libctx && evp && clone);
        CHECK(OSSL_PROVIDER_set_default_search_path(libctx,argv[2]));provider=OSSL_PROVIDER_load(libctx,"ozmstprov");CHECK(provider);
        md=EVP_MD_fetch(libctx,"OZMST285-ALG1-256-EXPLICIT",NULL);CHECK(md);
    }
    while(fgets(line,sizeof(line),file)){
        OSSL_PARAM params[5],query[3];
        if(line[0]=='#')continue;
        CHECK(strchr(line,'\n')!=NULL);line[strcspn(line,"\r\n")]=0;p=line;
        for(i=0;i<4;++i){f[i]=p;separator=strchr(p,'|');CHECK(separator);*separator=0;p=separator+1;}f[4]=p;CHECK(!strchr(p,'|'));
        CHECK(strcmp(f[0],"F")==0);
        CHECK(decode(f[1],key,32,&n) && n==32);CHECK(decode(f[2],table,256,&n) && n==256);
        CHECK(decode(f[3],message,sizeof(message),&length));CHECK(decode(f[4],expected,32,&n) && n==32);
        CHECK(ozmst285_alg1_256_checked(message,length,key,32,table,256,out));CHECK(memcmp(out,expected,32)==0);
        CHECK(ozmst285_alg1_init_checked(&ctx,key,32,table,256));CHECK(ctx.r==key[source==OZMST285_ALG1_ANNEX_FIRST_R?0:1] && ctx.r_source==source);
        CHECK(ozmst285_alg1_init_checked(&ctx,ctx.key,32,ctx.compression,256));
        prefix=length<17?length:17;CHECK(ozmst285_alg1_update(&ctx,message,prefix));copy=ctx;
        CHECK(ozmst285_alg1_update(&ctx,message+prefix,length-prefix));CHECK(ozmst285_alg1_final(&ctx,out));CHECK(memcmp(out,expected,32)==0);
        CHECK(!ozmst285_alg1_update(&ctx,message,0));
        for(offset=prefix;offset<length;++offset)CHECK(ozmst285_alg1_update(&copy,message+offset,1));
        CHECK(ozmst285_alg1_final(&copy,out));CHECK(memcmp(out,expected,32)==0);
        if(md){
            params[0]=OSSL_PARAM_construct_octet_string("ozmst-hash-key",key,32);
            params[1]=OSSL_PARAM_construct_octet_string("ozmst-compression",table,256);
            params[2]=OSSL_PARAM_construct_utf8_string("ozmst-r-source","CLAUSE-SECOND",0);
            params[3]=OSSL_PARAM_construct_utf8_string("ozmst-key-policy","FUNCTIONAL",0);params[4]=OSSL_PARAM_construct_end();
            CHECK(EVP_DigestInit_ex2(evp,md,params));
            query[0]=OSSL_PARAM_construct_utf8_string("ozmst-r-source",reported,sizeof(reported));query[1]=OSSL_PARAM_construct_utf8_string("ozmst-key-policy",policy,sizeof(policy));query[2]=OSSL_PARAM_construct_end();
            CHECK(EVP_MD_CTX_get_params(evp,query));CHECK(strcmp(reported,"CLAUSE-SECOND")==0 && strcmp(policy,"FUNCTIONAL")==0);
            CHECK(EVP_DigestUpdate(evp,message,prefix));CHECK(EVP_MD_CTX_copy_ex(clone,evp));
            CHECK(EVP_DigestUpdate(evp,message+prefix,length-prefix));CHECK(EVP_DigestFinal_ex(evp,out,&size));CHECK(size==32 && memcmp(out,expected,32)==0);
            CHECK(EVP_DigestUpdate(clone,message+prefix,length-prefix));CHECK(EVP_DigestFinal_ex(clone,out,&size));CHECK(size==32 && memcmp(out,expected,32)==0);
        }
        ++count;
    }
    CHECK(!ferror(file) && count==48);

    /* Internal context aliases were checked per record; one-shot output aliases. */
    memcpy(before,key,32);CHECK(ozmst285_alg1_256_checked(message,length,before,32,table,256,before));CHECK(memcmp(before,expected,32)==0);
    CHECK(!ozmst285_alg1_init_checked(NULL,key,32,table,256));
    memset(before,0xA5,32);CHECK(!ozmst285_alg1_256_checked(NULL,1,key,32,table,256,before));
    for(n=0;n<32;++n)CHECK(before[n]==0);
    CHECK(!ozmst285_alg1_256_checked(message,length,key,32,table,256,NULL));
    for(i=0;i<5;++i){
        CHECK(ozmst285_alg1_init_checked(&ctx,key,32,table,256));
        CHECK(!ozmst285_alg1_init_checked(&ctx,i==0?NULL:key,i==1?31:32,i==2?NULL:table,i==3?255:(i==4?0:256)));
        for(n=0;n<sizeof(ctx);++n)CHECK(((unsigned char *)&ctx)[n]==0);
    }
    if(md){
        OSSL_PARAM params[5],bad[2],query[3];
        params[0]=OSSL_PARAM_construct_octet_string("ozmst-hash-key",key,32);params[1]=OSSL_PARAM_construct_octet_string("ozmst-compression",table,256);
        params[2]=OSSL_PARAM_construct_utf8_string("ozmst-r-source","CLAUSE-SECOND",0);
        params[3]=OSSL_PARAM_construct_utf8_string("ozmst-key-policy","FUNCTIONAL",0);params[4]=OSSL_PARAM_construct_end();
        query[0]=OSSL_PARAM_construct_utf8_string("ozmst-r-source",reported,sizeof(reported));
        query[1]=OSSL_PARAM_construct_utf8_string("ozmst-key-policy",policy,sizeof(policy));query[2]=OSSL_PARAM_construct_end();
        CHECK(EVP_DigestInit_ex2(evp,md,params));CHECK(EVP_DigestUpdate(evp,message,length));CHECK(EVP_DigestFinal_ex(evp,before,&size));
        bad[0]=OSSL_PARAM_construct_utf8_string("ozmst-r-source","ANNEX-FIRST",0);bad[1]=OSSL_PARAM_construct_end();
        CHECK(!EVP_DigestInit_ex2(evp,md,bad));CHECK(!EVP_DigestUpdate(evp,message,1));
        CHECK(EVP_MD_CTX_get_params(evp,query));CHECK(strcmp(policy,"FUNCTIONAL")==0 && strcmp(reported,"CLAUSE-SECOND")==0);
        CHECK(EVP_DigestInit_ex2(evp,md,NULL));CHECK(EVP_DigestUpdate(evp,message,length));CHECK(EVP_DigestFinal_ex(evp,out,&size));CHECK(memcmp(before,out,32)==0);
        bad[0]=OSSL_PARAM_construct_utf8_string("ozmst-key-policy","UNKNOWN",0);CHECK(!EVP_DigestInit_ex2(evp,md,bad));CHECK(!EVP_DigestUpdate(evp,message,1));
        written=1;bad[0]=OSSL_PARAM_construct_size_t("ozmst-key-policy",&written);CHECK(!EVP_DigestInit_ex2(evp,md,bad));
        memset(key,0,32);key[1]=10;bad[0]=OSSL_PARAM_construct_octet_string("ozmst-hash-key",key,32);
        CHECK(!EVP_DigestInit_ex2(evp,md,bad));CHECK(EVP_MD_CTX_get_params(evp,query));CHECK(strcmp(policy,"FUNCTIONAL")==0);
        CHECK(EVP_DigestInit_ex2(evp,md,NULL));CHECK(!EVP_MD_CTX_set_params(evp,bad));
        params[3]=OSSL_PARAM_construct_utf8_string("ozmst-key-policy","EXPLICIT",0);CHECK(EVP_DigestInit_ex2(evp,md,params));
        CHECK(EVP_MD_CTX_get_params(evp,query));CHECK(strcmp(policy,"EXPLICIT")==0);
    }
    memset(key,0,32);key[1]=10;
    CHECK(ozmst285_alg1_init_ex(&ctx,key,table,OZMST285_ALG1_CLAUSE_SECOND_R));
    CHECK(!ozmst285_alg1_init_checked(&ctx,key,32,table,256));
    for(n=0;n<sizeof(ctx);++n)CHECK(((unsigned char *)&ctx)[n]==0);
    memset(out,0xA5,32);CHECK(!ozmst285_alg1_256_checked(message,length,key,32,table,256,out));for(n=0;n<32;++n)CHECK(out[n]==0);
    ok=1;printf("%u checks / 48 checked digest records%s passed\n",checks,md?" including EVP":"");
done:
    if(file)fclose(file);
    EVP_MD_CTX_free(evp);EVP_MD_CTX_free(clone);EVP_MD_free(md);OSSL_PROVIDER_unload(provider);OSSL_LIB_CTX_free(libctx);
    return ok?0:1;
}
