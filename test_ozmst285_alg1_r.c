/* Mandatory independent dual-R corpus, core and optional EVP validation. */
#include "ozmst285_alg1.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/params.h>
#define CHECK(c) do { ++checks; if(!(c)){fprintf(stderr,"R-source failure at line %d: %s\n",__LINE__,#c);goto done;} } while(0)
static int decode(const char *text,unsigned char *out,size_t capacity,size_t *length)
{
    size_t n=strlen(text),i;const char *hex="0123456789abcdef",*a,*b;
    if(n%2 || n/2>capacity)return 0;
    for(i=0;i<n;i+=2){a=strchr(hex,tolower((unsigned char)text[i]));b=strchr(hex,tolower((unsigned char)text[i+1]));if(!a || !b)return 0;out[i/2]=(unsigned char)(((a-hex)<<4)|(b-hex));}
    *length=n/2;return 1;
}
int main(int argc,char **argv)
{
    FILE *file=NULL;char line[4096],*f[5],*p,*separator,reported[32];
    unsigned char key[32],table[256],message[1024],expected[32],out[32],before[32];
    size_t n,length=0,prefix,offset,written;unsigned int checks=0,count=0,i,size;
    enum ozmst285_alg1_r_source source=OZMST285_ALG1_ANNEX_FIRST_R;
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
        OSSL_PARAM params[4],query[2];
        if(line[0]=='#')continue;
        CHECK(strchr(line,'\n')!=NULL);line[strcspn(line,"\r\n")]=0;p=line;
        for(i=0;i<4;++i){f[i]=p;separator=strchr(p,'|');CHECK(separator);*separator=0;p=separator+1;}f[4]=p;CHECK(!strchr(p,'|'));
        if(strcmp(f[0],"ANNEX-FIRST")==0)source=OZMST285_ALG1_ANNEX_FIRST_R;
        else {CHECK(strcmp(f[0],"CLAUSE-SECOND")==0);source=OZMST285_ALG1_CLAUSE_SECOND_R;}
        CHECK(decode(f[1],key,32,&n) && n==32);CHECK(decode(f[2],table,256,&n) && n==256);
        CHECK(decode(f[3],message,sizeof(message),&length));CHECK(decode(f[4],expected,32,&n) && n==32);
        CHECK(ozmst285_alg1_256_ex(message,length,key,table,source,out));CHECK(memcmp(out,expected,32)==0);
        if(source==OZMST285_ALG1_ANNEX_FIRST_R){CHECK(ozmst285_alg1_256(message,length,key,table,out));CHECK(memcmp(out,expected,32)==0);}
        CHECK(ozmst285_alg1_init_ex(&ctx,key,table,source));CHECK(ctx.r==key[source==OZMST285_ALG1_ANNEX_FIRST_R?0:1] && ctx.r_source==source);
        CHECK(ozmst285_alg1_init_ex(&ctx,ctx.key,ctx.compression,source));
        prefix=length<17?length:17;CHECK(ozmst285_alg1_update(&ctx,message,prefix));copy=ctx;
        CHECK(ozmst285_alg1_update(&ctx,message+prefix,length-prefix));CHECK(ozmst285_alg1_final(&ctx,out));CHECK(memcmp(out,expected,32)==0);
        CHECK(!ozmst285_alg1_update(&ctx,message,0));
        for(offset=prefix;offset<length;++offset)CHECK(ozmst285_alg1_update(&copy,message+offset,1));
        CHECK(ozmst285_alg1_final(&copy,out));CHECK(memcmp(out,expected,32)==0);
        if(md){
            params[0]=OSSL_PARAM_construct_octet_string("ozmst-hash-key",key,32);
            params[1]=OSSL_PARAM_construct_octet_string("ozmst-compression",table,256);
            params[2]=OSSL_PARAM_construct_utf8_string("ozmst-r-source",f[0],0);params[3]=OSSL_PARAM_construct_end();
            CHECK(EVP_DigestInit_ex2(evp,md,params));
            query[0]=OSSL_PARAM_construct_utf8_string("ozmst-r-source",reported,sizeof(reported));query[1]=OSSL_PARAM_construct_end();
            CHECK(EVP_MD_CTX_get_params(evp,query));CHECK(strcmp(reported,f[0])==0);
            CHECK(EVP_DigestUpdate(evp,message,prefix));CHECK(EVP_MD_CTX_copy_ex(clone,evp));
            CHECK(EVP_DigestUpdate(evp,message+prefix,length-prefix));CHECK(EVP_DigestFinal_ex(evp,out,&size));CHECK(size==32 && memcmp(out,expected,32)==0);
            CHECK(EVP_DigestUpdate(clone,message+prefix,length-prefix));CHECK(EVP_DigestFinal_ex(clone,out,&size));CHECK(size==32 && memcmp(out,expected,32)==0);
        }
        ++count;
    }
    CHECK(!ferror(file) && count==80);
    for(i=0;i<6;++i){
        static const unsigned char invalid[]={0,8,9,121,122,255};key[1]=invalid[i];
        CHECK(ozmst285_alg1_init(&ctx,key,table));
        CHECK(!ozmst285_alg1_init_ex(&ctx,key,table,OZMST285_ALG1_CLAUSE_SECOND_R));
        for(n=0;n<sizeof(ctx);++n)CHECK(((unsigned char *)&ctx)[n]==0);
    }
    key[1]=10;key[0]|=1;CHECK(ozmst285_alg1_init_ex(&ctx,key,table,OZMST285_ALG1_CLAUSE_SECOND_R));
    CHECK(!ozmst285_alg1_init(&ctx,key,table));key[1]=120;
    CHECK(ozmst285_alg1_init_ex(&ctx,key,table,OZMST285_ALG1_CLAUSE_SECOND_R));
    CHECK(!ozmst285_alg1_init_ex(&ctx,key,table,(enum ozmst285_alg1_r_source)0));
    if(md){
        OSSL_PARAM params[4],bad[2],query[2];
        params[0]=OSSL_PARAM_construct_octet_string("ozmst-hash-key",key,32);params[1]=OSSL_PARAM_construct_octet_string("ozmst-compression",table,256);
        params[2]=OSSL_PARAM_construct_utf8_string("ozmst-r-source","CLAUSE-SECOND",0);params[3]=OSSL_PARAM_construct_end();
        CHECK(EVP_DigestInit_ex2(evp,md,params));CHECK(EVP_DigestUpdate(evp,message,length));CHECK(EVP_DigestFinal_ex(evp,before,&size));
        bad[0]=OSSL_PARAM_construct_utf8_string("ozmst-r-source","UNKNOWN",0);bad[1]=OSSL_PARAM_construct_end();
        CHECK(!EVP_DigestInit_ex2(evp,md,bad));CHECK(!EVP_DigestUpdate(evp,message,1));
        query[0]=OSSL_PARAM_construct_utf8_string("ozmst-r-source",reported,sizeof(reported));query[1]=OSSL_PARAM_construct_end();
        CHECK(EVP_MD_CTX_get_params(evp,query) && strcmp(reported,"CLAUSE-SECOND")==0);
        CHECK(EVP_DigestInit_ex2(evp,md,NULL));CHECK(EVP_DigestUpdate(evp,message,length));CHECK(EVP_DigestFinal_ex(evp,out,&size));CHECK(memcmp(before,out,32)==0);
        written=1;bad[0]=OSSL_PARAM_construct_size_t("ozmst-r-source",&written);
        CHECK(!EVP_DigestInit_ex2(evp,md,bad));
    }
    ok=1;printf("%u checks / 80 dual-R records%s passed\n",checks,md?" including EVP":"");
done:
    if(file)fclose(file);
    EVP_MD_CTX_free(evp);EVP_MD_CTX_free(clone);EVP_MD_free(md);OSSL_PROVIDER_unload(provider);OSSL_LIB_CTX_free(libctx);
    return ok?0:1;
}
