#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/rand.h>
#include "ozmst286_alg1_generate.h"
#include "ozmst286_alg1.h"
#define CHECK(c) do { if(!(c)) { fprintf(stderr,"Generation failure line %d: %s\n",__LINE__,#c);goto done; } } while(0)
typedef struct {
    OZMST286_ALG1_GENERATION_CONFIG config;
    BIGNUM *expected[6],*upper[1024],*value[1024];
    unsigned int count,position,calls,candidates,draws;
    int inject,injected;
} TRACE;
static void trace_free(TRACE *t)
{
    unsigned int i;for(i=0;i<6;++i) BN_clear_free(t->expected[i]);
    for(i=0;i<1024;++i) { BN_clear_free(t->upper[i]);BN_clear_free(t->value[i]); }
}
static int number(BIGNUM **out,const char *s)
{ return s[0] && strspn(s,"0123456789abcdefABCDEF")==strlen(s) && BN_hex2bn(out,s)==(int)strlen(s); }
static int decimal(const char *s,unsigned int *value)
{
    unsigned long n;char *end;
    if(!s[0] || strlen(s)>7 || strspn(s,"0123456789")!=strlen(s)) return 0;
    n=strtoul(s,&end,10);if(*end || n>4194304) return 0;*value=(unsigned int)n;return 1;
}
static int load(TRACE *t,const char *path)
{
    FILE *f=fopen(path,"rb");char line[16384],*field[7],*p,*end;unsigned int n,v;int i,ok=0,configured=0;
    CHECK(f);
    while(fgets(line,sizeof(line),f)) {
        CHECK(strchr(line,'\n'));line[strcspn(line,"\r\n")]=0;if(line[0]=='#') continue;
        p=line;n=0;while(p) { CHECK(n<7);field[n++]=p;end=strchr(p,'|');if(end) { *end=0;p=end+1; } else p=NULL; }
        if(n==6 && strcmp(field[0],"C")==0 && !configured && !t->expected[0]) {
            CHECK(decimal(field[1],&v));t->config.p_bits=(int)v;CHECK(decimal(field[2],&v));t->config.q_bits=(int)v;
            if(strcmp(field[3],"software-hybrid-hardware")==0) t->config.module_policy=OZMST286_ALG1_MODULE_SOFTWARE;
            else { CHECK(strcmp(field[3],"special-hardware")==0);t->config.module_policy=OZMST286_ALG1_MODULE_SPECIAL_HARDWARE; }
            CHECK(decimal(field[4],&t->candidates) && decimal(field[5],&t->draws));
            t->config.max_candidates=65536;t->config.max_modulus_candidates=2048;t->config.max_random_draws=1048576;
            CHECK(ozmst286_alg1_generation_config_valid(&t->config));configured=1;continue;
        }
        if(n==7 && strcmp(field[0],"D")==0 && configured && !t->expected[0]) {
            for(i=0;i<6;++i) { CHECK(number(&t->expected[i],field[i+1])); }
            continue;
        }
        CHECK(n==3 && strcmp(field[0],"E")==0 && t->expected[0] && t->count<1024);
        CHECK(number(&t->upper[t->count],field[1]) && number(&t->value[t->count],field[2])
            && !BN_is_zero(t->upper[t->count]) && BN_cmp(t->value[t->count],t->upper[t->count])<0);++t->count;
    }
    CHECK(!ferror(f) && configured && t->expected[0] && t->count==t->draws);ok=1;
done:
    if(f) fclose(f);
    return ok;
}
static int replay(unsigned char *bytes,size_t length,void *argument)
{
    TRACE *t=argument;BIGNUM *bound=NULL;const BIGNUM *value;int width,ok=0;
    ++t->calls;
    if(t->position>=t->count) goto done;
    bound=BN_dup(t->upper[t->position]);if(!bound || !BN_sub_word(bound,1)) goto done;
    width=(BN_num_bits(bound)+7)/8;if(width==0) width=1;if((size_t)width!=length) goto done;
    if(t->inject && !t->injected && t->position==2) { value=t->upper[t->position];t->injected=1; }
    else value=t->value[t->position++];
    ok=BN_bn2binpad(value,bytes,width)==width;
done:
    BN_clear_free(bound);return ok;
}
static int match(const TRACE *t,const OZMST286_ALG1_GENERATED *r,int extra)
{
    return r && BN_cmp(r->p,t->expected[0])==0 && BN_cmp(r->q,t->expected[1])==0
        && BN_cmp(r->parameter,t->expected[2])==0 && BN_cmp(r->generator,t->expected[3])==0
        && BN_cmp(r->h,t->expected[4])==0 && BN_cmp(r->cofactor,t->expected[5])==0
        && r->candidates==t->candidates && r->random_draws==t->draws+(unsigned int)extra
        && r->module_policy==t->config.module_policy;
}
static int cancel(unsigned int candidates,unsigned int draws,void *arg)
{ (void)candidates;(void)draws;(void)arg;return 0; }
static int cancel_final(unsigned int candidates,unsigned int draws,void *arg)
{ (void)candidates;return draws!=*(unsigned int *)arg; }
static int mutate_config(unsigned int candidates,unsigned int draws,void *argument)
{
    OZMST286_ALG1_GENERATION_CONFIG *config=argument;
    (void)candidates;(void)draws;config->p_bits=1;config->max_candidates=0;config->module_policy=0;return 1;
}
static int trace(const char *path)
{
    TRACE t;OZMST286_ALG1_GENERATION_CONFIG original;OZMST286_ALG1_GENERATED *r=NULL;OZMST286_ALG1_GENERATION_STATUS status;int ok=0;
    memset(&t,0,sizeof(t));CHECK(load(&t,path));
    r=ozmst286_alg1_generate(&t.config,replay,&t,NULL,NULL,&status);
    CHECK(status==OZMST286_ALG1_GEN_SUCCESS && match(&t,r,0) && t.position==t.count && t.calls==t.draws);
    ozmst286_alg1_generated_free(r);r=NULL;t.position=t.calls=0;original=t.config;
    r=ozmst286_alg1_generate(&t.config,replay,&t,mutate_config,&t.config,&status);t.config=original;
    CHECK(status==OZMST286_ALG1_GEN_SUCCESS && match(&t,r,0));
    ozmst286_alg1_generated_free(r);r=NULL;t.position=t.calls=0;t.inject=1;
    r=ozmst286_alg1_generate(&t.config,replay,&t,NULL,NULL,&status);
    CHECK(status==OZMST286_ALG1_GEN_SUCCESS && match(&t,r,1) && t.calls==t.draws+1);
    ozmst286_alg1_generated_free(r);r=NULL;t.position=t.calls=0;t.injected=0;t.config.max_random_draws=t.draws;
    r=ozmst286_alg1_generate(&t.config,replay,&t,NULL,NULL,&status);CHECK(r==NULL && status==OZMST286_ALG1_GEN_LIMIT && t.calls==t.draws);
    t.config.max_random_draws=1048576;t.position=t.calls=0;t.inject=0;
    r=ozmst286_alg1_generate(&t.config,replay,&t,cancel,NULL,&status);CHECK(r==NULL && status==OZMST286_ALG1_GEN_CANCELLED && t.calls==0);
    r=ozmst286_alg1_generate(&t.config,replay,&t,cancel_final,&t.draws,&status);
    CHECK(r==NULL && status==OZMST286_ALG1_GEN_CANCELLED && t.calls==t.draws);ok=1;
done:
    ozmst286_alg1_generated_free(r);trace_free(&t);return ok;
}
static int zero(unsigned char *bytes,size_t len,void *arg)
{ ++*(unsigned int *)arg;memset(bytes,0,len);return 1; }
static int failure(unsigned char *bytes,size_t len,void *arg)
{ ++*(unsigned int *)arg;memset(bytes,127,len);return 0; }
static int system_random(unsigned char *bytes,size_t len,void *arg)
{ return RAND_priv_bytes_ex((OSSL_LIB_CTX *)arg,bytes,len,0); }
static int contracts(void)
{
    OZMST286_ALG1_GENERATION_CONFIG c={1024,256,OZMST286_ALG1_MODULE_SOFTWARE,3,1,100},bad;
    OZMST286_ALG1_GENERATION_STATUS status;OZMST286_ALG1_GENERATED *r=NULL;
    BN_CTX *ctx=BN_CTX_secure_new();OZMST286_ALG1_DOMAIN *domain=NULL;unsigned int calls=0;int ok=0,i;
    CHECK(ctx);r=ozmst286_alg1_generate(&c,zero,&calls,NULL,NULL,&status);CHECK(!r && status==OZMST286_ALG1_GEN_LIMIT && calls==3);
    c.max_candidates=100;c.max_random_draws=1;calls=0;
    r=ozmst286_alg1_generate(&c,zero,&calls,NULL,NULL,&status);CHECK(!r && status==OZMST286_ALG1_GEN_LIMIT && calls==1);
    c.max_random_draws=100;calls=0;
    r=ozmst286_alg1_generate(&c,failure,&calls,NULL,NULL,&status);CHECK(!r && status==OZMST286_ALG1_GEN_RANDOM_ERROR && calls==1);
    for(i=0;i<8;++i) {
        bad=c;if(i==0) bad.p_bits=1023;else if(i==1) bad.q_bits=254;else if(i==2) bad.p_bits=4097;
        else if(i==3) bad.module_policy=0;else if(i==4) bad.max_candidates=0;else if(i==5) bad.max_random_draws=4194305;
        else if(i==6) bad.max_modulus_candidates=65537;else { bad.module_policy=2;bad.p_bits=256;bad.q_bits=256; }
        calls=0;r=ozmst286_alg1_generate(&bad,zero,&calls,NULL,NULL,&status);CHECK(!r && status==OZMST286_ALG1_GEN_INVALID_CONFIG && calls==0);
    }
    r=ozmst286_alg1_generate(&c,NULL,NULL,NULL,NULL,&status);CHECK(!r && status==OZMST286_ALG1_GEN_INVALID_CONFIG);
    c.max_candidates=65536;c.max_modulus_candidates=2048;c.max_random_draws=1048576;
    r=ozmst286_alg1_generate(&c,system_random,NULL,NULL,NULL,&status);
    CHECK(r && status==OZMST286_ALG1_GEN_SUCCESS && BN_num_bits(r->p)==1024 && BN_num_bits(r->q)==256);
    CHECK(BN_check_prime(r->p,ctx,NULL)==1 && BN_check_prime(r->q,ctx,NULL)==1);
    CHECK((domain=ozmst286_alg1_domain_new(r->p,r->q,r->parameter,r->generator))!=NULL);ok=1;
done:
    ozmst286_alg1_domain_free(domain);ozmst286_alg1_generated_free(r);BN_CTX_free(ctx);return ok;
}
int main(int argc,char **argv)
{
    if(argc!=3 || !trace(argv[1]) || !trace(argv[2]) || !contracts()) return 1;
    puts("OpenSSL numerical domain traces, counters, rejection, cancellation and RNG contracts passed");return 0;
}
