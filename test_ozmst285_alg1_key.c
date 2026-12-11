#include "ozmst285_alg1_key.h"
#include "ozmst285_alg1_128.h"
#include "ozmst285_alg1.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <openssl/rand.h>
#define CHECK(c) do{++checks;if(!(c)){fprintf(stderr,"Functional key failure line %d: %s\n",__LINE__,#c);goto done;}}while(0)
typedef struct {unsigned char raw[3][32];size_t length,position;int mode,dirty;} RNG_STATE;
static int rng(void *arg,unsigned char *out,size_t n)
{
    RNG_STATE *s=(RNG_STATE *)arg;size_t i;
    if(n!=s->length)return 0;
    for(i=0;i<n;++i)if(out[i]!=0)s->dirty=1;
    ++s->position;
    if(s->mode==1){memset(out,0,n);return 1;}
    if(s->mode==2 || s->mode==3){memset(out,0xa5,n);return s->mode==2?0:2;}
    if(s->mode==4){memcpy(out,s->raw[2],n);return 1;}
    if(s->position>3)return 0;
    memcpy(out,s->raw[s->position-1],n);return 1;
}
static int system_rng(void *arg,unsigned char *out,size_t n)
{(void)arg;return RAND_bytes(out,(int)n);}
static int number(const char *s,unsigned int *out)
{
    unsigned long n;char *end;
    if(!s[0] || strlen(s)>5 || strspn(s,"0123456789")!=strlen(s))return 0;
    n=strtoul(s,&end,10);if(*end || n>65536)return 0;*out=(unsigned int)n;return 1;
}
static int decode(const char *s,unsigned char *out,size_t n)
{
    const char *hex="0123456789abcdef",*a,*b;size_t i;
    if(strlen(s)!=2*n)return 0;
    for(i=0;i<n;++i){a=strchr(hex,tolower((unsigned char)s[2*i]));b=strchr(hex,tolower((unsigned char)s[2*i+1]));if(!a||!b)return 0;out[i]=(unsigned char)(((a-hex)<<4)|(b-hex));}return 1;
}
int main(int argc,char **argv)
{
    FILE *file=NULL;char line[512],*f[7],*p,*separator;
    unsigned char key[32],before[32],out[66],expected[32],table[256],work[32];
    unsigned int checks=0,records=0,traces=0,bits=0,value,valid,lo,hi,r,i,j;
    size_t n=0,attempts,capacity;RNG_STATE state;OZMST285_ALG1_KEY_REPORT report;int ok=0,status;
    CHECK(argc==2);file=fopen(argv[1],"rb");CHECK(file);
    while(fgets(line,sizeof(line),file)){
        if(line[0]=='#')continue;
        CHECK(strchr(line,'\n'));line[strcspn(line,"\r\n")]=0;p=line;
        for(i=0;i<6;++i){f[i]=p;separator=strchr(p,'|');CHECK(separator);*separator=0;p=separator+1;}f[6]=p;CHECK(!strchr(f[6],'|'));
        CHECK(number(f[1],&bits) && (bits==4||bits==8));n=4u*bits;
        if(strcmp(f[0],"V")==0){
            CHECK(decode(f[2],key,n));memcpy(before,key,n);CHECK(number(f[6],&valid) && valid<=1);
            CHECK(ozmst285_alg1_key_check(key,n,bits,&report)==(int)valid);CHECK(memcmp(key,before,n)==0);
            CHECK(number(f[3],&value) && value<=1 && report.r_in_range==value);
            CHECK(number(f[4],&value) && value<=16 && report.mixing_rank2[0]==value);
            CHECK(number(f[5],&value) && value<=16 && report.mixing_rank2[1]==value);
            CHECK(ozmst285_alg1_key_check(key,n,bits,NULL)==(int)valid);++records;
        }else{
            CHECK(strcmp(f[0],"G")==0);memset(&state,0,sizeof(state));state.length=n;
            for(i=0;i<3;++i)CHECK(decode(f[i+2],state.raw[i],n));
            CHECK(decode(f[5],expected,n));CHECK(number(f[6],&value));memset(out,0xa5,sizeof(out));
            CHECK(ozmst285_alg1_key_generate(bits,3,rng,&state,out+1,64,&attempts)==OZMST285_ALG1_KEY_OK);
            CHECK(attempts==value && state.position==value && !state.dirty);CHECK(memcmp(out+1,expected,n)==0);
            CHECK(out[0]==0xa5);for(i=(unsigned int)n+1;i<66;++i)CHECK(out[i]==0xa5);
            state.mode=1;state.position=0;memset(out,0xa5,sizeof(out));
            CHECK(ozmst285_alg1_key_generate(bits,2,rng,&state,out+1,64,&attempts)==OZMST285_ALG1_KEY_LIMIT);CHECK(attempts==2);
            for(i=1;i<=n;++i) { CHECK(out[i]==0); }
            CHECK(out[n+1]==0xa5);
            for(j=2;j<=3;++j){
                state.mode=(int)j;state.position=0;memset(out,0xa5,sizeof(out));
                CHECK(ozmst285_alg1_key_generate(bits,3,rng,&state,out+1,64,&attempts)==OZMST285_ALG1_KEY_RNG_FAILED);CHECK(attempts==1);
                for(i=1;i<=n;++i) { CHECK(out[i]==0); }
            CHECK(out[n+1]==0xa5);
            }
            for(capacity=0;capacity<n;++capacity){
                state.position=0;attempts=99;memset(out,0xa5,sizeof(out));
                CHECK(ozmst285_alg1_key_generate(bits,1,rng,&state,out+1,capacity,&attempts)==OZMST285_ALG1_KEY_INVALID);
                CHECK(attempts==0 && state.position==0);
                for(i=0;i<66;++i)CHECK(out[i]==(i>=1 && i<=capacity?0:0xa5));
            }
            state.mode=4;
            lo=bits==4?4:10;hi=bits==4?10:120;
            for(r=0;r<(bits==4?16u:256u);++r){
                CHECK(decode(f[4],state.raw[2],n));
                if(bits==4)state.raw[2][0]=(unsigned char)((state.raw[2][0]&240u)|r);
                else state.raw[2][1]=(unsigned char)r;
                state.position=0;memset(out,0xa5,sizeof(out));
                status=ozmst285_alg1_key_generate(bits,1,rng,&state,out+1,64,&attempts);CHECK(attempts==1 && !state.dirty);
                if(bits==8 && r>=224){CHECK(status==OZMST285_ALG1_KEY_LIMIT);for(i=1;i<=n;++i)CHECK(out[i]==0);}
                else {
                    CHECK(status==OZMST285_ALG1_KEY_OK);value=bits==4?out[1]&15u:out[2];
                    CHECK(value==lo+2u*(r%(bits==4?4u:56u)) && value<=hi);
                    CHECK(ozmst285_alg1_key_check(out+1,n,bits,NULL)==1);
                }
            }
            ++traces;
        }
    }
    CHECK(!ferror(file) && records==145 && traces==2);
    for(bits=4;bits<=8;bits+=4){
        n=4u*bits;
        for(j=0;j<2;++j){
            CHECK(ozmst285_alg1_key_generate(bits,65536,system_rng,NULL,out,64,&attempts)==OZMST285_ALG1_KEY_OK);
            CHECK(ozmst285_alg1_key_check(out,n,bits,&report)==1 && report.mixing_rank2[0]==16 && report.mixing_rank2[1]==16);
            if(bits==4)CHECK(ozmst285_alg1_128_transform(key,16,key,16,out,16,out,16,work,32));
            else {for(i=0;i<256;++i)table[i]=(unsigned char)(i%16);CHECK(ozmst285_alg1_256_ex(NULL,0,out,table,OZMST285_ALG1_CLAUSE_SECOND_R,work));}
        }
        memset(&report,0xa5,sizeof(report));CHECK(ozmst285_alg1_key_check(NULL,n,bits,&report)==-1);
        CHECK(report.r_in_range==0 && report.mixing_rank2[0]==0 && report.mixing_rank2[1]==0);
        memset(&state,0,sizeof(state));state.length=n;attempts=99;
        CHECK(ozmst285_alg1_key_generate(bits,0,rng,&state,out,64,&attempts)==OZMST285_ALG1_KEY_INVALID && attempts==0 && state.position==0);
        CHECK(ozmst285_alg1_key_generate(bits,65537,rng,&state,out,64,&attempts)==OZMST285_ALG1_KEY_INVALID && attempts==0);
        CHECK(ozmst285_alg1_key_generate(bits,1,NULL,NULL,out,64,&attempts)==OZMST285_ALG1_KEY_INVALID);
        CHECK(ozmst285_alg1_key_generate(bits,1,rng,&state,NULL,64,&attempts)==OZMST285_ALG1_KEY_INVALID && attempts==0);
    }
    CHECK(ozmst285_alg1_key_check(key,32,7,&report)==-1);
    CHECK(ozmst285_alg1_key_generate(7,1,rng,&state,out,64,&attempts)==OZMST285_ALG1_KEY_INVALID && attempts==0);
    ok=1;printf("%u functional-key checks / 145 reports / 2 generation traces passed\n",checks);
done:
    if(file)fclose(file);
    return ok?0:1;
}
