#include "ozmst285_alg1_128.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#define CHECK(c) do{++checks;if(!(c)){fprintf(stderr,"128 kernel failure line %d: %s\n",__LINE__,#c);goto done;}}while(0)
static int decode(const char *s,unsigned char *out,size_t n)
{
    const char *hex="0123456789abcdef",*a,*b;size_t i;
    if(strlen(s)!=2*n)return 0;
    for(i=0;i<n;++i){a=strchr(hex,tolower((unsigned char)s[2*i]));b=strchr(hex,tolower((unsigned char)s[2*i+1]));if(!a||!b)return 0;out[i]=(unsigned char)(((a-hex)<<4)|(b-hex));}return 1;
}
static int invoke(const unsigned char *p[4],const size_t n[4],unsigned char *out,size_t cap)
{ return ozmst285_alg1_128_transform(p[0],n[0],p[1],n[1],p[2],n[2],p[3],n[3],out,cap); }
int main(int argc,char **argv)
{
    FILE *file=NULL;char line[512],*f[6],*p,*separator;
    unsigned char data[4][16],expected[32],output[64],arena[128],wanted[128],guard[34];
    const unsigned char *inputs[4];size_t sizes[4]={16,16,16,16},i,j,k,offset,cap;
    const size_t offsets[]={0,1,7,16,31,32,48,63},bad_sizes[]={0,1,15,17,(size_t)-1};
    unsigned int checks=0,records=0,r;int ok=0;
    CHECK(argc==2);file=fopen(argv[1],"rb");CHECK(file);
    while(fgets(line,sizeof(line),file)){
        if(line[0]=='#')continue;
        CHECK(strchr(line,'\n'));line[strcspn(line,"\r\n")]=0;p=line;
        for(i=0;i<5;++i){f[i]=p;separator=strchr(p,'|');CHECK(separator);*separator=0;p=separator+1;}f[5]=p;
        CHECK(strcmp(f[0],"T")==0 && !strchr(f[5],'|'));
        for(i=0;i<4;++i){CHECK(decode(f[i+1],data[i],16));inputs[i]=data[i];}CHECK(decode(f[5],expected,32));
        memset(output,0xa5,sizeof(output));CHECK(invoke(inputs,sizes,output,64));CHECK(memcmp(output,expected,32)==0);
        for(i=32;i<64;++i)CHECK(output[i]==0xa5);
        for(j=0;j<sizeof(offsets)/sizeof(offsets[0]);++j){
            offset=offsets[j];memset(arena,0xa5,sizeof(arena));
            for(i=0;i<4;++i){memcpy(arena+16*i,data[i],16);inputs[i]=arena+16*i;}
            memcpy(wanted,arena,sizeof(arena));memcpy(wanted+offset,expected,32);
            CHECK(invoke(inputs,sizes,arena+offset,32));CHECK(memcmp(arena,wanted,sizeof(arena))==0);
        }
        ++records;
    }
    CHECK(!ferror(file) && records==96);
    for(i=0;i<4;++i)inputs[i]=data[i];
    for(j=0;j<4;++j){
        for(k=0;k<sizeof(bad_sizes)/sizeof(bad_sizes[0]);++k){
            sizes[j]=bad_sizes[k];memset(guard,0xa5,sizeof(guard));CHECK(!invoke(inputs,sizes,guard+1,32));
            for(i=1;i<33;++i) { CHECK(guard[i]==0); }
            CHECK(guard[0]==0xa5 && guard[33]==0xa5);
        }
        sizes[j]=16;inputs[j]=NULL;memset(output,0xa5,32);CHECK(!invoke(inputs,sizes,output,32));
        for(i=0;i<32;++i) { CHECK(output[i]==0); }
        inputs[j]=data[j];
    }
    for(cap=0;cap<32;++cap){
        memset(guard,0xa5,sizeof(guard));CHECK(!invoke(inputs,sizes,guard+1,cap));
        for(i=0;i<34;++i)CHECK(guard[i]==(i>=1 && i<=cap?0:0xa5));
    }
    CHECK(!invoke(inputs,sizes,NULL,32));
    for(r=0;r<16;++r){
        data[3][0]=(unsigned char)(0x10u|r);memset(output,0xa5,32);
        CHECK(invoke(inputs,sizes,output,32)==(r==4 || r==6 || r==8 || r==10));
        if(r!=4 && r!=6 && r!=8 && r!=10)for(i=0;i<32;++i)CHECK(output[i]==0);
    }
    ok=1;printf("%u explicit 128-bit kernel checks / 96 reference records passed\n",checks);
done:
    if(file)fclose(file);
    return ok?0:1;
}
