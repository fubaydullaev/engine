#include <stdio.h>
#include <string.h>
#include "ozmst285_alg1_128.h"

static int decode(const char *hex, unsigned char *out, size_t cap, size_t *len)
{
    const char *digits="0123456789abcdef";
    size_t i, n=strlen(hex);
    if(n%2 || n/2>cap) return 0;
    for(i=0;i<n/2;++i) {
        const char *a=strchr(digits,hex[2*i]),*b=strchr(digits,hex[2*i+1]);
        if(!a || !b) return 0;
        out[i]=(unsigned char)((a-digits)*16+(b-digits));
    }
    *len=n/2;
    return 1;
}
#define CHECK(x) do { if(!(x)) { fprintf(stderr,"Failed line %d: %s\n",__LINE__,#x);return 1; } } while(0)
int main(int argc, char **argv)
{
    FILE *f;
    char line[2048],*fields[5],*p,*sep;
    unsigned char key[16],message[512],trailers[64],expected[16],out[24];
    size_t count=0,i,kl,ml,tl,el;
    CHECK(argc==2 && (f=fopen(argv[1],"rb"))!=NULL);
    while(fgets(line,sizeof line,f)) {
        if(line[0]=='#') continue;
        CHECK(strchr(line,'\n')!=NULL);
        line[strcspn(line,"\r\n")]=0;p=line;
        for(i=0;i<4;++i) { fields[i]=p;sep=strchr(p,'|');CHECK(sep);*sep=0;p=sep+1; }
        fields[4]=p;
        CHECK(strcmp(fields[0],"F")==0);
        CHECK(decode(fields[1],key,sizeof key,&kl) && kl==16);
        CHECK(decode(fields[2],message,sizeof message,&ml));
        CHECK(decode(fields[3],trailers,sizeof trailers,&tl) && (tl==32 || tl==64));
        CHECK(decode(fields[4],expected,sizeof expected,&el) && el==16);
        memset(out,0xa5,sizeof out);
        CHECK(ozmst285_alg1_128_digest_framed(message,ml,trailers,tl,key,kl,out,sizeof out));
        CHECK(memcmp(out,expected,16)==0);
        for(i=16;i<sizeof out;++i) CHECK(out[i]==0xa5);
        CHECK(ozmst285_alg1_128_digest_framed(message,ml,trailers,tl,key,kl,trailers,tl));
        CHECK(memcmp(trailers,expected,16)==0);
        ++count;
    }
    CHECK(!ferror(f) && count==96);
    fclose(f);
    for(i=0;i<32;++i) {
        memset(out,0xa5,sizeof out);
        CHECK(!ozmst285_alg1_128_digest_framed(NULL,0,trailers,i,key,16,out,sizeof out));
        CHECK(memcmp(out,(unsigned char[16]){0},16)==0 && out[16]==0xa5);
    }
    CHECK(!ozmst285_alg1_128_digest_framed(NULL,1,trailers,32,key,16,out,16));
    key[0]=0;
    CHECK(!ozmst285_alg1_128_digest_framed(NULL,0,trailers,32,key,16,out,16));
    printf("%zu explicit framing records passed; malformed trailers and alias checks passed\n",count);
    return 0;
}
