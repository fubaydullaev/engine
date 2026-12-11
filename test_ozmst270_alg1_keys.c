/* TEST-ONLY synthetic hashes exercise callback plumbing, not a hash binding. */
#include "ozmst270_alg1_keys.h"
#include "ozmst270_alg1.h"
#include <stdio.h>
#include <string.h>
#define CHECK(c) do { ++checks; if (!(c)) { fprintf(stderr,"Key preparation failure at %d\n",__LINE__); return 1; } } while (0)
typedef struct {
    unsigned char key[32], input[32];
    unsigned int calls;
    int mode, bad_arguments;
} HASH_STATE;
static int finish(unsigned char *out, size_t capacity, size_t *written, HASH_STATE *s)
{
    ++s->calls;
    if (capacity != 32) { s->bad_arguments=1; return 0; }
    memset(out, 0x6b, 32);
    *written = s->mode == 1 ? 31 : s->mode == 2 ? 33 : s->mode == 3 ? 0 : 32;
    return s->mode == 4 ? 0 : s->mode == 5 ? 2 : 1;
}
static int initial(const unsigned char *in, size_t len,
    unsigned char *out, size_t cap, size_t *written, void *arg)
{
    HASH_STATE *s=(HASH_STATE *)arg;
    if (len != 32 || memcmp(in,s->key,32) != 0) s->bad_arguments=1;
    return finish(out,cap,written,s);
}
static int refresh(const unsigned char *key, size_t keylen,
    const unsigned char *in, size_t len, unsigned char *out,
    size_t cap, size_t *written, void *arg)
{
    HASH_STATE *s=(HASH_STATE *)arg;
    if (keylen != 32 || len != 32 || memcmp(key,s->key,32) != 0 ||
        memcmp(in,s->input,32) != 0) s->bad_arguments=1;
    return finish(out,cap,written,s);
}
static int zero(const unsigned char *p, size_t n)
{
    size_t i; for (i=0;i<n;++i) if (p[i] != 0) return 0;
    return 1;
}
static void decode(const char *hex, unsigned char out[32])
{
    unsigned int i,v; for(i=0;i<32;++i) { sscanf(hex+2*i,"%2x",&v); out[i]=(unsigned char)v; }
}
int main(void)
{
    unsigned int checks=0, i, offset, mode;
    const size_t invalid[]={0,31,33,63,65};
    HASH_STATE s;
    unsigned char material[64], derived[64], guarded[66], storage[160];
    unsigned char plain[32], out[32], expected[32], recovered[32], iv[32];
    OZMST270_ALG1_CTX ctx, other;
    memset(&s,0,sizeof(s));
    decode("37b60bba0ab160cfdc18f50cdee8e04530b3f8af1432fe511fbb2029112f2143",material);
    decode("47e7694669c546b6fe163a89b0d896d6238b231532c404349cb0c7aa813df96d",material+32);
    memcpy(s.key,material,32); memcpy(s.input,material+32,32);
    CHECK(ozmst270_alg1_prepare_keys(derived,material,64,initial,&s)==OZMST270_ALG1_KEYS_OK);
    CHECK(s.calls==0 && memcmp(derived,material,64)==0);
    CHECK(ozmst270_alg1_prepare_keys(derived,material,64,NULL,NULL)==OZMST270_ALG1_KEYS_OK);
    decode("3031323334353637383941424344454630313233343536373839414243444546",plain);
    decode("2654bb5fa375d89854ea489f9aa88416fd4debbd9b3b40334829f9ee5234c37a",iv);
    decode("39e22ff63f771865de95d4c9f6b3fec76cd12d1c5fd0de1a2ebadbd5a3b2fab8",expected);
    CHECK(ozmst270_alg1_init(&ctx,derived,32,derived+32,32,OZMST270_ALG1_ANNEX_A_LEFT83));
    CHECK(ozmst270_alg1_cbc(&ctx,plain,out,32,iv,1));
    CHECK(memcmp(out,expected,32)==0);
    CHECK(ozmst270_alg1_prepare_keys(derived,material,32,initial,&s)==OZMST270_ALG1_KEYS_OK);
    CHECK(s.calls==1 && !s.bad_arguments && memcmp(derived,material,32)==0);
    for(i=32;i<64;++i) CHECK(derived[i]==0x6b);
    for(mode=1;mode<=2;++mode) {
        CHECK(ozmst270_alg1_init(&ctx,derived,32,derived+32,32,(enum ozmst270_alg1_schedule)mode));
        CHECK(ozmst270_alg1_init(&other,material,32,derived+32,32,(enum ozmst270_alg1_schedule)mode));
        CHECK(ozmst270_alg1_encrypt(&ctx,plain,out));
        CHECK(ozmst270_alg1_encrypt(&other,plain,expected));
        CHECK(memcmp(out,expected,32)==0);
        CHECK(ozmst270_alg1_decrypt(&ctx,out,recovered)); CHECK(memcmp(recovered,plain,32)==0);
    }
    CHECK(ozmst270_alg1_refresh_keys(derived,material,64,refresh,&s)==OZMST270_ALG1_KEYS_OK);
    CHECK(!s.bad_arguments && memcmp(derived,material,32)==0);
    for(i=32;i<64;++i) CHECK(derived[i]==0x6b);
    /* Arbitrary overlap in both directions and exact in-place for all paths. */
    for(offset=0;offset<=64;offset+=16) {
        memcpy(storage+32,material,64);
        CHECK(ozmst270_alg1_prepare_keys(storage+offset,storage+32,64,NULL,NULL)==OZMST270_ALG1_KEYS_OK);
        CHECK(memcmp(storage+offset,material,64)==0);
        memcpy(storage+32,material,64);
        CHECK(ozmst270_alg1_prepare_keys(storage+offset,storage+32,32,initial,&s)==OZMST270_ALG1_KEYS_OK);
        CHECK(memcmp(storage+offset,derived,64)==0);
        memcpy(storage+32,material,64);
        CHECK(ozmst270_alg1_refresh_keys(storage+offset,storage+32,64,refresh,&s)==OZMST270_ALG1_KEYS_OK);
        CHECK(memcmp(storage+offset,derived,64)==0);
    }
    for(mode=1;mode<=5;++mode) {
        s.mode=(int)mode;
        memset(guarded,0xa5,sizeof(guarded));
        CHECK(ozmst270_alg1_prepare_keys(guarded+1,material,32,initial,&s)==
            (mode<=3 ? OZMST270_ALG1_KEYS_HASH_LENGTH : OZMST270_ALG1_KEYS_HASH_FAILED));
        CHECK(zero(guarded+1,64) && guarded[0]==0xa5 && guarded[65]==0xa5);
        memset(guarded,0xa5,sizeof(guarded));
        CHECK(ozmst270_alg1_refresh_keys(guarded+1,material,64,refresh,&s)==
            (mode<=3 ? OZMST270_ALG1_KEYS_HASH_LENGTH : OZMST270_ALG1_KEYS_HASH_FAILED));
        CHECK(zero(guarded+1,64) && guarded[0]==0xa5 && guarded[65]==0xa5);
    }
    s.mode=0; i=s.calls;
    for(offset=0;offset<sizeof(invalid)/sizeof(invalid[0]);++offset) {
        memset(derived,0xa5,64);
        CHECK(ozmst270_alg1_prepare_keys(derived,material,invalid[offset],initial,&s)==OZMST270_ALG1_KEYS_INVALID);
        CHECK(zero(derived,64));
    }
    CHECK(ozmst270_alg1_prepare_keys(derived,NULL,32,initial,&s)==OZMST270_ALG1_KEYS_INVALID);
    CHECK(ozmst270_alg1_prepare_keys(NULL,material,32,initial,&s)==OZMST270_ALG1_KEYS_INVALID);
    CHECK(ozmst270_alg1_prepare_keys(derived,material,32,NULL,&s)==OZMST270_ALG1_KEYS_INVALID);
    CHECK(ozmst270_alg1_refresh_keys(derived,material,32,refresh,&s)==OZMST270_ALG1_KEYS_INVALID);
    CHECK(ozmst270_alg1_refresh_keys(derived,NULL,64,refresh,&s)==OZMST270_ALG1_KEYS_INVALID);
    CHECK(ozmst270_alg1_refresh_keys(NULL,material,64,refresh,&s)==OZMST270_ALG1_KEYS_INVALID);
    CHECK(ozmst270_alg1_refresh_keys(derived,material,64,NULL,&s)==OZMST270_ALG1_KEYS_INVALID);
    CHECK(s.calls==i && !s.bad_arguments);
    s.mode=4; memcpy(derived,material,64);
    CHECK(ozmst270_alg1_refresh_keys(derived,derived,64,refresh,&s)==OZMST270_ALG1_KEYS_HASH_FAILED);
    CHECK(zero(derived,64));
    ozmst270_alg1_clear(&ctx); ozmst270_alg1_clear(&other);
    printf("%u functional-key preparation checks passed\n",checks);
    return 0;
}
