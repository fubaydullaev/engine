/* Annex A CBC known answer and derived lifecycle/in-place regressions.
 * Rotation interpretations are explicit; neither is a production OID assignment.
 */
#include "ozmst270_alg1.h"
#include <stdio.h>
#include <string.h>
#define CHECK(condition) do { ++checks; if (!(condition)) { fprintf(stderr,"Failure at line %d\n",__LINE__); return 1; } } while (0)
static void decode(const char *hex, unsigned char out[32])
{
    unsigned int i, value;
    for (i = 0; i < 32; ++i) { sscanf(hex+2*i,"%2x",&value); out[i]=(unsigned char)value; }
}
int main(void)
{
    OZMST270_ALG1_CTX ctx;
    unsigned char key[32], functional[32], plain[32], iv[32], expected[32];
    unsigned char out[96], recovered[96], original[96];
    unsigned int i, checks=0;
    decode("37b60bba0ab160cfdc18f50cdee8e04530b3f8af1432fe511fbb2029112f2143",key);
    decode("47e7694669c546b6fe163a89b0d896d6238b231532c404349cb0c7aa813df96d",functional);
    decode("3031323334353637383941424344454630313233343536373839414243444546",plain);
    decode("2654bb5fa375d89854ea489f9aa88416fd4debbd9b3b40334829f9ee5234c37a",iv);
    decode("39e22ff63f771865de95d4c9f6b3fec76cd12d1c5fd0de1a2ebadbd5a3b2fab8",expected);
    CHECK(ozmst270_alg1_init(&ctx,key,32,functional,32,OZMST270_ALG1_ANNEX_A_LEFT83));
    CHECK(ozmst270_alg1_cbc(&ctx,plain,out,32,iv,1)); CHECK(memcmp(out,expected,32)==0);
    CHECK(ozmst270_alg1_cbc(&ctx,expected,recovered,32,iv,0)); CHECK(memcmp(recovered,plain,32)==0);
    for (i = 0; i < 96; ++i) original[i]=(unsigned char)(i*37u);
    memcpy(out,original,96);
    CHECK(ozmst270_alg1_cbc(&ctx,out,out,96,iv,1));
    CHECK(ozmst270_alg1_cbc(&ctx,out,out,96,iv,0)); CHECK(memcmp(out,original,96)==0);
    CHECK(ozmst270_alg1_encrypt(&ctx,plain,out));
    CHECK(ozmst270_alg1_decrypt(&ctx,out,out)); CHECK(memcmp(out,plain,32)==0);
    CHECK(ozmst270_alg1_cbc(&ctx,NULL,NULL,0,iv,1));
    CHECK(!ozmst270_alg1_cbc(&ctx,plain,out,31,iv,1));
    CHECK(!ozmst270_alg1_cbc(&ctx,plain,out,32,iv,2));
    CHECK(ozmst270_alg1_init(&ctx,key,32,functional,32,OZMST270_ALG1_CLAUSE_RIGHT83));
    CHECK(ozmst270_alg1_cbc(&ctx,plain,out,32,iv,1)); CHECK(memcmp(out,expected,32)!=0);
    CHECK(ozmst270_alg1_cbc(&ctx,out,recovered,32,iv,0)); CHECK(memcmp(recovered,plain,32)==0);
    CHECK(!ozmst270_alg1_init(&ctx,key,31,functional,32,OZMST270_ALG1_ANNEX_A_LEFT83));
    CHECK(!ozmst270_alg1_encrypt(&ctx,plain,out));
    memset(key,0,32); memset(functional,0,32);
    CHECK(!ozmst270_alg1_init(&ctx,key,32,functional,32,OZMST270_ALG1_ANNEX_A_LEFT83));
    ozmst270_alg1_clear(&ctx);
    for (i = 0; i < sizeof(ctx); ++i) if (((unsigned char *)&ctx)[i] != 0) return 1;
    printf("%u algorithm 1 core checks passed\n",checks);
    return 0;
}
