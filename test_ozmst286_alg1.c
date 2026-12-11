#include "ozmst286_alg1.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "Check failed at line %d: %s\n", __LINE__, #c); goto done; } } while (0)

struct hash_state {
    const BIGNUM *value;
    const BIGNUM *expected_first;
    const BIGNUM *expected_second;
    int calls, zero_first, fail, negative, wide;
};

static int integer_hash(BIGNUM *out, const BIGNUM *input, void *argument)
{
    struct hash_state *state = argument;
    const BIGNUM *expected = state->calls == 0 ? state->expected_first : state->expected_second;
    ++state->calls;
    if (state->fail || (expected != NULL && BN_cmp(input, expected) != 0))
        return 0;
    if (state->zero_first && state->calls == 1) {
        BN_zero(out);
        return 1;
    }
    if (BN_copy(out, state->value) == NULL)
        return 0;
    if (state->negative)
        BN_set_negative(out, 1);
    if (state->wide && !BN_set_bit(out, 256))
        return 0;
    return 1;
}

static int contracts(void)
{
    OZMST286_ALG1_DOMAIN *d = NULL, *bad;
    BIGNUM *p = NULL, *q = NULL, *par = NULL, *g = NULL, *m = NULL;
    BIGNUM *x = NULL, *u = NULL, *k = NULL, *control = NULL;
    BIGNUM *r = NULL, *s = NULL, *session = NULL, *rr = NULL, *ss = NULL, *yy = NULL;
    BIGNUM *y = NULL, *z = NULL, *expected1 = NULL, *expected2 = NULL;
    struct hash_state hash;
    int cases[5][5] = {{0,2,1,3,3},{0,2,1,9,3},{0,5,1,1,2},{4,2,1,1,2},{0,2,22,1,1}};
    int i, ok = 0;
    p=BN_new();q=BN_new();par=BN_new();g=BN_new();m=BN_new();x=BN_new();u=BN_new();
    k=BN_new();control=BN_new();r=BN_new();s=BN_new();session=BN_new();rr=BN_new();ss=BN_new();
    yy=BN_new();y=BN_new();z=BN_new();expected1=BN_new();expected2=BN_new();
    CHECK(expected2 && expected1 && z && y && yy && ss && rr && session && s && r && control
        && k && u && x && m && g && par && q && p);
    CHECK(BN_set_word(p,23) && BN_set_word(q,11) && BN_set_word(par,2) && BN_set_word(g,4));
    d=ozmst286_alg1_domain_new(p,q,par,g);CHECK(d != NULL);
    /* Construction owns the domain: caller mutations have no effect. */
    CHECK(BN_set_word(g,3));
    bad=ozmst286_alg1_domain_new(p,q,par,g);CHECK(bad == NULL);
    CHECK(ozmst286_alg1_domain_new(NULL,q,par,g) == NULL);
    CHECK(BN_set_word(g,4) && BN_set_word(par,0));
    CHECK(ozmst286_alg1_domain_new(p,q,par,g) == NULL);
    CHECK(BN_set_word(par,2));
    for (i=0;i<5;++i) {
        CHECK(BN_set_word(m,cases[i][0]) && BN_set_word(x,cases[i][1])
            && BN_one(u) && BN_set_word(k,cases[i][2]) && BN_set_word(control,cases[i][3]));
        CHECK(ozmst286_alg1_sign_nonce(d,m,x,u,k,control,r,s,session) == -1);
        CHECK(BN_is_zero(r) && BN_is_zero(s) && BN_is_zero(session));
        memset(&hash,0,sizeof(hash));hash.value=k;
        CHECK(ozmst286_alg1_sign(d,m,x,u,integer_hash,&hash,10,control,r,s,session) == 1);
        CHECK(hash.calls == 1);
        CHECK(BN_set_word(k,cases[i][4]));
        CHECK(ozmst286_alg1_sign_nonce(d,m,x,u,k,control,rr,ss,yy) == 1);
        CHECK(BN_cmp(r,rr)==0 && BN_cmp(s,ss)==0 && BN_cmp(session,yy)==0);
        CHECK(ozmst286_alg1_public_key(d,x,u,y,z) == 1);
        CHECK(ozmst286_alg1_verify(d,m,y,z,r,s,control,session) == 1);
    }
    /* m=0,x=2: exact integer hash inputs are c=2 then c=4. */
    BN_zero(m);CHECK(BN_set_word(x,2) && BN_one(u) && BN_one(k) && BN_one(control));
    CHECK(BN_set_word(expected1,2) && BN_set_word(expected2,4));
    memset(&hash,0,sizeof(hash));hash.value=k;hash.zero_first=1;
    hash.expected_first=expected1;hash.expected_second=expected2;
    CHECK(ozmst286_alg1_sign(d,m,x,u,integer_hash,&hash,10,control,r,s,session) == 1);
    CHECK(hash.calls==2);
    /* Alias rejection must preserve all inputs and existing outputs. */
    CHECK(BN_set_word(s,7));
    CHECK(ozmst286_alg1_sign_nonce(d,m,x,u,k,control,x,s,session) == 0);
    CHECK(BN_is_word(x,2) && BN_is_word(s,7));
    CHECK(ozmst286_alg1_sign_nonce(d,m,x,u,k,control,r,r,session) == 0);
    CHECK(ozmst286_alg1_public_key(d,x,u,x,z) == 0 && BN_is_word(x,2));
    CHECK(ozmst286_alg1_sign_nonce(d,m,x,u,k,NULL,r,s,session) == 0);
    CHECK(BN_is_zero(r) && BN_is_zero(s) && BN_is_zero(session));
    CHECK(ozmst286_alg1_sign_nonce(d,m,x,u,k,control,r,s,NULL) == 0);
    CHECK(BN_is_zero(r) && BN_is_zero(s));
    for (i=0;i<4;++i) {
        memset(&hash,0,sizeof(hash));hash.value=k;
        hash.fail=i==0;hash.negative=i==1;hash.wide=i==2;
        if (i==3) { hash.zero_first=1; }
        CHECK(BN_set_word(r,7) && BN_set_word(s,7) && BN_set_word(session,7));
        CHECK(ozmst286_alg1_sign(d,m,x,u,integer_hash,&hash,1,control,r,s,session) == 0);
        CHECK(BN_is_zero(r) && BN_is_zero(s) && BN_is_zero(session));
    }
    CHECK(ozmst286_alg1_sign(d,m,x,u,integer_hash,&hash,0,control,r,s,session) == 0);
    CHECK(ozmst286_alg1_sign_nonce(NULL,m,x,u,k,control,r,s,session) == 0);
    CHECK(ozmst286_alg1_verify(NULL,m,y,z,r,s,control,session) == 0);
    CHECK(ozmst286_alg1_verify(d,m,NULL,z,r,s,control,session) == 0);
    CHECK(BN_set_word(x,1));
    CHECK(ozmst286_alg1_public_key(d,x,u,y,z) == 0 && BN_is_zero(y) && BN_is_zero(z));
    CHECK(BN_set_word(x,2));
    CHECK(ozmst286_alg1_sign_nonce(d,m,x,u,p,control,r,s,session) == 0);
    BN_zero(k);CHECK(ozmst286_alg1_sign_nonce(d,m,x,u,k,control,r,s,session) == 0);
    CHECK(BN_one(k) && BN_set_bit(m,256));
    CHECK(ozmst286_alg1_sign_nonce(d,m,x,u,k,control,r,s,session) == 0);
    ok=1;
done:
    ozmst286_alg1_domain_free(d);
    BN_free(p);BN_free(q);BN_free(par);BN_free(g);BN_free(m);BN_clear_free(x);BN_clear_free(u);
    BN_clear_free(k);BN_free(control);BN_free(r);BN_free(s);BN_free(session);BN_free(rr);BN_free(ss);
    BN_free(yy);BN_free(y);BN_free(z);BN_free(expected1);BN_free(expected2);
    return ok;
}

static int corpus(const char *path)
{
    FILE *file = NULL;
    char line[16384], *fields[11], *cursor, *end;
    BIGNUM *v[11], *r=NULL, *s=NULL, *session=NULL, *y=NULL, *z=NULL, *tmp=NULL;
    OZMST286_ALG1_DOMAIN *d=NULL;
    int count=0, n, i, ok=0;
    memset(v,0,sizeof(v));
    file=fopen(path,"rb");r=BN_new();s=BN_new();session=BN_new();y=BN_new();z=BN_new();tmp=BN_new();
    CHECK(file && r && s && session && y && z && tmp);
    while (fgets(line,sizeof(line),file)!=NULL) {
        CHECK(strchr(line,'\n') != NULL);
        line[strcspn(line,"\r\n")]=0;
        if (line[0]=='#') continue;
        cursor=line;n=0;
        while (cursor != NULL) {
            CHECK(n<11);fields[n++]=cursor;end=strchr(cursor,'|');
            if (end!=NULL) { *end=0;cursor=end+1; } else cursor=NULL;
        }
        CHECK(n>1);
        CHECK((strcmp(fields[0],"D")==0 && n==5 && d==NULL && count==0)
            || (strcmp(fields[0],"V")==0 && n==11 && d!=NULL));
        for (i=1;i<n;++i) {
            if (strcmp(fields[i],"-")==0) { CHECK(n==11 && (i==5 || i==10));continue; }
            CHECK(fields[i][0]!=0 && strspn(fields[i],"0123456789abcdefABCDEF")==strlen(fields[i]));
            CHECK(BN_hex2bn(&v[i],fields[i])==(int)strlen(fields[i]));
        }
        if (n==5) {
            d=ozmst286_alg1_domain_new(v[1],v[2],v[3],v[4]);CHECK(d!=NULL);
        } else {
            CHECK((v[5]==NULL)==(v[10]==NULL));
            CHECK(ozmst286_alg1_public_key(d,v[2],v[3],y,z)==1);
            CHECK(BN_cmp(y,v[6])==0 && BN_cmp(z,v[7])==0);
            CHECK(ozmst286_alg1_sign_nonce(d,v[1],v[2],v[3],v[4],v[5],r,s,v[5]?session:NULL)==1);
            CHECK(BN_cmp(r,v[8])==0 && BN_cmp(s,v[9])==0);
            CHECK(v[5]==NULL || BN_cmp(session,v[10])==0);
            CHECK(ozmst286_alg1_verify(d,v[1],v[6],v[7],v[8],v[9],v[5],v[10])==1);
            CHECK(BN_copy(tmp,v[1])!=NULL);
            if (BN_is_bit_set(tmp,0)) { CHECK(BN_clear_bit(tmp,0)); } else { CHECK(BN_set_bit(tmp,0)); }
            CHECK(ozmst286_alg1_verify(d,tmp,v[6],v[7],v[8],v[9],v[5],v[10])==0);
            CHECK(BN_copy(tmp,v[9])!=NULL && BN_add_word(tmp,1));
            CHECK(ozmst286_alg1_verify(d,v[1],v[6],v[7],v[8],tmp,v[5],v[10])==0);
            if (v[5]!=NULL) {
                CHECK(BN_copy(tmp,v[10])!=NULL && BN_add_word(tmp,1));
                CHECK(ozmst286_alg1_verify(d,v[1],v[6],v[7],v[8],v[9],v[5],tmp)==0);
            }
            ++count;
        }
        for (i=1;i<11;++i) { BN_clear_free(v[i]);v[i]=NULL; }
    }
    CHECK(!ferror(file) && count==40);
    ok=1;
done:
    if (file!=NULL) fclose(file);
    ozmst286_alg1_domain_free(d);
    for(i=0;i<11;++i) BN_clear_free(v[i]);
    BN_free(r);BN_free(s);BN_free(session);BN_free(y);BN_free(z);BN_free(tmp);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 2 || !contracts() || !corpus(argv[1]))
        return 1;
    puts("40 OpenSSL algorithm 1 reference cases and contract checks passed");
    return 0;
}
