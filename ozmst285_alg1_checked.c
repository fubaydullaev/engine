#include "ozmst285_alg1_checked.h"
#include "ozmst285_alg1_key.h"
#include <openssl/crypto.h>
#include <string.h>
int ozmst285_alg1_init_checked(OZMST285_ALG1_CTX *ctx,const unsigned char *key,size_t key_len,
    const unsigned char *compression,size_t table_len)
{
    unsigned char saved_key[32],saved_table[256];int ok=0;
    memset(saved_key,0,sizeof(saved_key));memset(saved_table,0,sizeof(saved_table));
    if(!ctx || !key || key_len!=32 || !compression || table_len!=256)goto done;
    memcpy(saved_key,key,32);memcpy(saved_table,compression,256);
    if(ozmst285_alg1_key_check(saved_key,32,8,NULL)!=1)goto done;
    ok=ozmst285_alg1_init_ex(ctx,saved_key,saved_table,OZMST285_ALG1_CLAUSE_SECOND_R);
done:
    if(!ok && ctx)OPENSSL_cleanse(ctx,sizeof(*ctx));
    OPENSSL_cleanse(saved_key,sizeof(saved_key));OPENSSL_cleanse(saved_table,sizeof(saved_table));return ok;
}
int ozmst285_alg1_256_checked(const unsigned char *message,size_t length,const unsigned char *key,size_t key_len,
    const unsigned char *compression,size_t table_len,unsigned char out[32])
{
    OZMST285_ALG1_CTX ctx;int ok=0;memset(&ctx,0,sizeof(ctx));
    if(out && ozmst285_alg1_init_checked(&ctx,key,key_len,compression,table_len)
       && ozmst285_alg1_update(&ctx,message,length) && ozmst285_alg1_final(&ctx,out))ok=1;
    if(!ok && out)OPENSSL_cleanse(out,32);
    OPENSSL_cleanse(&ctx,sizeof(ctx));return ok;
}
