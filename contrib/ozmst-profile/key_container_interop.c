/* OpenSSL standard PKCS8/PFX decryption and integrity interoperability. */
#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>

static const char *password = "Ozmst-fixture-2026";

static int equal_private(PKCS8_PRIV_KEY_INFO *key, const unsigned char *expected, long length)
{
    unsigned char *encoded = NULL;
    int n = key ? i2d_PKCS8_PRIV_KEY_INFO(key, &encoded) : -1;
    int ok = n == length && encoded != NULL && memcmp(encoded, expected, length) == 0;
    OPENSSL_clear_free(encoded, n > 0 ? (size_t)n : 0);
    return ok;
}

static int check(const unsigned char *plain, long plen,
                 const unsigned char *encrypted, long elen,
                 const unsigned char *pfx, long flen)
{
    const unsigned char *p=plain, *e=encrypted, *f=pfx;
    PKCS8_PRIV_KEY_INFO *key=d2i_PKCS8_PRIV_KEY_INFO(NULL,&p,plen);
    X509_SIG *wrapper=d2i_X509_SIG(NULL,&e,elen);
    PKCS12 *container=d2i_PKCS12(NULL,&f,flen);
    PKCS8_PRIV_KEY_INFO *decrypted=NULL;
    STACK_OF(PKCS7) *safes=NULL;
    STACK_OF(PKCS12_SAFEBAG) *bags=NULL;
    int ok=0, keys=0, certs=0;
    if(!key || !wrapper || !container || p!=plain+plen || e!=encrypted+elen || f!=pfx+flen ||
        !equal_private(key,plain,plen)) goto done;
    decrypted=PKCS8_decrypt(wrapper,password,-1);
    if(!equal_private(decrypted,plain,plen)) goto done;
    PKCS8_PRIV_KEY_INFO_free(decrypted);
    decrypted=NULL;
    if(PKCS12_verify_mac(container,password,-1)!=1 || PKCS12_verify_mac(container,"wrong",-1)!=0)
        goto done;
    safes=PKCS12_unpack_authsafes(container);
    if(!safes || sk_PKCS7_num(safes)!=1) goto done;
    bags=PKCS12_unpack_p7data(sk_PKCS7_value(safes,0));
    if(!bags) goto done;
    for(int i=0;i<sk_PKCS12_SAFEBAG_num(bags);++i) {
        PKCS12_SAFEBAG *bag=sk_PKCS12_SAFEBAG_value(bags,i);
        int nid=PKCS12_SAFEBAG_get_nid(bag);
        if(nid==NID_pkcs8ShroudedKeyBag) {
            decrypted=PKCS12_decrypt_skey(bag,password,-1);
            if(!equal_private(decrypted,plain,plen)) goto done;
            PKCS8_PRIV_KEY_INFO_free(decrypted);
            decrypted=NULL;
            ++keys;
        } else if(nid==NID_certBag) {
            X509 *cert=PKCS12_SAFEBAG_get1_cert(bag);
            if(!cert) goto done;
            X509_free(cert);
            ++certs;
        } else goto done;
    }
    ok=keys==1 && certs==3;
done:
    PKCS8_PRIV_KEY_INFO_free(key);
    PKCS8_PRIV_KEY_INFO_free(decrypted);
    X509_SIG_free(wrapper);
    PKCS12_free(container);
    sk_PKCS7_pop_free(safes,PKCS7_free);
    sk_PKCS12_SAFEBAG_pop_free(bags,PKCS12_SAFEBAG_free);
    return ok;
}

int main(int argc,char **argv)
{
    FILE *file;
    char line[16384];
    size_t count=0;
    if(argc!=2 || (file=fopen(argv[1],"r"))==NULL) return 1;
    while(fgets(line,sizeof line,file)) {
        char *second=strchr(line,'|'), *third;
        long plen=0, elen=0, flen=0;
        unsigned char *plain,*encrypted,*pfx;
        int ok;
        if(!second) { fclose(file); return 1; }
        *second++=0; third=strchr(second,'|');
        if(!third) { fclose(file); return 1; }
        *third++=0; third[strcspn(third,"\r\n")]=0;
        plain=OPENSSL_hexstr2buf(line,&plen);
        encrypted=OPENSSL_hexstr2buf(second,&elen);
        pfx=OPENSSL_hexstr2buf(third,&flen);
        ok=plain&&encrypted&&pfx&&check(plain,plen,encrypted,elen,pfx,flen);
        OPENSSL_clear_free(plain,plen); OPENSSL_free(encrypted); OPENSSL_free(pfx);
        if(!ok) { fclose(file); return 1; }
        ++count;
    }
    fclose(file);
    printf("OpenSSL protected PKCS8/PFX round trips and wrong-password checks: %zu\n",count);
    return count==20?0:1;
}
