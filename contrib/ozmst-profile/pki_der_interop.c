/* Structural DER round trips with OpenSSL's actual PKI parsers. */
#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/x509.h>
#include <openssl/cms.h>

int main(int argc, char **argv)
{
    FILE *file;
    char line[8192];
    size_t count=0;
    if (argc != 2 || (file=fopen(argv[1],"r")) == NULL) return 1;
    while (fgets(line,sizeof line,file)) {
        char *hex=strchr(line,'|');
        long len;
        int encoded=-1;
        unsigned char *data,*again=NULL;
        const unsigned char *cursor;
        if (hex == NULL) { fclose(file); return 1; }
        *hex++=0;
        hex[strcspn(hex,"\r\n")]=0;
        data=OPENSSL_hexstr2buf(hex,&len);
        if (data == NULL) { fclose(file); return 1; }
        cursor=data;
        if (strcmp(line,"csr")==0) {
            X509_REQ *req=d2i_X509_REQ(NULL,&cursor,len);
            if(req != NULL) encoded=i2d_X509_REQ(req,&again);
            X509_REQ_free(req);
        } else if (strcmp(line,"certificate")==0) {
            X509 *cert=d2i_X509(NULL,&cursor,len);
            if(cert != NULL) encoded=i2d_X509(cert,&again);
            X509_free(cert);
        } else if (strcmp(line,"cms")==0) {
            CMS_ContentInfo *cms=d2i_CMS_ContentInfo(NULL,&cursor,len);
            if(cms != NULL) encoded=i2d_CMS_ContentInfo(cms,&again);
            CMS_ContentInfo_free(cms);
        }
        int ok=cursor==data+len && encoded==len && again!=NULL && memcmp(data,again,len)==0;
        OPENSSL_free(data); OPENSSL_free(again);
        if(!ok) { fclose(file); return 1; }
        ++count;
    }
    fclose(file);
    printf("OpenSSL DER structural round trips: %zu\n",count);
    return count==180 ? 0 : 1;
}
