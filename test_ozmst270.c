#include <stdio.h>
#include <string.h>

#include "ozmst270_alg3.h"

int main(void)
{
    static const unsigned char key[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static const unsigned char plain[8] = {
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe
    };
    static const unsigned char expected[8] = {
        0x51, 0x61, 0x3f, 0x88, 0x1b, 0x9c, 0x19, 0x6f
    };
    const unsigned char *rows[8];
    unsigned char sbox[128], encrypted[8], decrypted[8];
    gost_ctx ctx;
    int i;

    /* E-TEST is an explicit sample table, not the O'zMSt test OID. */
    rows[0] = Gost28147_TestParamSet.k1;
    rows[1] = Gost28147_TestParamSet.k2;
    rows[2] = Gost28147_TestParamSet.k3;
    rows[3] = Gost28147_TestParamSet.k4;
    rows[4] = Gost28147_TestParamSet.k5;
    rows[5] = Gost28147_TestParamSet.k6;
    rows[6] = Gost28147_TestParamSet.k7;
    rows[7] = Gost28147_TestParamSet.k8;
    for (i = 0; i < 8; ++i)
        memcpy(sbox + i * 16, rows[i], 16);

    if (!ozmst270_alg3_init(&ctx, key, sizeof(key), sbox, sizeof(sbox)))
        return 1;
    ozmst270_alg3_encrypt(&ctx, plain, encrypted);
    if (memcmp(encrypted, expected, sizeof(expected)) != 0) {
        fprintf(stderr, "O'zMSt 270 sample block mismatch\n");
        return 1;
    }
    ozmst270_alg3_decrypt(&ctx, encrypted, decrypted);
    if (memcmp(decrypted, plain, sizeof(plain)) != 0)
        return 1;
    gost_destroy(&ctx);

    sbox[0] = 16;
    if (ozmst270_alg3_init(&ctx, key, sizeof(key), sbox, sizeof(sbox)))
        return 1;
    return 0;
}
