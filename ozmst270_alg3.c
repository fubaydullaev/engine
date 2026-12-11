#include "ozmst270_alg3.h"

#include <string.h>

/*
 * gost_subst_block stores rows K8..K1. Public input uses K1..K8 to
 * match the order in O'zMSt 270:2024 section 7.2.2.
 */
int ozmst270_alg3_init(gost_ctx *ctx, const unsigned char *key, size_t key_len,
                       const unsigned char *sbox, size_t sbox_len)
{
    gost_subst_block table;
    unsigned char *rows[8];
    size_t row, col;

    if (ctx == NULL || key == NULL || key_len != 32
        || sbox == NULL || sbox_len != 128)
        return 0;
    for (row = 0; row < 128; ++row) {
        if (sbox[row] > 15)
            return 0;
    }

    rows[0] = table.k1;
    rows[1] = table.k2;
    rows[2] = table.k3;
    rows[3] = table.k4;
    rows[4] = table.k5;
    rows[5] = table.k6;
    rows[6] = table.k7;
    rows[7] = table.k8;
    for (row = 0; row < 8; ++row)
        for (col = 0; col < 16; ++col)
            rows[row][col] = sbox[row * 16 + col];

    memset(ctx, 0, sizeof(*ctx));
    gost_init(ctx, &table);
    return gost_key_checked(ctx, key);
}

void ozmst270_alg3_encrypt(gost_ctx *ctx, const unsigned char in[8],
                           unsigned char out[8])
{
    gostcrypt(ctx, in, out);
}

void ozmst270_alg3_decrypt(gost_ctx *ctx, const unsigned char in[8],
                           unsigned char out[8])
{
    gostdecrypt(ctx, in, out);
}
