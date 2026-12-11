#ifndef OZMST270_ALG3_H
#define OZMST270_ALG3_H

#include <stddef.h>
#include "gost89.h"

/*
 * O'zMSt 270:2024 algorithm 3, ordinary 64-bit block transformation.
 * sbox is K1..K8, 16 four-bit entries per row. No named parameter set
 * is assumed by this API.
 */
int ozmst270_alg3_init(gost_ctx *ctx, const unsigned char *key, size_t key_len,
                       const unsigned char *sbox, size_t sbox_len);
void ozmst270_alg3_encrypt(gost_ctx *ctx, const unsigned char in[8],
                           unsigned char out[8]);
void ozmst270_alg3_decrypt(gost_ctx *ctx, const unsigned char in[8],
                           unsigned char out[8]);

#endif
