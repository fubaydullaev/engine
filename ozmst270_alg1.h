/* Independent experimental O‘zMSt 270:2024 algorithm 1 core.
 * Explicit K/Kf only. Variable-time: not a production side-channel-reviewed implementation.
 * Schedule selection is mandatory because clause 5.4.5 and Annex A disagree.
 */
#ifndef OZMST270_ALG1_H
#define OZMST270_ALG1_H
#include <stddef.h>
enum ozmst270_alg1_schedule {
    OZMST270_ALG1_ANNEX_A_LEFT83 = 1,
    OZMST270_ALG1_CLAUSE_RIGHT83 = 2
};
typedef struct {
    unsigned char round_keys[9][32];
    unsigned char sbox[2][256], inverse_sbox[2][256];
    unsigned char encrypt_matrix[2][16], decrypt_matrix[2][16];
    int initialized;
} OZMST270_ALG1_CTX;
int ozmst270_alg1_init(OZMST270_ALG1_CTX *ctx,
                       const unsigned char *key, size_t key_len,
                       const unsigned char *functional_key, size_t functional_key_len,
                       enum ozmst270_alg1_schedule schedule);
void ozmst270_alg1_clear(OZMST270_ALG1_CTX *ctx);
/* Disjoint buffers or exact in-place operation. No partial overlap. */
int ozmst270_alg1_encrypt(const OZMST270_ALG1_CTX *ctx, const unsigned char in[32], unsigned char out[32]);
int ozmst270_alg1_decrypt(const OZMST270_ALG1_CTX *ctx, const unsigned char in[32], unsigned char out[32]);
/* Complete blocks only, no padding, explicit 32-byte IV; leaves IV unchanged. */
int ozmst270_alg1_cbc(const OZMST270_ALG1_CTX *ctx, const unsigned char *in, unsigned char *out,
                      size_t len, const unsigned char iv[32], int encrypting);
#endif
