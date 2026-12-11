#ifndef OZMST285_ALG1_H
#define OZMST285_ALG1_H

#include <stddef.h>

enum ozmst285_alg1_r_source {
    OZMST285_ALG1_ANNEX_FIRST_R = 1,
    OZMST285_ALG1_CLAUSE_SECOND_R = 2
};

typedef struct {
    unsigned char key[32], compression[256], state[32], round_key[32];
    unsigned char checksum[32], bit_length[32], pending[32];
    size_t pending_length;
    int seeded, initialized;
    unsigned int r;
    enum ozmst285_alg1_r_source r_source;
} OZMST285_ALG1_CTX;

/* Legacy explicit prototype: Annex A first-byte R. New callers should select
 * the interpretation explicitly. Clause mode validates second-byte R in 10..120
 * and even; no complete original key-generation/matrix policy is inferred.
 * Failed initialization clears the context. Internal parameter aliases work.
 */
int ozmst285_alg1_init_ex(OZMST285_ALG1_CTX *ctx, const unsigned char key[32],
                        const unsigned char compression[256],
                        enum ozmst285_alg1_r_source source);
int ozmst285_alg1_init(OZMST285_ALG1_CTX *ctx, const unsigned char key[32],
                      const unsigned char compression[256]);
int ozmst285_alg1_update(OZMST285_ALG1_CTX *ctx, const unsigned char *data, size_t length);
int ozmst285_alg1_final(OZMST285_ALG1_CTX *ctx, unsigned char output[32]);

/*
 * Algorithm 1, 256-bit form, row-major state layout.
 * The caller supplies the 32-byte public hashing key and 256 four-bit
 * compression entries. This legacy alias uses Annex A first-byte R (even).
 * The _ex variant requires an explicit source interpretation.
 * Output is 32 bytes. Returns 1 on success.
 */
int ozmst285_alg1_256_ex(const unsigned char *message, size_t length,
                        const unsigned char key[32], const unsigned char compression[256],
                        enum ozmst285_alg1_r_source source, unsigned char output[32]);
int ozmst285_alg1_256(const unsigned char *message, size_t length,
                     const unsigned char key[32],
                     const unsigned char compression[256],
                     unsigned char output[32]);

#endif
