/* Explicit functional-key digest adapter, not normative DIA/production approval. */
#ifndef OZMST285_ALG1_CHECKED_H
#define OZMST285_ALG1_CHECKED_H
#include "ozmst285_alg1.h"
/* Exact 32-byte key / 256 nibble entries. Snapshots support context aliases.
 * Requires the actual mixing maps to be invertible; always clause-second R.
 * Invalid input clears ctx. Existing stream/final APIs operate on success.
 */
int ozmst285_alg1_init_checked(OZMST285_ALG1_CTX *ctx,
    const unsigned char *key,size_t key_len,const unsigned char *compression,size_t table_len);
/* out designates at least 32 writable bytes; failures clear those bytes.
 * One-shot input/output aliases are supported after parameter snapshots.
 */
int ozmst285_alg1_256_checked(const unsigned char *message,size_t length,
    const unsigned char *key,size_t key_len,const unsigned char *compression,size_t table_len,
    unsigned char out[32]);
#endif
