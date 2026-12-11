/* Independent O'zMSt 270 algorithm 1 key-preparation plumbing.
 * Caller-supplied hash bindings only; no default algorithm, OID or refresh period.
 * Variable-time experimental API. Prepared material is K || Kf (64 bytes).
 */
#ifndef OZMST270_ALG1_KEYS_H
#define OZMST270_ALG1_KEYS_H
#include <stddef.h>

/* Callbacks write at most capacity bytes and set written to exactly 32 on success.
 * Return exactly 1 on success. Inputs are private snapshots valid for this call.
 * Callback implementations must protect/erase their own retained secret copies.
 */
typedef int (*OZMST270_ALG1_INITIAL_HASH)(
    const unsigned char *input, size_t input_len,
    unsigned char *output, size_t capacity, size_t *written, void *arg);
typedef int (*OZMST270_ALG1_REFRESH_HASH)(
    const unsigned char *key, size_t key_len,
    const unsigned char *input, size_t input_len,
    unsigned char *output, size_t capacity, size_t *written, void *arg);

enum ozmst270_alg1_keys_status {
    OZMST270_ALG1_KEYS_OK = 1,
    OZMST270_ALG1_KEYS_INVALID = -1,
    OZMST270_ALG1_KEYS_HASH_FAILED = -2,
    OZMST270_ALG1_KEYS_HASH_LENGTH = -3
};
/* input_len=32: K=input and Kf=initial_hash(K).
 * input_len=64: copy explicit K || Kf; callback is not used.
 * out must have 64 writable bytes. Arbitrary input/out overlap is supported.
 * Failure clears all 64 out bytes (if non-NULL), including overlapping input.
 * Preparation does not validate cipher expansion: initialize the block/EVP core
 * separately and handle rejection of unsupported short expansion material.
 */
int ozmst270_alg1_prepare_keys(unsigned char out[64],
    const unsigned char *input, size_t input_len,
    OZMST270_ALG1_INITIAL_HASH initial_hash, void *arg);
/* Keep K, replace Kf by refresh_hash(K, previous_Kf). Explicit caller operation:
 * no implicit refresh, session counter, IV generation or peer synchronization.
 * Same overlap/failure contract as prepare. input_len must be exactly 64.
 */
int ozmst270_alg1_refresh_keys(unsigned char out[64],
    const unsigned char *input, size_t input_len,
    OZMST270_ALG1_REFRESH_HASH refresh_hash, void *arg);
#endif
