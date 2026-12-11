#include "ozmst270_alg1_keys.h"
#include <openssl/crypto.h>
#include <string.h>

int ozmst270_alg1_prepare_keys(unsigned char out[64],
    const unsigned char *input, size_t input_len,
    OZMST270_ALG1_INITIAL_HASH initial_hash, void *arg)
{
    unsigned char material[64];
    size_t written = 0;
    int status = OZMST270_ALG1_KEYS_INVALID;
    memset(material, 0, sizeof(material));
    if (out == NULL || input == NULL ||
        (input_len != 32 && input_len != 64) ||
        (input_len == 32 && initial_hash == NULL)) goto done;
    memcpy(material, input, input_len);
    if (input_len == 32) {
        if (initial_hash(material, 32, material+32, 32, &written, arg) != 1) {
            status = OZMST270_ALG1_KEYS_HASH_FAILED; goto done;
        }
        if (written != 32) {
            status = OZMST270_ALG1_KEYS_HASH_LENGTH; goto done;
        }
    }
    memcpy(out, material, sizeof(material));
    status = OZMST270_ALG1_KEYS_OK;
done:
    if (status != OZMST270_ALG1_KEYS_OK && out != NULL)
        OPENSSL_cleanse(out, 64);
    OPENSSL_cleanse(material, sizeof(material));
    return status;
}

int ozmst270_alg1_refresh_keys(unsigned char out[64],
    const unsigned char *input, size_t input_len,
    OZMST270_ALG1_REFRESH_HASH refresh_hash, void *arg)
{
    unsigned char previous[64], next[32];
    size_t written = 0;
    int status = OZMST270_ALG1_KEYS_INVALID;
    memset(previous, 0, sizeof(previous)); memset(next, 0, sizeof(next));
    if (out == NULL || input == NULL || input_len != 64 || refresh_hash == NULL)
        goto done;
    memcpy(previous, input, sizeof(previous));
    if (refresh_hash(previous, 32, previous+32, 32, next, 32, &written, arg) != 1) {
        status = OZMST270_ALG1_KEYS_HASH_FAILED; goto done;
    }
    if (written != 32) {
        status = OZMST270_ALG1_KEYS_HASH_LENGTH; goto done;
    }
    memcpy(out, previous, 32); memcpy(out+32, next, 32);
    status = OZMST270_ALG1_KEYS_OK;
done:
    if (status != OZMST270_ALG1_KEYS_OK && out != NULL)
        OPENSSL_cleanse(out, 64);
    OPENSSL_cleanse(previous, sizeof(previous)); OPENSSL_cleanse(next, sizeof(next));
    return status;
}
