/* Experimental functional mixing-key policy for the supplied 285 algorithm 1.
 * Explicit 4/8-bit elements, literal SECOND-element R, and invertibility of
 * each actual section 6.2.3 mixing map over Z/(2^bits). This is not a complete
 * normative DIA interpretation, production key approval or side-channel claim.
 */
#ifndef OZMST285_ALG1_KEY_H
#define OZMST285_ALG1_KEY_H
#include <stddef.h>
typedef struct {
    unsigned int r_in_range;
    unsigned int mixing_rank2[2];
} OZMST285_ALG1_KEY_REPORT;
/* Reports are key-derived information: do not log them for secret keys.
 * Report storage must not overlap input/output. Returns 1 for the functional
 * policy, 0 for a rejected key, -1 for invalid API input. Exact key length is
 * 16 for element_bits=4, 32 for element_bits=8. Invalid input clears report.
 */
int ozmst285_alg1_key_check(const unsigned char *key, size_t key_len,
    unsigned int element_bits, OZMST285_ALG1_KEY_REPORT *report);
/* Trusted cryptographic RNG must fill every byte and return exactly 1.
 * No implicit RNG/default entropy. Callback buffers are owned and scrubbed.
 */
typedef int (*OZMST285_ALG1_KEY_RNG)(void *arg, unsigned char *out, size_t length);
enum ozmst285_alg1_key_generation_status {
    OZMST285_ALG1_KEY_OK=1,
    OZMST285_ALG1_KEY_INVALID=-1,
    OZMST285_ALG1_KEY_RNG_FAILED=-2,
    OZMST285_ALG1_KEY_LIMIT=-3
};
/* max_attempts must be explicit in 1..65536. Every full-key entropy request,
 * including R-range rejection, counts as one attempt. Optional attempts reports
 * consumed requests, including a failed request; it must not alias key/output.
 * Successful output contains only 16/32 key bytes, with tail capacity untouched.
 * Failure clears min(capacity,key length) bytes; invalid width uses max 32.
 * The source does not prescribe this sampling method: uniform full candidates,
 * unbiased permitted R, reject until the actual mixing maps are invertible.
 */
int ozmst285_alg1_key_generate(unsigned int element_bits, size_t max_attempts,
    OZMST285_ALG1_KEY_RNG rng, void *arg, unsigned char *out, size_t capacity,
    size_t *attempts);
#endif
