/* Experimental O'z DSt 1106:2009 / supplied 285-named 128-bit transform.
 * Explicitly framed arithmetic only: no padding, length/checksum trailers,
 * complete hash/MAC, production OID, full original-key approval or constant-
 * time guarantee. Literal second-nibble R must be even and in 4..10.
 */
#ifndef OZMST285_ALG1_128_H
#define OZMST285_ALG1_128_H
#include <stddef.h>
/* Each input is exactly 16 bytes, high nibble first, 4x8 row-major elements.
 * round_key is the current key state; key is the unchanged original key.
 * Output: next state[16] || next round_key[16], capacity at least 32 bytes.
 * Arbitrary input/output overlap is supported through owned snapshots.
 * On failure, min(out_size,32) output bytes are cleared if out is non-NULL;
 * this also clears overlapping input. Extra output capacity stays untouched.
 * All pointers must designate their declared readable/writable extents.
 */
int ozmst285_alg1_128_transform(
    const unsigned char *state, size_t state_len,
    const unsigned char *block, size_t block_len,
    const unsigned char *round_key, size_t round_key_len,
    const unsigned char *key, size_t key_len,
    unsigned char *out, size_t out_size);

/* Complete the explicit message chain, with caller-serialized trailers.
 * Zero-pad only a nonempty partial message block. Trailers are exactly 32 or
 * 64 bytes in caller-selected order. Seed from the first block of the combined
 * sequence; return only its final 16-byte state, never the sensitive round key.
 * No production framing is selected. Output may overlap the inputs; failure
 * clears min(out_size,16) bytes. The key must be exactly 16 bytes.
 */
int ozmst285_alg1_128_digest_framed(
    const unsigned char *message, size_t message_len,
    const unsigned char *trailers, size_t trailer_len,
    const unsigned char *key, size_t key_len,
    unsigned char *out, size_t out_size);

#endif
