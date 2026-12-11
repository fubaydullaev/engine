# Experimental O‘zMSt 286 algorithm 1 OpenSSL BIGNUM core

`ozmst286_alg1.c/.h` independently implements the integer signature algorithm
from the supplied PDF, internally labelled O‘z DSt 1092:2009, sections 5.1.3,
5.2.2, 6.2 and 6.3. Both no-session and explicit R1/session-y1 modes are supported.
This file documents the C arithmetic core using libcrypto. The separate
[OZMST286_ALG1_EVP.md](OZMST286_ALG1_EVP.md) documents its new explicit BE EVP
adapter; the existing algorithm 2 interface is unchanged.

Construct an opaque domain with `ozmst286_alg1_domain_new(p,q,R,g)`; it owns copies.
Free it with the matching domain_free function. Structural checks require ranges,
q dividing p-1 and the generator's q-order relation. They do not certify primality,
exact order for arbitrary composite q, approved strength or production parameters.
Annex A's 1021-bit p is a numerical example, not a software production default
under the source's p>2^1023 requirement. The permitted u=1 case requires public g;
that mode choice remains the caller's responsibility.

`ozmst286_alg1_public_key` computes y,z. `ozmst286_alg1_sign_nonce` starts at
section 6.2 step 3 with a positive explicit nonce. It returns 1 for success,
-1 when the equations require advancing k, and 0 for invalid input/error.
`ozmst286_alg1_sign` includes the complete integer hash/retry flow and an explicit
finite attempt bound, returning 1/0. The callback receives the exact unreduced
integer m+(1+mR)c and returns a nonnegative <=256-bit integer. Zero hash advances
c by two. Equation retries increment k modulo p and return to step 3, including
wrap through zero without rehashing. Callback failures and attempt exhaustion
fail the whole operation.

No nonce-hash integer byte encoding, hash parameter set or keyed-hash default is
selected. In both signing APIs control/session must either both be NULL or both
be non-NULL. All writable BIGNUM outputs must be distinct and cannot alias any
input. Invalid/aliased output arguments are rejected without changing any object;
once argument validation succeeds, later failures and retry results clear all
writable outputs. Results are staged in temporaries; allocation/copy failure does
not expose a partially valid signature. Callers allocate/free their own outputs.

`ozmst286_alg1_verify` returns 1 only for valid signatures. It enforces canonical
positive r<p, s<q, nonzero r mod q, valid digest range and nonidentity q-subgroup
key/session values. This is stricter than the source's bit-length-only check.
No DER, PKCS8/SPKI/CSR/PFX, equal-width DSA encoding, wire format, production OID
mapping or EVP factory is supplied by this core. The separate EVP adapter supplies a clearly named prototype digest/nonce
encoding choice. It does not establish production ASN.1/PKI mappings; this core
alone must not be represented as full provider/standards completion.

Signing uses a secure BN context and clears owned temporary memory on teardown. Domain
construction now also requests secure scratch storage while processing R/g.
The dedicated `test_ozmst286_alg1_secure` runs the same 40-case corpus and contract
checks with an explicitly initialized OpenSSL secure heap, then verifies that
all secure allocations were released. Secure-heap initialization success does
not guarantee OS page locking; generic arithmetic remains variable-time.

The p/q domain components use ordinary allocations. R and g may be secret in
source-defined modes, so owned R/g copies request secure BIGNUM allocation and
use clear-free on every destruction/error path. Secure-heap availability remains
an OpenSSL/application configuration choice. Arithmetic, modular inverses and generic
exponentiation remain variable-time; secure allocation does not establish
constant-time behavior or guarantee all internal runtime copies are erased.
This prototype has not received side-channel/security review or production
certification. No independently verified 2024 edition or upstream acceptance is
claimed. Source standards PDFs are not redistributed.

Validation: GCC 15.2/OpenSSL 3.6 on Windows passes strict C90 Wall/Wextra/Werror
compilation and the CMake/CTest target `test_ozmst286_alg1`. Its required shared
40-case corpus matches the Python reference and both Bouncy Castle ports. It also
checks domain ownership, published Annex A values represented by that corpus,
all four equation-retry branches, exact callback input, hash-zero c+=2, modulo-p
retry wrap, callback failure/negative/oversize outputs, attempt bounds, malformed
inputs, output clearing and input/output alias rejection. Digests, signatures and
session values altered from every valid case are rejected. Session cases are
derived regressions, not published session vectors; tiny retry domains are
arithmetic-only. The C test's corpus parser requires exactly 40 records and strict
field/hex validity.

The canonical LF corpus `test/ozmst286-alg1.vec` has SHA-256
`b452db7a6db8bce736ab5a56cd183bb4829c33ad4d0adec52f8071dd6e90ea25`.
It is generated by the independent review packet's
`reference/generate_ozmst286_alg1_corpus.py`. Compile manually with:

```
cc -std=c90 -Wall -Wextra -Werror ozmst286_alg1.c test_ozmst286_alg1.c -lcrypto -o test-alg1
./test-alg1 test/ozmst286-alg1.vec
```

The full provider CMake project requires OpenSSL >=3.4; building this isolated
BIGNUM-only core against another compatible libcrypto does not establish provider
compatibility with that version. Native Linux/sanitizer validation is recorded
separately when observed.

## Native Linux core validation

Fresh committed-source export `4fbc2d2` passes GCC 11.4 strict C90 compilation on
Ubuntu 22.04 x64, all 40 shared cases and contract checks, and a separate build
with AddressSanitizer/UndefinedBehaviorSanitizer (leak detection and halt-on-error
enabled). Three altered/truncated/malformed corpus subprocesses reject with the
expected status and diagnostic. Source/corpus hashes are recorded by the runner.

This run links the isolated BIGNUM core to the system OpenSSL 3.0.2 libcrypto.
It does not build/load the full provider (whose CMake requirement remains >=3.4),
and the system libcrypto itself is not sanitizer-instrumented. This is scoped
memory/undefined-behavior evidence, not a security or side-channel audit.

Reproduce with `interop/linux-ozmst286-alg1-core-check.sh [provider-source-root]`
from the separate review packet. Observed temporary root:
`/tmp/ozmst286-alg1-core.e9jRhx`; temporary retention is not guaranteed. The runner
exports the current committed source into a new directory rather than depending
on previous Linux provider builds.


Secret-domain cleanup follow-up: `848f4b0` stores potentially secret R/g in
secure-requested BIGNUMs and clear-frees them on every domain destruction/error
path. Windows strict C90/CTest and fresh Linux normal/ASan/UBSan/three malformed
corpus checks pass after the change. Updated Linux root:
`/tmp/ozmst286-alg1-core.7cAZeG`; source SHA-256
`07bae38ddc34d3fd4f8fb16001b4457e7baeeb63ed3af4f0d2130009c179e6c6`.
This improves cleanup; it does not establish constant-time behavior or guarantee
that an application has configured an OpenSSL secure heap.
