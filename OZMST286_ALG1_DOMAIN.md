# Experimental algorithm 1 numerical domain generation

The independent bounded C core and EVP parameter generator satisfy numerical
constraints from supplied 1092:2009 sections 5.2.1–5.2.2. Its supplied filename
is 286-2024. Prime sampling is a disclosed implementation choice, not a sampling
algorithm prescribed by that source or an approved production parameter set.
No production OID, ASN.1, PKI, hardware or keyed-hash profile is established.

## C core

`ozmst286_alg1_generate.h` defines an explicit configuration, byte-RNG callback,
optional progress callback, status codes and an owned complete result. Software
policy requires 1024..4096 p bits; special-hardware numerical policy allows
256..4096 p bits. q is 255 or 256 bits, with p strictly wider. All resource limits
must be positive: at most 65536 total candidates, 65536 modulus candidates per
order and 4194304 physical RNG calls. There are no implicit policy/RNG/limits.

Uniform rejection sampling masks unused bits and counts every raw RNG call,
including rejected and singleton-interval samples. Exact-width odd q candidates
and complete p=2tq+1 cofactor intervals are used. Small intervals are sampled
without replacement; bounded per-order exhaustion resamples q. Trial division
precedes 64 caller-sampled Miller–Rabin bases. R is sampled in [1,q-1]; natural h
in [1,p-1] rejects singular images. The multiplicative isomorphism derives g;
identity/invalid q-order results reject. Reference Python uses independent binary
parametric powering and matches complete outputs and counters for both policies.

The configuration is snapshotted before callbacks. Limits, RNG errors,
cancellation and allocation/arithmetic failures return NULL with distinct status
codes and no partial result. The result owns p/q/R/g/h/cofactor and counts; free
it with ozmst286_alg1_generated_free. R/g/h can be sensitive. Temporary byte
buffers cleanse on every exit; BIGNUMs and partial results clear-free on failure.
Secure-requested allocation does not establish protected memory if the host has
not configured a secure heap. Arithmetic remains variable-time and needs review.

The core RNG callback must fill its requested bytes and return exactly 1;
other results fail. No fallback source supplies generation entropy. Optional
progress receives candidate/draw counts, can cancel before randomness or before
return, and cannot publish a partial result. The progress callback's exact-one
success convention is documented in the C header; the EVP bridge normalizes its
framework callback's nonzero success result.

Under independent uniform bases the MR composite-acceptance bound is 2^-128 per
candidate; it is not an overall generation bound. A union bound over 65536
candidates is at most 2^-112. This is not a primality certificate, approved
security strength, constant-time implementation or production certification.

## EVP parameter generation

Use EVP_PKEY_paramgen_init on OZMST286-ALG1-EXPLICIT-BE, then set every option:

| Parameter | Type | Required value/range |
| --- | --- | --- |
| ozmst-p-bits | int | 1024..4096 software, 256..4096 special-hardware numerical |
| ozmst-q-bits | int | 255 or 256, smaller than p bits |
| ozmst-module-policy | UTF-8 | SOFTWARE-HYBRID-HARDWARE or SPECIAL-HARDWARE |
| ozmst-max-candidates | unsigned int | 1..65536 |
| ozmst-max-modulus-candidates | unsigned int | 1..65536 per order |
| ozmst-max-random-draws | unsigned int | 1..4194304 |

Missing options fail generation. Explicit partial configuration is accepted;
a complete configuration must validate before an update commits. Updates are
atomic; unknown/duplicate, wrong-type, invalid-policy/size/limit and private-key
inputs reject. No template or pre-existing domain implicitly supplies generation
options. Resource failures report a recoverable provider generation error with
the core status; no fatal flag is raised for ordinary exhaustion.

EVP generation uses RAND_priv_bytes_ex in the provider library context. Isolated
context failure/recovery tests rule out fallback to the process-global DRBG.
Callbacks support cancellation and reuse. Returned parameter objects contain only
p/q/R/g; h/provenance and private/public key scalars are not exported by EVP.
Existing explicit-domain key generation accepts a generated parameter object as
a template, with a separate mandatory PUBLIC/PRIVATE key-generator mode. Raw and
message signing then require their existing explicit table/nonce profile.

Numerical SPECIAL-HARDWARE bounds provide no physical module or required 256-bit
keyed hash. The parameter object is numerical; callers must retain their module
and protocol policy separately. No automatic hash/nonce/encoding profile is chosen.
Metadata still asserts zero approved security strength. This adds in-memory EVP
objects/OSSL_PARAM export, not production DER/PEM/CSR/certificate/PFX support.

API contracts consulted: [provider key management](https://docs.openssl.org/3.5/man7/provider-keymgmt/)
and [private randomness](https://docs.openssl.org/3.5/man3/RAND_bytes/).

## Validation

Eleven selected Windows CTests pass. The new core target matches both controlled
reference traces and covers raw rejected samples, exact counts, configuration
mutation during callbacks, resource/RNG failures, early/final cancellation and
fresh system-RNG software domains. Independent BN_check_prime accepts generated
p/q and the integer domain API validates group structure. Three altered-expected,
truncated and malformed entropy traces reject with expected status/diagnostics.

EVP tests cover missing/full/partial configuration, atomic invalid updates,
recoverable limits/cancellation, private-DRBG context failure/recovery, fresh
parameter reuse, both numerical policies, parameter-only exports, both key modes
and raw/message signatures from software-domain templates. Final provider checks
also pass after error/bridge refinement. Fresh native Linux export 3dab02e007e3871abd428dc107f8f1294d736f36 also passes
all eleven CTests against the previously verified isolated OpenSSL 3.5.9 prefix.
Both reference entropy traces and three corrupted-trace subprocesses pass their
expected success/rejection checks. The existing 40-case Java BE-profile oracle,
four malformed-profile subprocesses and 40 fresh key-pair comparisons with Java
also pass after the generator addition.

A separate ASan/UBSan/leak-detection build passes the arithmetic, generator and
EVP integration CTests and all 40 common profile cases. Three malformed domain
traces also reject with expected diagnostics and no sanitizer errors. Libcrypto
itself is not instrumented. The failure/cancellation/configuration-mutation paths
are included; this remains scoped memory/UB evidence rather than a security audit.

Observed native root: /tmp/ozmst-provider-keygen.fvte1d. Source export and hashes
are recorded by the updated profile/key-generation scripts in the review packet.
linux-provider-keygen-check.sh reuses a verified isolated prefix and exports a
fresh provider source; linux-ozmst286-evp-sanitizer-check.sh includes the new
generator target and its malformed-trace checks. No system OpenSSL is replaced. Broader version/CI, security review, production
profiles and upstream acceptance remain open.
