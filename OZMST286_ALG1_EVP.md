# Experimental algorithm 1 EVP interface

`OZMST286-ALG1-EXPLICIT-BE` is a local prototype key-management/signature name in
`ozmstprov`. It exposes the independently written O‘z DSt 1092:2009 algorithm 1
core through OpenSSL EVP. The source PDF is internally 2009 despite its supplied
2024 filename. No production OID, normative wire profile or upstream acceptance
is implied by this interface.

## Explicit transport/profile choices

- Raw input is exactly 32 bytes interpreted as an **unsigned big-endian digest
  integer**, without reduction. This differs from the existing algorithm 2
  prototype's little-endian digest transport.
- Let P=ceil(bitlength(p)/8), Q=ceil(bitlength(q)/8). A no-session signature is
  `r[P] || s[Q]`; session mode appends `y1[P]`. Every component is unsigned,
  fixed-width big-endian. No DER, length prefix or equal-width DSA convention is
  used. Verification checks exact total length and canonical integer ranges.
- Signing requires a caller-supplied 128-nibble `ozmst-sbox` and the explicit UTF-8
  option `ozmst-nonce-encoding = BE-MINIMAL`. No S-box or encoding default exists.
- The nonce hash is OZMST285-ALG2-EXPLICIT with that table. The exact unreduced
  integer m+(1+mR)c is encoded in minimal unsigned BE; zero is a single zero byte.
  The 32 hash output octets are interpreted as an unsigned BE integer k. The core
  implements all hash-zero/equation retries, bounded at 128 attempts.
- Streaming message operations accept only the explicit digest name
  `OZMST285-ALG2-EXPLICIT`. They use the supplied table and interpret its 32 output
  octets as the same BE digest integer. The same table is used for the nonce hash.

These are **deliberate prototype encoding choices**, not assertions that the source
mandates these octet conventions or that they match a production PKI ecosystem.
The integer callback core remains available independently of this adapter.
The EVP adapter currently supports the unkeyed algorithm 2 hash profile; keyed
special-hardware/hash-algorithm-1 adapters remain separate work.

## Key import and parameter export

Use `EVP_PKEY_CTX_new_from_name(...,"OZMST286-ALG1-EXPLICIT-BE",...)`,
`EVP_PKEY_fromdata_init` and `EVP_PKEY_fromdata`. All numerical parameters are
OSSL_PARAM unsigned BNs (use OSSL_PARAM_BLD_push_BN for portable native-endian
packing), with these names:

| Parameters | Meaning |
| --- | --- |
| ozmst-p, ozmst-q, ozmst-R, ozmst-g | Required explicit domain |
| ozmst-x, ozmst-u | Both required for private/keypair import |
| ozmst-y, ozmst-z | Both required for public import; optional with a private pair |

Private import derives y,z. If supplied public values disagree, import fails.
Partial pairs, wrong types/sizes, invalid ranges, non-prime p/q and non-subgroup
public values fail. Resource bounds: p is 256..4096 bits; q is 255..256 bits.
q must divide p-1; g must have the q-order relation. Prime/order checks are not
production domain approval. Annex A's 1021-bit p is a numerical test fixture, not
a software production default under the source's p>2^1023 requirement. u=1 is the
source's public-generator special case; callers must use it only in that mode.

Keys own their input values. Import is transactional. Key duplication, validation,
matching and explicit-parameter export/todata are supported. Private fields are
exported only when the selection includes private keys; public-only export omits
x/u. **Domain selection exports R/g as well as p/q.** Standard EVP public-key
selections include domain parameters. Because R/g may be secret in source-defined
modes, treat such explicit-domain exports as sensitive; this is not a public
SPKI/certificate representation for private-domain protocols.

R/g/private/control copies request secure allocation and are clear-freed; the
application's secure-heap configuration still controls allocator availability.
Metadata reports p bits, a conservative unknown security strength (0), and maximum
signature size 2P+Q. OpenSSL may report an unknown-security-bits diagnostic for the
zero strength query. Scalar/key-pair generation within an explicit domain is
described below. Numerical domain generation is now described in OZMST286_ALG1_DOMAIN.md. No
decoder/encoder, ASN.1/PKCS8/SPKI, CSR,
certificate, PFX or production key-store mapping is supplied in this milestone.

## Signing and verification options

Options at EVP_PKEY_sign_init_ex / verify_init_ex or DigestSignInit_ex /
DigestVerifyInit_ex:

| Option | Type / behavior |
| --- | --- |
| ozmst-sbox | octet string, exactly 128 values in 0..15; required for signing/message hashing |
| ozmst-nonce-encoding | UTF-8 string BE-MINIMAL; required for signing |
| ozmst-session-mode | integer 0 or 1; absent on a fresh context means mode 0 |
| ozmst-control | unsigned BN R1; required in mode 1, rejected when supplied in mode 0 |

Raw verification needs no nonce table/encoding. Mode 1 still requires R1.
Raw context option updates are transactional; a failed update preserves the old
configuration. Streaming options are frozen after message initialization, so
message hashing and nonce hashing cannot silently use different tables. Supply
all message options at initialization. Invalid/reinitialized contexts cannot sign
using stale configuration; a failed initialization clears its prior state. The standard EVP NULL-key/NULL-
digest reinitialization shorthand retains the existing owned key and previously
explicit digest/profile choices. NULL or empty option arrays reuse that profile;
no S-box, nonce encoding or key is invented for an unconfigured context.

Signature context duplication owns independent key/configuration/message state.
Size queries do not consume the hash. Raw signing and ordinary EVP message final
calls support output-capacity retry. OpenSSL's FINALISE flag consumes its outer
message context on a non-query final call, including failure; reinitialize after
that failure. This matches the upstream 3.6 EVP lifecycle implementation rather
than promising retries that its outer context rejects. Under default EVP behavior,
finalization duplicates the context; repeated final calls produce the same result.
See upstream source:
https://github.com/openssl/openssl/blob/openssl-3.6.0/crypto/evp/m_sigver.c

Raw operations use EVP_PKEY_sign / EVP_PKEY_verify. Streaming operations use
EVP_DigestSignUpdate/Final and EVP_DigestVerifyUpdate/Final. Wrong digest names,
missing profile inputs, malformed controls/keys/signatures, wrong prehash sizes
and modifications are rejected. Signature output is staged and not partially
written on a failed operation. Secret arithmetic remains variable-time; secure
allocation, negative tests and sanitizer results do not constitute a side-channel
or security review.

## Validation

Windows GCC 15.2/OpenSSL 3.6 passes ten selected provider/core CTests. The new
provider test checks all 40 shared integer fixtures in both modes, exact prototype
signature framing, deterministic nonce encoding against a separately calculated
hash input/core signature, raw/message interoperability, key round-trip/duplication,
private-field omission from public export, invalid keys and option changes,
missing table/encoding, size queries/capacity retry, context copies, wrong digest,
streaming reinitialization/empty message and finalization behavior. Existing
algorithm 2/digest/cipher/MAC integration tests still pass. Native Linux validation
is recorded separately after its run completes.

The common corpus SHA-256 remains
b452db7a6db8bce736ab5a56cd183bb4829c33ad4d0adec52f8071dd6e90ea25.
Annex A supplies only a no-session example; session cases are derived regressions.
This is prototype provider support, not full 2024 conformance or production PKI
interoperability. OZMST286_ALG1.md records the independent core and source limits.


Cross-library prototype oracle: the independent review packet's
`Ozmst286Alg1BeOracle.java` computes the exact BE-MINIMAL nonce hash and signatures
using BC Java's digest and integer signer implementations. All 40 derived profile
records match the EVP adapter's nonce and complete signature octets on Windows,
checked with `test_ozmst286_alg1_provider <oracle-file> --be-oracle`. The ordinary
Annex/derived corpus remains separate. A second valid S-box changes the generated
signature and verifies; invalid table changes leave the old raw profile intact.
The profile oracle is derived validation, not an official vector or production
ASN.1 profile.


## Native Linux and sanitizer validation (2026-11-24)

Fresh committed-source export `6b34820` passes all ten selected provider/core
CTests on Ubuntu 22.04 x64/GCC 11.4 against an isolated OpenSSL 3.5.9. The source
archive was checked against its official release SHA-256:
`603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a`.
No system OpenSSL replacement or gostprov runtime dependency is used.

The same native adapter matches all 40 independent BC Java BE-profile nonce and
signature records exactly. Four modified signature/nonce/truncated/malformed
oracle subprocesses reject with the expected exit status and diagnostic. A
separate ASan+UBSan build with leak detection passes both new algorithm 1 core/
provider CTests and all 40 independent oracle cases. The linked libcrypto itself
is not instrumented; this is scoped memory/undefined-behavior evidence, not a
security or side-channel audit.

The native refresh script also passes ten CTests and the existing independent
192-case cipher algorithm 1 reference/EVP comparison in both directions. The
older cipher cases are separate from signature coverage and must not be summed
as new official vectors. Full upstream/perl CI was not run (Test2::V0 is absent).

Reproduction in the review packet:

```
bash interop/linux-provider-check.sh [provider-source-root]
bash interop/linux-ozmst286-evp-profile-check.sh <completed-provider-work-root>
bash interop/linux-ozmst286-evp-sanitizer-check.sh <completed-provider-work-root>
```

Observed root `/tmp/ozmst-provider-linux.ceRS5N`; temporary retention is not
guaranteed. Existing installations can use the updated
`linux-update-provider-check.sh`. New profile oracle SHA-256:
`ec5bdd6a0efc08855aaa342d920becdc7aae980ca1066ddd2686c6517ef3a326`.
Native EVP source/test hashes are recorded by the profile runner. Current
production-profile, generator/encoding/storage, keyed-hash and security-review
gates remain open.


## Explicit-domain EVP key generation (2026-11-24)

EVP_PKEY_keygen_init / EVP_PKEY_generate now support both source section 5.2.2
forms within a fully specified, validated imported domain. Supply ozmst-p,
ozmst-q, ozmst-R and ozmst-g as unsigned BIGNUM parameters plus the mandatory
UTF-8 ozmst-generator-mode value PUBLIC or PRIVATE. PUBLIC fixes u=1 (z=g);
PRIVATE independently samples u. Both sample x uniformly in [2,q-1], and PRIVATE
samples u in [2,q-1]. No production parameter set, domain-parameter generation,
ASN.1 or key store is supplied by this interface. Security metadata remains zero.

The private DRBG uses the provider's library context through BN_CTX_secure_new_ex
and BN_priv_rand_range_ex over q-2, adding two without modulo reduction. Every
randomness result is checked. Secret BIGNUMs and staged keys are clear-freed on
failure/cancellation; successful key objects retain the existing cleanup contract.
This is not a constant-time claim. OpenSSL controls its DRBG/rejection behavior;
the BC sampler's explicit 128-draw bound is not an EVP parameter.

Generation options update atomically: unknown, duplicate, wrong-type, oversized,
private-scalar, incomplete-domain, invalid-mode and invalid-domain inputs fail.
Updates may replace domain fields only if a complete validated domain results;
a mode-only update may precede or follow a complete domain. Generation fails
until both are configured. Reusing a context generates fresh keys. Template-based
keygen copies only the domain, retains no template scalars and still requires an
explicit mode; its source key may be freed before generation. EVP_PKEY_paramgen now has a separate explicit numerical-domain interface,
described in OZMST286_ALG1_DOMAIN.md. Scalar key generation continues to operate
inside an imported or previously generated domain.

Progress callbacks run before randomness and before publishing the derived key.
Cancellation at either stage returns no key. An isolated-library-context test
makes the private DRBG unavailable, checks failure without global fallback, then
restores the context's properties and verifies recovery. Malformed parameter
updates preserve the preceding explicit domain/mode.

All ten selected Windows CTests pass, including both modes/session controls,
scalar ranges, fresh keys, public z=g, public-only verification, changed-signature
rejection, freed-template ownership, atomic update failures, callback cancellation
and isolated DRBG failure/recovery. With --keygen-output <path>, the provider test
emits 40 newly generated test pairs in the shared integer-corpus format. Independent
BC Java recomputes their public values, nonce hashes and full signatures; all 40
match on Windows. These ephemeral generated test keys are not production material
or official standard vectors. Fresh native provider export a334c0d also passes all ten selected CTests against
the previously checksum-verified OpenSSL 3.5.9 installation. All 40 common Java
profile records match and four malformed oracle subprocesses reject precisely.
Forty newly generated Linux key pairs also match independent BC Java public
values, nonce hashes and full signatures.

A separate ASan+UBSan/leak-detection build passes both algorithm 1 CTests and the
40-case profile oracle, including the generation/cancellation/DRBG-failure paths.
Follow-up 57c8235 strengthens duplicate-option and padded oversized-value tests
and checks unsupported paramgen; the final provider integration test passes on
Windows and native normal/sanitized Linux. Provider implementation bytes are
unchanged between those revisions and were compared before the final native test.
Libcrypto itself is not instrumented. These checks are not a side-channel audit.

Observed native root: /tmp/ozmst-provider-keygen.q9WyBA. Final implementation/test
SHA-256 values:

- ozmst_prov_signature_alg1.c: 431a8c93c0930f6fd039d1964b7d040eaf78b72f46102c46dabfbbe2a43f02b1
- test_ozmst286_alg1_provider.c: 1dfb843057845a6824e8ea0377a71534e6ca6860a64a9d356c36e3b7bf50d256

Reproduce a fresh provider export/build with the review packet's
linux-provider-keygen-check.sh <built-provider-root> <native-jdk-root>
<BC-Java-classes>, then linux-ozmst286-evp-sanitizer-check.sh on its returned root.
The first helper reuses the supplied isolated OpenSSL installation, records the
provider revision and compares newly generated test output with Java. It does
not install or replace system libraries. Numerical domain generation is now documented in OZMST286_ALG1_DOMAIN.md;
repository-contained scoped CI is documented in ci/ozmst/README.md. Broader CI,
production PKI/storage, keyed-hash profiles and security review remain open.

Public API contracts consulted: [provider key management](https://docs.openssl.org/3.5/man7/provider-keymgmt/)
and [private BIGNUM randomness](https://docs.openssl.org/3.5/man3/BN_rand/).
