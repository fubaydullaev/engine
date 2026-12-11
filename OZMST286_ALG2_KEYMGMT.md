# Algorithm 2 numerical EVP key lifecycle

The standalone provider implements generation, numerical import/export,
duplication, comparison, parameter queries and validation for
`OZMST286-ALG2-TEST-RAW` and `OZMST286-ALG2-EXPLICIT-RAW`.
These remain independent experimental interfaces, without assigned production
curve names, SPKI/PKCS#8 encoders, certificate mappings or security certification.

## Numerical domains and key material

The TEST family defaults to the published Annex B example domain. If domain
parameters are supplied, they must completely describe that same domain.
The EXPLICIT family requires complete numerical p, a, b, order, cofactor and
65-byte uncompressed generator parameters. Optional field-type must be
`prime-field`; encoding must be `explicit`. These OpenSSL parameter strings do
not assign a wire/PKI format. Named groups are rejected. The existing domain
policy now uses a 256-bit p, 255..256-bit prime subgroup order and cofactors
1..4. It checks the supplied section 5.2.3 conditions, actual h*q cardinality
through the Hasse bound, excluded special j-invariants/anomalous groups and the
minimum embedding bound 31. See OZMST286_ALG2_DOMAINS.md. The selected p upper
bound does not assign a production curve or claim arbitrary-size field support.

Private scalars satisfy 1 <= d < q. Import derives Q=dG, rejects contradictory
public keys, and validates public points. Import builds a separate candidate;
failure cannot publish a partly populated key. Published keys are immutable.
Domain-only import/generation does not create a private key. Generation samples
a scalar uniformly from 1..q-1 with private randomness and derives its public
point. Parameter generation materializes the supplied or Annex B domain; it
does not search for new elliptic curves.

The generation context owns its domain snapshot. Templates, parameter objects
and previous output keys can be released independently. An invalid generation
configuration clears the saved domain; callers must supply a valid complete
domain before retrying. Start and completion callbacks may cancel without
publishing a key. RNG failures also return no key. Generation uses the provider's
OpenSSL child library context. Child contexts mirror parent fetch properties,
not parent RAND_set_DRBG_type configuration; applications must account for that
when supplying or disabling RNG implementations.

## EVP operations

Use `EVP_PKEY_fromdata` / `EVP_PKEY_todata` with standard
OSSL_PKEY_PARAM numerical names and the requested domain/public/keypair selection.
Public export omits the private scalar. EVP_PKEY_dup owns copied components;
EVP_PKEY_eq and EVP_PKEY_parameters_eq compare numerical values. Full and quick
validation both perform full domain and selected-component checks. Key parameter
queries expose domain values, uncompressed points, private scalar when present,
255 or 256 order bits and a maximum raw signature size of 64 bytes. Security bits are
reported as zero because this prototype does not assert a security strength;
OpenSSL's high-level security-bit getter may also queue its unknown-strength
error when it sees zero.

Existing raw signatures remain r || s, each 32-byte big endian. The raw digest
interface retains its existing 32-byte little-endian integer convention; the
message-digest interface remains separate. This patch does not alter the
signature arithmetic or establish a production encoding profile. EXPLICIT
message signing still needs an explicitly supplied hash S-box.

## Validation

`test_ozmst286_alg2_lifecycle` exercises both families through EVP: generated
Q=dG against a separately reconstructed numerical group, full checks,
public/private export/import and secrecy of public-only export, duplication,
domain-only keys, scalar zero/order and contradictory public-key rejection,
signing with an exported public key after releasing the original key, template
ownership, both cancellation checkpoints, failed-configuration recovery and an
unavailable child-context RNG fetch. The standalone CI helper builds this test
along with the existing scoped corpus. These are API/regression tests, not new
official standard vectors, a constant-time proof or upstream acceptance.
Recorded validation of code 9b56c29: 23 scoped CTests pass on Windows/OpenSSL
3.6.0 and native Linux/OpenSSL 3.5.9; the lifecycle test passes 80 checks. Three
selected lifecycle/signature CTests also pass under native ASan/UBSan with leak
checking. Dependency libcrypto is not instrumented. Four CI harness safeguards
pass on both platforms. No hosted workflow was run or source pushed.

## Signing RNG library context (2026-11-30)

Algorithm 2 raw and message signing now select the provider's child library
context for the secure BN context and private nonce RNG. The core entry point
`ozmst286_alg2_sign_ex` accepts an explicit OSSL_LIB_CTX; the existing
`ozmst286_alg2_sign` remains a wrapper using the current thread's default.
A failed selected-context RNG never falls back to another context. Existing
output-alias rejection and clear-on-signing-failure rules are unchanged.

A regression imports a key into a healthy explicit provider, switches only the
test thread's default to a context with unavailable DRBG fetches, confirms that
unrelated default RNG fails, then signs and verifies through both numerical
families. It exercises raw EVP signing and streaming message finalization with
size queries/context copying. Before the fix, raw EVP signing failed because it
used that unrelated default RNG. Direct core tests additionally verify failure
and cleared r/s for an unavailable explicit RNG, legacy default-context behavior
and successful explicit-context signing while the default is unavailable.

These are derived context-isolation/failure tests, not official algorithm vectors
or a certification of constant-time behavior. Parent context RAND configuration
is not claimed to mirror into provider child contexts. The source/profile and
full-platform gates elsewhere remain open.
