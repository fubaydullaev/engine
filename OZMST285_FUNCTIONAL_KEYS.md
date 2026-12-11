# Functional original-key validation and bounded construction

Updated 2026-11-25. This implements an explicit functional policy for the actual
algorithm 1 mixing maps, not normative DIA/profile approval or a conformance
certificate. C, Java, C# and Botan implement the same explicit functional policy.

## Source distinction and mathematical basis

The supplied 285-named PDF is internally O'z DSt1106:2009; the user confirmed
that source edition. Section 5.1.2 requires a bounded even second element and
invertibility of the square key parts, then describes a nonzero determinant of
their DIA transformations. The supplied text does not unambiguously define a
complete general DIA-key-generation profile. The known first/second-R conflict
is documented in OZMST285_R_SOURCE.md.

Over a ring, nonzero determinant and invertibility are different properties.
For Z/(2^b), a matrix is invertible precisely when its determinant is odd, or
when its reduction modulo 2 has full rank. Adjugate multiplication proves
sufficiency of a unit determinant; multiplicativity proves necessity. See the
[official Sage matrix reference](https://doc.sagemath.org/html/en/reference/matrices/sage/matrix/matrix0.html),
which distinguishes invertibility and nonzero determinants over non-fields.

We do not import an undefined DIA transform from another standard. Instead,
section 6.2.3 defines an unambiguous linear operator H -> Aralash(H,K) for each
4x4 half, represented on 16 state elements. The independent Python reference
assembles its integer coefficients symbolically; C applies the equations to
basis vectors and row-reduces the resulting GF(2) matrix; the Java/C#/Botan ports
apply the same literal source equations. These independently
formulated constructions agree. The 4-dimensional diagonal-subspace operator
is reported separately, not labelled as an authoritative DIA definition.

The published Annex key provides a concrete counterexample to using a nonzero
4-dimensional determinant alone as an invertibility certificate:

| Half | Diagonal-subspace determinant mod 256 | Full mixing determinant mod 256 | Full mixing rank over GF(2) |
| --- | --- | --- | --- |
| Left | 28 | 0 | 11 |
| Right | 8 | 64 | 13 |

Its second-byte R=110 is in range. Nonzero input half-states
80000000800000000000000000000000 (left) and
00800000008000000000000000000000 (right) are each mapped to zero modulo 256 by
the corresponding actual mixing map. The tests verify these witnesses against
the independent arithmetic. This establishes non-invertibility of those maps;
it does not establish a break of the complete hash. Existing explicit Annex
prototype paths remain available and unchanged.

## Implemented policy

For element_bits=4 (16 packed key bytes) or 8 (32 bytes), the helper requires:

- literal SECOND-element R even and in 4..10 / 10..120 respectively;
- each actual 16x16 mixing map to have GF(2) rank 16, hence be invertible over
  the relevant power-of-two ring.

For nibble keys, the second element is the LOW nibble of key[0], with high-
nibble-first 4x8 row-major packing. These checks are a stronger functional
criterion, not a silent reinterpretation of the source's nonzero wording.
Complete normative key/DIA interpretation still needs authoritative resolution.
The helper does not approve production parameters, OIDs, security strength,
hardware profiles, message framing or PKI bindings.

## C API and construction

ozmst285_alg1_key_check(key,key_len,element_bits,optional_report) returns 1 for
this functional policy, 0 for a rejected key, -1 for invalid API input. It
reports only R-range status and the two mixing ranks, not exact determinants.
Reports contain key-derived information and should not be logged for real
secret keys. Report storage must be disjoint from input/output. Owned element
and elimination scratch is cleansed; no CPU/caller-copy erasure claim is made.

ozmst285_alg1_key_generate takes explicit element_bits, max_attempts in 1..65536
and a caller-supplied trusted cryptographic RNG. There is no default RNG, seed
or implicit production policy. Every full-key entropy request counts as one
attempt, including a rejected R and a partially populated RNG failure.
The optional attempt output must not alias key/output storage.

Construction samples full candidates, then maps the R element without bias:
four nibble R values each have four preimages; the 56 byte values use residues
below 224 (four preimages each) and reject the remaining 32. Candidates with
non-invertible mixing maps are rejected. This disclosed bounded construction
is not a prime/key generation procedure prescribed by the source. Its uniform
accepted-subset property assumes uniform independent entropy from the caller.
No key-length-to-security-strength equivalence is asserted.

Success writes exactly 16/32 key bytes and leaves extra capacity untouched.
Invalid configuration, RNG failure or exhaustion returns a distinct status,
clears the bounded output key area and returns no partial candidate. Candidate
scratch is scrubbed on all exits. The output key remains the caller's secret
working storage. Constant-time behavior and broader security review remain open.

Generated 256-bit-form keys must be used with the explicit CLAUSE_SECOND_R
interpretation; the historical Annex-first alias is not selected automatically.
Generated nibble keys work with the explicit 128-bit raw kernel. The latter is
still not a complete message hash/MAC or a 256-bit keyed-hash binding.

## Independent evidence and observed validation

The reference uses exact Bareiss determinants with checked divisions, validates
small cases against independent permutation expansion, and checks 16x16 results
against modular field elimination. Constructive and generated accepted keys
have verified two-sided inverses modulo 16/256. Source-equation coefficient
assembly matches the literal mixing implementation; explicit nonzero Annex
annihilators verify the failure case independently.

The public deterministic TEST corpus includes 145 key reports and two controlled
three-draw generation traces. SHA-256:
828f5ae76cfd071740d13befe7ee313ed31e60139a943de83f0f7ad3f22c01b3.
This is derived test data, not official vectors or production key examples.

Windows passes all 16 selected CTests, six independent-reference methods and
five mandatory C/reference methods. Fresh native Linux/OpenSSL 3.5.9 passes the
new static-target CTest, all eleven reference/comparison methods and 8,360 native
conditions. ASan/UBSan with leak detection passes the same standalone conditions;
libcrypto is uninstrumented. Exhaustive R preimage/rejection checks, actual OS/
OpenSSL RNG generation, invalid configuration before entropy, typed failures,
output canaries and existing 128/256 arithmetic integration pass. Four altered-
acceptance/generated-output/truncated/malformed corpus processes reject precisely
on Windows and in each native normal/sanitized path. Counts overlap and must not
be summed as independent official vectors. No full project CI or security audit.

Validated C code: 529848ba03a531405d55c7aa257737f33eed7b47.
Fresh native root: /tmp/ozmst285-functional-key.zmu4TA (temporary).
Build target: ozmst285_alg1_key_core; test target: test_ozmst285_alg1_key.
Reference modules: ozmst285_key_validation.py and generate_ozmst285_key_corpus.py.
The comparison runner requires OZMST285_KEY_CORE and fails rather than skipping
if missing. Reproduce with linux-ozmst285-functional-key-check.sh <OpenSSL-prefix>
and check_ozmst285_key_rejections.py <test-binary> <fixture>.

All source/fixture hashes are in interop/ozmst285-functional-key-validation.json.
Native high-level validated-key adapters, normative DIA/key
resolution, full 128-bit trailers, production profiles/PKI, other roadmap tracks,
full CI/security and upstream acceptance remain open. No Styx code was used or
changed and no external message or PDF publication was performed.

## Java, C# and Botan helper contracts

Java OZMST285Algorithm1KeyGeneration and C# OzMSt285Algorithm1KeyGeneration
provide explicit ElementWidth, immutable Report, inspect/Inspect, and
bounded generate/Generate with the caller's SecureRandom. Nibbles128/Bytes256
(or Java NIBBLES_128/BYTES_256) select exact packed lengths 16/32. Both use the
same unbiased R sampling and actual mixing-map criterion described above.
Invalid width/length/configuration rejects before entropy. Every whole-key draw
counts, including range rejection. GenerationLimitException reports the consumed
attempt bound; RNG exceptions propagate unchanged after candidate cleanup.
Java checks a zero-asserted-strength KEYGEN constraint before consuming entropy;
no unavailable equivalent .NET constraint framework is invented.

Managed Result owns a cloned key and exposes caller-owned copies through getKey/
GetKey. close/Dispose clears owned storage, is idempotent, and further key access
throws. These operations synchronize on the result. The caller must clear each
returned copy when finished. Candidate and matrix scratch arrays are cleared in
finally blocks on success, rejection, exhaustion and exception. Managed/runtime,
RNG and caller copies are outside that limited guarantee; no constant-time claim.

Botan internal ozmst285_alg1_key.h provides explicit OZMST285_Alg1_Key_Width,
inspect_ozmst285_alg1_key and generate_ozmst285_alg1_key. The report contains
r_in_range and both ranks; functional_valid() combines them. The generated key
uses secure_vector storage and owns its bytes, with attempts separately stored.
OZMST285_Alg1_Key_Limit reports the exhausted bound. Secure allocator-backed
candidate, unpacked values and elimination arrays clean up through RAII on all
exits. RNG exceptions propagate; callers retain responsibility for their own
copies. No runtime OpenSSL dependency is introduced.

These helpers do not change historical Annex digest aliases, force this policy
on existing hash constructors, supply a full nibble message hash, define a new
keyed-hash binding, or certify normative DIA/profile conformance. They are an
explicit opt-in functional policy for independently testable source equations.

Windows Java passes 62 selected methods (five new). C# passes 57 selected tests
(four new, with existing GOST coverage). Botan passes 5,525 selected assertions
(1,845 new), plus 750 overlapping block assertions. Every port checks 145
independent reports and both three-draw traces. Managed tests additionally verify
caller-copy ownership, disposal and retained candidate cleanup on success,
exhaustion and partial entropy failure. Exhaustive nibble/byte preimages, invalid
configuration before entropy and fresh entropy generation pass across all three.
Java and Botan each reject altered report, altered generated output, truncated
trace and malformed hex corpus processes on Windows with exact status/diagnostic.
Counts overlap and are not official vectors, full CI or a security audit.

Validated code revisions:

- Java: b243c808d06333471b68fed4ffbf6d3ce6968ae9.
- C#: d60b9e15276691c63d3b054926678d80f897ab76.
- Botan: 7d003d2e8162d86c9ec14fdaf7c43413d28d208c.

Reproduction: linux-java-functional-key-check.sh <managed-root> <built-Botan-root>
<provider-root>, linux-dotnet-functional-key-check.sh <managed-root>, and
linux-botan-check.sh. Windows Java uses JUnit OZMST285FunctionalKeyTest, C# uses
NUnit OZMST285FunctionalKeyTest, and Botan uses ozmst285_alg1_key. The required
fixture is mandatory; missing or incomplete corpora fail rather than skip.

## Native port verification

Fresh git archives of the three revisions above pass Linux validation:
Java 62 selected methods plus the existing overlapping digest/MAC/mode and
signature interoperability corpus; C# 57 selected tests plus that existing
corpus, then direct checks of 145 reports/two traces against each actual net6.0
and netstandard2.0 assembly; Botan 5,525 selected assertions and 750 overlapping
block assertions. Java and Botan each reject all four new malformed corpora;
both C# assemblies each reject all four. Botan also passes all preceding
integer, native signature/nonce, domain, key-preparation, R-source and raw-kernel
rejection helpers. No new managed/Botan sanitizer or full CI claim is made.

Native temporary roots:

- Java: /tmp/ozmst-java-functional-key.pgSJax.
- C#: /tmp/ozmst-csharp-functional-key.TGkXPF.
- Botan: /tmp/ozmst-validation.QR5uLH/botan.

The initial Botan wrapper completed both positive suites but stopped before
negative tests because it resolved a relative script path after changing its
working directory. The wrapper now snapshots its absolute helper directory
before that change. linux-botan-functional-rejections.sh <built-Botan-root>
completed every remaining old/new negative test against the same built binary;
no passed algorithm suite was represented as failed or unnecessarily repeated.

Source/fixture bytes in these three native exports match the committed blobs
and recorded manifest hashes. verify_ozmst285_functional_sources.py audits them.
Windows text worktree hashes are separately recorded because checkout line
endings differ from git archive blobs. The C# deployed assembly SHA-256 values
are 895c631366de63ac404db52ef00d0a7728b84fee8a5174e7cc6cff8aebf1de54
(net6.0) and b6d76e20f90703d74882dd445b0b24e41e106158fb469492681721476450805b
(netstandard2.0). The older target is compatibility validation, not a deployment
recommendation. No real token, production parameter or PKI compatibility claim.
