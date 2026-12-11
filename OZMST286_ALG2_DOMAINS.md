# Algorithm 2 domain admissibility

The supplied document is internally O'z DSt 1092:2009. Its section 5.2.3
requires a prime p > 2^255 (with an implementation-selected upper bound), prime
subgroup order 2^254 < q < 2^256, nonzero generator with [q]G=0, cardinality
w=h*q for integer h>=1, w!=p, j-invariant different from 0 and 1728, and
p^i mod q != 1 for i=1..B with B>=31. These are numerical admissibility rules;
they do not assign production OIDs, S-boxes or ASN.1 encodings.

The standalone provider selects p < 2^256 and B=31. It checks p/q primality,
canonical field values, nonzero a and b (excluding those two j-invariants),
nonsingularity and the generator's order with OpenSSL EC_GROUP_check. Within
these bounds only h=1..4 can fit the Hasse interval. It validates
(p+1-h*q)^2 <= 4p and excludes h*q=p. Because q > 4*sqrt(p), the interval
contains at most one multiple of q. The genuine order-q generator establishes
that q divides the actual group cardinality, so this proves the claimed h.
This permits the cofactor-four numerical fixture without weakening subgroup
checks. A public point outside that subgroup still rejects.

All paths that select/import an explicit domain use this validation, including
key generation configuration, key import and full/quick key validation. The
fixed TEST family still accepts only its Annex B domain. Failed generation
configuration clears the saved domain; complete valid parameters are needed to
recover. Numerical bounds/digest/signature prototype conventions remain explicit.
No production profile or constant-time/security certification is claimed.

## Regression evidence

The preceding implementation accepted three mathematically valid forbidden
fixtures (255-bit field, anomalous prime-cardinality group, and j=0), while
rejecting the valid cofactor-four group. The new regression first reproduced
that behavior before the validator was changed.

The seven-entry test/ozmst286-domain-admissibility.vec contains two admitted
fixtures and five forbidden ones: 255-bit p, w=p, embedding degree two, j=1728,
and j=0. Every entry is a genuine nonsingular prime-field curve with a nonzero
prime-order generator, checked with independent Python affine arithmetic and
again with OpenSSL primality/group checks by the EVP consumer. These negative
cases exercise admissibility rather than malformed points. They are derived
regression data, not extra official vectors or production parameter assignments.
The Annex B and cofactor-four values come from the existing independent CNG
numerical corpus; the source input hash and generated-data provenance are in
test/ozmst286-domain-admissibility.json.

The new EVP test exercises import and generation rejection, valid cofactor-four
key generation, Q=dG against separately reconstructed numerical math, signing,
altered-digest rejection, fixed TEST isolation, invalid-state recovery and a
mathematically valid off-subgroup public point. Four separate consumers must
reject truncated, duplicated, altered-admissibility and off-curve corpus files
with exit 1. The scoped CI helper requires these tests explicitly; a plausible
count of unrelated tests cannot replace them.

The deterministic public fixture generator is included in test/. To regenerate
numeric bytes without another checkout, pass the included provenance JSON as
its --cofactor-fixture input, with a new --output path. This reuses only the two
positive numerical input domains and recomputes the five forbidden examples.
The resulting .vec bytes must match the recorded output hash. Generator output
uses LF bytes explicitly on Windows and Linux. Input-source hash fields differ
when the provenance JSON is used in place of the original CNG corpus; that is
recorded honestly and does not change the numerical .vec bytes. The initial
trace-three field candidate search exhausted its limit and is excluded from
passing evidence; the corrected trace-seven construction is independently
verified as above.


Recorded code 58f2b51 validation: fresh Windows GCC/Clang OpenSSL 3.6.0 and
canonical native Linux GCC/OpenSSL 3.5.9 each pass all 25 scoped CTests. The domain
test passes 117 assertions and four malformed-fixture consumers reject. Five
CI safeguards pass. Native regeneration matches corpus bytes and all 432 tracked
files remain unchanged after normal and five selected ASan/UBSan/leak tests.
Dependency libcrypto is not instrumented. No hosted job or source push occurred.
