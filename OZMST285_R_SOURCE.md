# Hash algorithm 1: R-source selection

Updated 2026-11-25. The supplied 285-named source is internally O'z DSt1106:2009.
Its section 5.1.2 / 6.2.1 selects the second element as R, while Annex A's
published intermediates and digest match the first byte instead. With the
published key c8 6e..., first-byte R=200 yields the published digest
55394f2d84fccd4d8d01d8fef756cd657ebecc3f96f81e5207767447de66e2b6;
second-byte R=110 yields the newly derived
 e89afe3194f916252a6f5c1be1a620fc0feb03ff2f1a091cfca9e4f7fcc5714a.

Both interpretations are now explicit. Historical prototype entry points retain
Annex-first behavior. New code should choose a source; selecting the second
byte is not a claim of complete normative key-generation/profile conformance.
Both reject odd selected R; clause-second also checks R in 10..120. Production
compression/OID/PKI mappings and complete initial key/matrix validation remain
open. No silent change to the published example or existing GOST defaults.

The required 80-record corpus is calculated independently with literal Python
modular inverses; it covers both choices, four keys/tables, empty input, block
boundaries and 1024 bytes. It is derived test evidence, not an official suite.
Copy/reset/streaming/owned parameters and malformed cases are checked. See the
separate review packet reference/OZMST285_R_SOURCE.md for source clauses,
observed results, reproduction and limitations. The 128-bit message/trailer
ambiguity remains unresolved; there is no full 128-bit library hash claim.

Use ozmst285_alg1_init_ex / ozmst285_alg1_256_ex with
OZMST285_ALG1_ANNEX_FIRST_R or OZMST285_ALG1_CLAUSE_SECOND_R. The C context grew:
recompile users of this experimental struct against its new header.
EVP initialization accepts UTF-8 ozmst-r-source=ANNEX-FIRST or CLAUSE-SECOND;
get_params can query it. Omission retains the Annex-first prototype alias.
Initialization is atomic; a failed init invalidates the stream while retaining
last-good outer parameters for reinit. This is an initialization option, not
an EVP midstream mutation or production OID registration.

Windows/native Linux pass 14 selected CTests and six independent Python methods.
Native instrumented core/EVP pass the 80 records, bad-parameter recovery and
three precise corpus rejections per path with ASan/UBSan/leak detection;
libcrypto is uninstrumented. Full CI/security/upstream review remain open.
