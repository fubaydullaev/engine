# Experimental O‘zMSt 270 algorithm 1 core

`ozmst270_alg1.c` implements explicit 32-byte encryption key K plus 32-byte functional key Kf, a 32-byte block transformation and whole-block CBC with no padding. It is an independently written variable-time prototype. Four explicit prototype EVP names are exposed as documented below; no generic name or production OID is assigned. It does not automatically derive or refresh Kf, choose hash parameters or certify randomness/side-channel properties.

## Mandatory interpretation choice

Section 5.4.5 of the supplied O‘zMSt 270:2024 says to rotate the encryption session key right by 83 bits. Annex A's published round keys instead match left rotation by 83 bits. Initialization therefore requires `OZMST270_ALG1_ANNEX_A_LEFT83` or `OZMST270_ALG1_CLAUSE_RIGHT83`. Neither is a production default. Decryption reverses the chosen encryption schedule; the conflicting printed decryption schedule is not separately asserted as conformant.

Annex A's first-round key begins `f87e98ffc6660c64`. Its second-round key begins `5f394d40eb2dcd31`, matching left83; literal right83 begins `8eb5fdef5bede260`. The Annex interpretation matches its published CBC ciphertext `39e22ff63f771865de95d4c9f6b3fec76cd12d1c5fd0de1a2ebadbd5a3b2fab8`. The other interpretation is tested as a derived branch and produces a different ciphertext. This is a source conflict needing clarification, not evidence for silently changing the standard.

The state is represented as 8x4 row-major bytes, matching the worked-example shift states despite inconsistent dimension/index notation in section 5.4.7. Mixing uses the expanded section 5.4.3 equations; their H column index differs from the compact equation in 5.2.1.5 and agrees with the dia-transform derivation and example. Substitution uses the detailed distance/fixed-point test in 5.4.1.4, which agrees with both published tables despite contradictory introductory prose. A key expansion shorter than 672 significant bits is rejected, with no invented padding rule.

## API/lifecycle

Call `ozmst270_alg1_init` with explicit K/Kf lengths and schedule. Failed initialization invalidates and clears the context. Block functions require 32-byte buffers. CBC validates a complete-block length and explicit IV before processing; zero-length input permits null input/output pointers. Disjoint or exactly in-place buffers are supported; partial overlap is outside this prototype contract. CBC leaves the caller's IV unchanged. Clear the context with `ozmst270_alg1_clear` when done. Contexts contain key-derived material and should not be copied to logs or persisted as a protocol encoding.

## Validation

CMake target/CTest name: `test_ozmst270_alg1`. Its 22 checks cover the Annex CBC known answer, both schedule branches, in-place operations, malformed sizes, empty CBC, failed rekey and clearing. It passes on Windows GCC 15.2 with OpenSSL 3.6.0 and as a directly compiled C90 test on Ubuntu 22.04 GCC 11.4 with OpenSSL 3.5.9. The source compiles with `-std=c90 -Wall -Wextra -Werror` in both environments.

The separate review packet's `reference/ozmst270_alg1.py` implements an independent arithmetic formulation, with numerical fixture provenance in `ozmst270_alg1_annex_a.json`: all nine round keys, both substitution tables and all 34 encryption plus 34 decryption states agree with Annex A. C/reference comparisons cover eight derived keys, two schedules and six CBC lengths (96 cases through 1024 bytes), both directions and in-place, plus block and negative/lifecycle checks. All eleven combined Python test methods pass on Windows/Linux. Generated cases are regression evidence, not additional official vectors.

Botan/Bouncy Castle interfaces, functional-key hash/refresh policy, source-conflict resolution and side-channel review remain required. This prototype is not a claim of complete 270 algorithm 1 conformance or production readiness.

## EVP integration

Fetch one of these explicit prototype names with `provider=ozmstprov`:

- `OZMST270-ALG1-ANNEX-A-ECB`
- `OZMST270-ALG1-ANNEX-A-CBC`
- `OZMST270-ALG1-CLAUSE-ECB`
- `OZMST270-ALG1-CLAUSE-CBC`

`ANNEX-A` selects left83; `CLAUSE` selects right83. There is no generic `OZMST270-ALG1-CBC` alias. All use a 64-byte key `K || Kf` with explicit halves, a 32-byte block, and CBC requires a 32-byte IV. ECB takes no IV. Padding is disabled; requesting enabled padding fails. No implicit 32-byte-key derivation or session refresh policy is introduced.

Both streaming directions buffer incomplete blocks. Finalization rejects a partial block and ends the operation; subsequent updates/finals fail until reinitialization. A two-stage bind/configure/key initialization is supported. Null-key/null-IV reinitialization retains the previous key and original IV and resets feedback/message state, following this explicitly documented EVP reuse behavior. A supplied key without an available CBC IV fails; malformed initialization clears key/IV state. An output-capacity failure leaves buffered state unchanged, allowing a correctly sized retry. Both contexts and duplicates own their sensitive buffers and are cleared on free.

Exact in-place updates are supported even with a previously buffered partial block: incoming data is staged when output could overtake unread input. CBC original/updated IV queries are provided, and copying a context preserves independent pending/feedback state. Disjoint or exact in-place buffers remain the supported overlap contract.

```
EVP_CIPHER *cipher = EVP_CIPHER_fetch(libctx, "OZMST270-ALG1-ANNEX-A-CBC", "provider=ozmstprov");
EVP_CipherInit_ex2(ctx, cipher, key_k_plus_kf, iv, 1, NULL);
EVP_CIPHER_CTX_set_padding(ctx, 0);
/* Check every return value; use Update/Final with complete total block lengths. */
```

The new integration target is `test_ozmst270_alg1_provider`. CTest runs it as `test_ozmst270_alg1_provider-with-ozmst-provider`. It covers 192 derived ECB/CBC cases (four variants/modes, eight keys, six lengths), both streaming directions, the published CBC known answer, metadata, context copies/reuse, malformed key/IV/padding, failed-rekey invalidation, partial finalization, exact in-place processing across a buffered boundary, output-capacity retry and size overflow. The separate Python reference also independently matches EVP for 192 cases in both directions. These totals overlap case shapes and must not be described as additional official vectors.

Windows GCC 15.2/OpenSSL 3.6.0 and Ubuntu 22.04 GCC 11.4/OpenSSL 3.5.9 pass all eight selected CTest tests (seven provider integration tests plus the core unit test), including the preceding digest/signature/algorithm 3 regressions. The review packet's `reference/test_ozmst270_evp_alg1.py` requires explicit `OZMST_LIBCRYPTO` and `OZMST_MODULES` paths and does not silently skip provider validation. The implementation remains variable-time and profile/side-channel gates above remain open.
