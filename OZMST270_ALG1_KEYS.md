# Explicit algorithm 1 functional-key preparation

Updated 2026-11-25. Experimental C helper in `ozmst270_alg1_keys.h`.

```c
ozmst270_alg1_prepare_keys(out64, input, input_len, initial_hash, arg);
ozmst270_alg1_refresh_keys(next64, previous64, 64, refresh_hash, arg);
```

Pass explicit callbacks; no hash/profile default is installed. Prepare accepts
32 bytes (K || initial_hash(K)) or 64 bytes (owned K || Kf copy; no hash call).
Refresh requires 64 bytes and calls refresh_hash(K,previous_Kf), retaining K.
Every hash must return exactly 32 output bytes. Refresh timing, fresh CBC IVs and
peer synchronization belong to the caller's protocol. Cipher initialization
remains separate and may reject unsupported short session expansion material.

The source is the supplied 270:2024 sections 5.2.2.1.1 / 5.5. The necessary
production 256-bit keyed-hash binding is unresolved; this helper does not choose
HMAC, truncation or a production OID to resolve it. The shared transcript's
SHA-256/HMAC-SHA-256 bindings are TEST examples only, not official vectors.

Four keys, three material states and both schedule interpretations produce
24 independent-reference block outputs. Mandatory fixtures also exercise the
actual helper/cipher boundary. Callback argument order, output-length rejection,
invalid inputs before callbacks, ownership and failure/cleanup are tested.
See the separate review packet reference/OZMST270_KEY_PREPARATION.md and
interop/README.md for source revisions, exact observed results and limitations.

This is local implementation evidence, not production certification, an EVP/JCA/
PKI mapping, complete CI or upstream acceptance. Variable-time arithmetic and
managed/runtime/caller memory copies still require security review.

C output must have 64 writable bytes. Any failure clears that full output,
including overlapping input. Const callback inputs are private snapshots; all
input/output overlap is supported. Callbacks must respect the 32-byte capacity.

Verified at code f365020 on Windows/OpenSSL 3.6 and native Linux/OpenSSL 3.5.9:
12 selected CTests; 158 helper checks; seven independent reference and three
mandatory C/reference methods. Native helper/block tests also pass ASan/UBSan
with leak detection (libcrypto uninstrumented). The helper is a standalone C
API, not a registered EVP key-derivation operation.
