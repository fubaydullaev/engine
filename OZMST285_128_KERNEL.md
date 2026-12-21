# Explicit 128-bit algorithm 1 transform kernel

Updated 2026-11-25. This is a source-grounded block transform, not a complete
128-bit message hash/MAC, EVP digest, production profile or conformance claim.
The supplied 285-named source is internally O'z DSt 1106:2009. Its section 6.2
and figure 7 define the per-block arithmetic; full 128-bit trailer framing is
still inconsistent in section 6.1.1. See OZMST285_R_SOURCE.md for that source
edition, hash and the independently reproduced R-index conflict.

The independent Python reference process128 now has a native C port in
 ozmst285_alg1_128.c / .h. Inputs are exactly 16 bytes each: current state,
next explicit block, current round key and original key. Each byte is high
nibble first, giving a 4x8 row-major array of 32 elements. The literal second
nibble R must be one of 4,6,8,10; the unselected first nibble may be odd.
The transform performs XOR compression, parameterized inverse/power operations,
mixing, shifts, key-structure adjustment and all ten rounds.

Output is next state[16] || next round key[16], requiring at least 32 writable
bytes. Input/output overlap is supported by owned snapshots. Failure returns
zero and clears min(output_capacity,32) output bytes, including any overlapped
input. Extra capacity remains untouched. All owned nibble arrays, scratch
matrices/shifts and packed temporaries are cleansed on exit. Caller-retained
copies/CPU state are outside that guarantee. This is variable-time experimental
arithmetic and does not certify original-key matrix validity.

The returned round key is sensitive working state, not a proposed wire format.
The caller owns it and supplies the next explicit input block. No padding,
length/checksum trailer, hidden message finalization or 256-bit keyed-hash
binding is supplied. There is no 128-bit Annex known-answer vector available
in these artifacts and all three additional raw-kernel ports now exist, with scoped Windows/Linux
checks. Full-message framing and complete original-key validation remain open.

Build target ozmst285_alg1_128_core is a reusable static C library linked with
OpenSSL::Crypto; test_ozmst285_alg1_128 consumes the mandatory derived fixture.
The kernel is not registered as an EVP digest or MAC. Existing provider digest
and GOST defaults are unchanged by this separate target.

Validation at code 00201f179fb3198fdb0e24223f34db8e097daa12:

- Windows: all 15 selected CTests pass; four mandatory C/Python comparison
  methods exercise 96 records, chained state/key evolution, all input/output
  overlap positions, canaries, invalid sizes, null pointers, short/extra output
  capacity and all 16 possible R nibbles. Three malformed fixture processes
  reject precisely.
- Fresh native Linux/OpenSSL 3.5.9: the new CTest/static target, the same four
  comparison methods and standalone native checks pass. ASan/UBSan with leak
  detection passes 8,288 conditions over the 96 records and buffer/range checks;
  libcrypto itself is uninstrumented. Normal/sanitized executables each reject
  altered-expected/truncated/malformed fixtures with exact diagnostics and no
  sanitizer report. This is not full project/platform CI or security review.

The 96 records are independently calculated with Python literal modular
inverses, covering four R values, eight deterministic patterns and three chained
blocks. They are derived TEST data, not official vectors. SHA-256:
785421530e7913e068a941018a06601e4fb252a6357be2649fecf69c45786098.
Do not sum condition counts as independent vectors.

Reproduction in the separate review packet:
python reference/generate_ozmst285_128_kernel.py --check interop/ozmst285-128-kernel.vec;
set OZMST285_128_CORE to the comparison DLL/SO and run test_ozmst285_128_core.py;
bash interop/linux-ozmst285-128-kernel-check.sh <OpenSSL-prefix>.
Native export/build root: /tmp/ozmst285-128-kernel.eLtx3q; temporary retention is
not guaranteed. The source export revision and source/fixture hashes identify
what was checked. No Styx implementation was consulted or modified.

Java/C#/Botan ports now consume the same 96-record corpus. The 32-byte output
is STATE PLUS SENSITIVE ROUND KEY, never a 256-bit digest or keyed-hash binding.
See the current separate review packet reference/OZMST285_128_KERNEL.md for
all four API scopes, verified code revisions and runtime/assembly evidence.


## Explicit-trailer message-chain API (2026-12-21)

The 128-bit digestFramed / DigestFramed / 128_digest_framed API processes
arbitrary byte messages, zero-pads a nonempty partial 16-byte final message
block, seeds state from the first block (or the first trailer if the message
is empty), and absorbs explicitly supplied 32- or 64-byte serialized trailers.
The caller supplies their bytes and order; there is no default trailer formula.
Only the 16-byte final state is returned. Intermediate round-key state is
cleared; managed-runtime erase limitations still apply. The interface does
not establish the definitive 128-bit framing or keyed-hash profile.

The 96 derived records cover 4 R values, 12 message lengths and both
trailer sizes, including empty and boundary messages. The fixtures follow
the independent raw-transform reference and represent two caller-selected
test encodings. Their shared SHA-256 is
75025868b495ed44a4d4e8f46b80074f643be086672123f45864d22ec4e81809.
All five focused source builds pass. See [profile evidence](contrib/ozmst-profile/README.md)
for explicit numerical and public DER checks; no national profile is inferred.
