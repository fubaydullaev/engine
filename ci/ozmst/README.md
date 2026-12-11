# Standalone O‘zMSt provider compatibility command

This command builds the standalone ozmstprov module and all currently configured
O‘zMSt CTests with GOST engine/static-engine/provider targets disabled. The existing
legacy GOST/TLS workflows remain unchanged. Static helper code reused at build time
does not create a gostprov runtime requirement. This is scoped provider automation,
not full upstream CI, a production profile or a conformance certificate.

Requirements: Python 3.9+, CMake/CTest 3.21+, Ninja, a C compiler and an installed
OpenSSL prefix satisfying the project's minimum version (3.4). The prefix must
contain its own bin/openssl executable, headers and crypto/SSL libraries. It is
explicitly supplied, not selected from an unrelated system installation.

```text
python ci/ozmst/run.py --openssl-root /absolute/private-openssl --output /absolute/new-output --compiler gcc
python -m unittest discover -s ci/ozmst -p test_harness.py -v
```

Windows supports explicit --cmake, --ctest, --ninja and --compiler executable paths,
including paths with spaces. Output must be new and outside the checkout. No system
installation, machine registration, credentials or administrator role is required
by this provider test command. The command sets a controlled default-provider
configuration and prefix library paths; it does not replace system OpenSSL.

The command checks the effective CMake flags, builds the 20 test executables and
module, then loads default plus ozmstprov through the real openssl CLI. It records
that load without gostprov in the provider list. CTest JSON selects every
^test_ozmst test; at least 25 unique configured tests are required. The executed
JUnit report must contain exactly that selection, with no failed, skipped or
unrun cases. New CTests cannot silently disappear behind an old target list: an
unbuilt new test fails execution instead of being counted as a pass. A successful
build or a zero-test CTest exit cannot substitute for executed tests.

Five harness tests cover empty/incorrect inventories, missing/failed/skipped
execution, an equal-count wrong selection, and a real child that prints success
text but exits with failure. Logs, result.xml and validation.json retain exact
OpenSSL build information, commands/status, test names, executed counts, provider
module hash and scope. Failure produces an incomplete report.

## Defined GitHub workflow

The separate ozmst-standalone workflow defines Ubuntu 24.04 GCC/Clang builds
against these immutable official OpenSSL source commits:

- OpenSSL 3.5.9: 45e844fa2a14ec92d146bd8f5778ac130b6625fb
- OpenSSL 3.6.0: 7b371d80d959ec9ab4139d09d78e83c090de9779

Those are fixed compatibility baselines, not recommendations about current
production deployment versions. OpenSSL is built privately under runner.temp;
its own tests are disabled for this dependency build and are not claimed as
verified. The provider is tested against the resulting installed prefix.

The Windows Server 2022 job uses the official MSYS2 UCRT64 packages for GCC,
CMake, Ninja, Python and OpenSSL; the actual package-provided OpenSSL version is
recorded rather than represented as a fixed source baseline. Official setup and
checkout actions are pinned to immutable commits, repository permissions are
read-only, and checkout credentials are not persisted. Only logs/XML/reports are
uploaded; no source PDFs, private dependency cache or compiled provider is uploaded.
Adding the workflow does not start or certify hosted jobs; no push or dispatch is
performed by this local work.

## Coverage limits

The 25 CTests cover the existing explicit/test digest, cipher/MAC, signature,
numerical generation and functional-key prototypes. Test counts overlap and are
not additional official vectors. No production S-box/curve/ASN.1 binding is
inferred. The unresolved full 128-bit hash framing, keyed-hash/profile questions,
production PKI/storage, security review, full GOST/TLS regressions, other platforms
and upstream acceptance remain separate roadmap gates. See the per-algorithm
OZMST documentation. This command does not claim instrumentation of libcrypto or
a side-channel audit. The new helper/tests follow this repository's Apache-2.0
license and contain no proprietary Styx implementation.

## Recorded local command validation

Source d41ee6aa18c0ed3ee3b3d0925c740af153dc5186 passes this command's 22
configured/executed CTests on Windows OpenSSL 3.6.0 with GCC 15 and Clang 21.1.7,
and on native Linux OpenSSL 3.5.9 with GCC. Real CLI provider loading succeeds
without gostprov in each context. Four harness tests pass on Windows/Linux.
The Windows run includes paths with spaces. actionlint 1.7.12 reports no workflow
errors; optional shellcheck/pyflakes were not available/enabled.

The canonical native export retains all 422 regular source files unchanged after
execution, with no symlinks. Retained root:
`/var/tmp/ozmst-provider-canonical-ci.HgeOLF`. Exact commands, module hashes,
versions and scope are recorded in the separate roadmap workspace's
interop/openssl-scoped-ci-validation.json. This does not claim hosted workflow
execution, Linux Clang, every declared version/compiler combination, libcrypto's
own test suite, MSVC, legacy TLS or production-profile/security approval.

Algorithm 2 now also includes numerical EVP key generation/export/validation and
lifecycle checks. See OZMST286_ALG2_KEYMGMT.md. The recorded 22-test results above
remain evidence for the earlier revision; newer lifecycle validation is recorded
separately and does not retroactively change those results.


Algorithm 2 domain admissibility now has a required mathematical-fixture test
and four malformed-corpus consumers, bringing the configured/executed scoped
set to 25 tests. The helper also requires both domain tests and the lifecycle
test by name. A fifth harness safeguard rejects a plausible unrelated test set.
The interpreter running this helper is explicitly supplied to CMake for the
Python rejection consumer. See OZMST286_ALG2_DOMAINS.md; earlier recorded 22/23
test results remain specific to their original revisions.

Algorithm 2 core and required lifecycle tests now also exercise explicit RNG
library-context isolation for raw and streaming message signatures. The existing
25-test scoped selection is unchanged; historical records predate these added
assertions. See OZMST286_ALG2_KEYMGMT.md for core compatibility and failure rules.
