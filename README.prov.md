# GOST provider

The GOST provider is currently built in parallell with the GOST
engine, and is implemented like a wrapper around the engine code.

## Standalone O'zMSt provider

Configure with `-DOZMST_BUILD_PROVIDER=ON -DGOST_BUILD_PROVIDER=OFF
-DGOST_BUILD_ENGINE=OFF` to build the separately loadable module, then
build the `ozmst_prov` target. Set `OPENSSL_ROOT_DIR` to the intended
OpenSSL installation. For example, point OpenSSL at the build's module
directory and list the digest:

```sh
openssl list -digest-algorithms -provider-path build/bin \
  -provider ozmstprov -propquery provider=ozmstprov
```

To stage just the standalone module for packaging, use
`cmake --install build --prefix stage --component OzmstProvider`.
The module is installed under `lib/ossl-modules` with the default
installation directory settings.

The module exposes the O'zMSt digest, cipher, MAC and raw signature
operations described below by name. It links shared primitives into
the module and runs independently of `gostprov`. Load OpenSSL's default
provider alongside `ozmstprov` for random number generation when using
ciphers, MACs or signing. Use the property query `provider=ozmstprov`
to select this module if both providers are loaded.

## Currently implemented

`OZMST285-ALG1-256-EXPLICIT` adds the 256-bit form of algorithm 1 from
the supplied 285-named document (internally labelled O'z DSt 1106:2009).
Initialize it with the 32-byte `ozmst-hash-key` and 256-byte
`ozmst-compression` octet-string parameters. Compression entries must
be four-bit values, and the first key byte R must be even. This API uses
the row-major state layout of the worked example.

The PDF's Annex B table prints seven entries above the four-bit range.
Interpreting those entries as decimal 10 through 15 reproduced the first
Annex A arithmetic, compression and mixing states in a reference calculation.
The automated test verifies the final digest with that interpretation.
The provider requires an explicit table. Its parameter choice should be
confirmed for the intended deployment.

O'zMSt 270 section 6 (algorithm 2) specifies AES with a 128-bit block
and 128-, 192-, or 256-bit keys. Use OpenSSL's default provider
`AES-128-ECB`, `AES-192-ECB` or `AES-256-ECB` without padding for the
block transformation. `test_ozmst270_alg2` verifies encryption and
decryption using NIST SP 800-38A F.1 vectors at all three key sizes.

Symmetric ciphers:

-   gost89
-   gost89-cnt
-   gost89-cnt-12
-   gost89-cbc
-   OZMST270-ALG3-ECB / GAMMA / CFB (explicit `ozmst-sbox`)
-   kuznyechik-ecb
-   kuznyechik-cbc
-   kuznyechik-cfb
-   kuznyechik-ofb
-   kuznyechik-ctr
-   magma-cbc
-   magma-ctr
-   magma-ctr-acpkm
-   magma-ctr-acpkm-omac
-   kuznyechik-ctr-acpkm
-   kuznyechik-ctr-acpkm-omac

Hashes:

-   id-tc26-gost3411-12-256 (md_gost12_256)
-   id-tc26-gost3411-12-512 (md_gost12_512)
-   id-GostR3411-94 (md_gost94)
-   OZMST285-ALG2-TEST (1.2.860.3.15.2.3.2.1.0)
-   OZMST285-ALG2-EXPLICIT (caller-supplied `ozmst-sbox`)

### O'zMSt test profile

The O'zMSt 285 algorithm 2 test digest uses the published Annex C substitution
table. Its provider names are `OZMST285-ALG2-TEST` and
`1.2.860.3.15.2.3.2.1.0`. The included `test_ozmst285` test checks the
published 32-byte and 50-byte messages, including split updates.

`OZMST285-ALG2-EXPLICIT` accepts a 128-byte `ozmst-sbox` octet-string
parameter at `EVP_DigestInit_ex2`. Supply K1 through K8 in order, with
16 values from 0 to 15 per row. Initialization fails if the table is
missing or malformed. This name has no assigned OID; a caller-provided
table does not establish which named parameter set it represents.

The supplied standard does not assign numerical S-box A or curve A/B/C/D
values to the OIDs, and no public key/signature encoding profile is available.
Those named OIDs are not mapped to provider operations. O'zMSt 270 algorithm 3
also requires an explicit substitution table; its test and A OIDs are not
advertised as ciphers here.

The provider exposes the following O'zMSt 270:2024 algorithm 3 operations
with a caller-supplied K substitution block:

- `OZMST270-ALG3-ECB`: ordinary 8-byte block transformation, no padding.
- `OZMST270-ALG3-GAMMA`: gamma mode with an 8-byte synchronization vector.
- `OZMST270-ALG3-CFB`: 64-bit feedback gamma mode with an 8-byte vector.
- `OZMST270-ALG3-MAC`: 16-round imitation tag, 32-bit output.

Pass the `ozmst-sbox` octet-string parameter at EVP cipher or MAC
initialization. It contains 128 bytes: K1 through K8 in order, 16
four-bit output values per row. The ciphers require a 32-byte key;
ECB accepts only complete blocks, while gamma and CFB accept byte-aligned
tails. The MAC accepts a 32-byte key and messages of at least nine bytes,
so it processes at least two blocks after zero-padding the last partial block.
The low-level `ozmst270_alg3.h` block API uses the same table format.

`test_ozmst270_provider` checks ECB, gamma, CFB and MAC against fixed
cross-language examples, split updates, decryption, and rejection of
missing or malformed tables. E-TEST is only the explicit sample table;
it does not establish the O'zMSt test or A parameter OID. No O'zMSt
270 cipher OID is advertised until its numeric S-box is published.

`ozmst286_alg2.h` adds low-level sign and verify functions for algorithm 2.
The caller supplies an explicit validated EC_GROUP and the integer
digest value `e`. Signing chooses a fresh private nonce. The
`test_ozmst286` test checks the supplied Annex B test curve, public key,
signature pair, and a new sign/verify round trip.

`OZMST286-ALG2-TEST-RAW` exposes the Annex B curve through
`EVP_PKEY_fromdata`, `EVP_PKEY_sign`, and `EVP_PKEY_verify`.
Import a private scalar as the `priv` unsigned integer parameter, or a
65-byte uncompressed public point as the `pub` octet string parameter.
Private key import derives the public point and checks it if supplied.
Pass a 32-byte digest in little-endian order. The raw EVP signature
buffer contains the 32-byte big-endian integers r followed by s.
This buffer format is local to the test API. CSR and PKCS#8 encoding
require a separate profile.

`OZMST286-ALG2-EXPLICIT-RAW` uses the same digest and signature buffers
and imports a caller-supplied prime-field curve. With `EVP_PKEY_fromdata`,
pass `p`, `a`, `b`, `order` and `cofactor` as unsigned integers,
and `generator` as a 65-byte uncompressed point. This API accepts 255-
or 256-bit field and subgroup primes and a cofactor of one. It checks
the curve, generator and imported key. The caller must choose a trusted
curve suitable for the application.

Both raw key types also support `EVP_DigestSignInit_ex` and
`EVP_DigestVerifyInit_ex` with the digest name `OZMST285-ALG2-TEST`.
The provider hashes the message with the Annex C table and returns or
accepts the same raw `r || s` signature buffer.
To use a caller-supplied table, select `OZMST285-ALG2-EXPLICIT` and pass
the 128-byte `ozmst-sbox` parameter to the signature initialization call.
Use the same table for verification. The Annex C name always selects
the Annex C table. Reinitializing an existing EVP operation can reuse
its explicit table. A fresh explicit operation requires the parameter.

MACs:

-   OZMST270-ALG3-MAC (explicit ozmst-sbox, 32-bit tag)
-   gost-mac
-   gost-mac-12
-   magma-mac
-   kuznyechik-mac
-   kuznyechik-ctr-acpkm-omac

Keymgmt:

- id-GostR3410-2001 ("GOST R 34.10-2001", "1.2.643.2.2.19")
- id-GostR3410-2001DH ("GOST R 34.10-2001 DH", "1.2.643.2.2.98")
- gost2012_256 ("GOST R 34.10-2012 with 256 bit modulus", "1.2.643.7.1.1.1.1")
- gost2012_512 ("GOST R 34.10-2012 with 512 bit modulus", "1.2.643.7.1.1.1.2")

Encoder:
- id-GostR3410-2001 ("GOST R 34.10-2001", "1.2.643.2.2.19") with structure format = pem/der/text
- id-GostR3410-2001DH ("GOST R 34.10-2001 DH", "1.2.643.2.2.98") with structure format = pem/der/text
- gost2012_256 ("GOST R 34.10-2012 with 256 bit modulus", "1.2.643.7.1.1.1.1") with structure format = pem/der/text
- gost2012_512 ("GOST R 34.10-2012 with 512 bit modulus", "1.2.643.7.1.1.1.2") with structure format = pem/der/text

PrivateKeyInfo can only be saved in pkcs8 format without encryption.

Decoder:
- id-GostR3410-2001 ("GOST R 34.10-2001", "1.2.643.2.2.19") with structure format = der
- id-GostR3410-2001DH ("GOST R 34.10-2001 DH", "1.2.643.2.2.98") with structure format = der
- gost2012_256 ("GOST R 34.10-2012 with 256 bit modulus", "1.2.643.7.1.1.1.1") with structure format = der
- gost2012_512 ("GOST R 34.10-2012 with 512 bit modulus", "1.2.643.7.1.1.1.2") with structure format = der

pem2der decoder already implemented by OpenSSL default provider.

PrivateKeyInfo can only be loaded in pkcs8 format without decryption.

Signature:
- SN_id_GostR3410_2001, "id-GostR3411-94-with-GostR3410-2001", "GOST R 34.11-94 with GOST R 34.10-2001", "1.2.643.2.2.3"
- SN_id_GostR3410_2012_256, "id-tc26-signwithdigest-gost3410-2012-256", "GOST R 34.10-2012 with GOST R 34.11-2012 (256 bit)", "1.2.643.7.1.1.3.2"
- gost2012_256, "id-tc26-signwithdigest-gost3410-2012-512", "GOST R 34.10-2012 with GOST R 34.11-2012 (512 bit)", "1.2.643.7.1.1.3.3"

Keyexchange:
- ECDHE

TLS1.3:
- OpenSSL patch has been implemented that allows to connect TLS1.3 using a provider.

## TODO, not requiring additional OpenSSL support

-   Support for these operations using GOST keys:
    -   ASYM_CIPHER (encryption and decryption using GOST keys)
    
## TODO, which requires additional OpenSSL support

-   PKCS7 and CMS support.  This requires OpenSSL PKCS7 and CMS code
    to change for better interfacing with providers.

## TODO, far future

-   Refactor the code into being just a provider.  This is to be done
    when engines aren't supported any more.

### O‘zMSt imitation MAC tag width

The explicit O‘zMSt MAC accepts `ozmst-tag-bits` as an unsigned OSSL_PARAM in the range 1..32. A new context defaults to 32 bits. Set the width before processing a message (or during EVP_MAC_init); it cannot change mid-message. Context size queries return ceil(bits/8), context queries expose the bit width, and context duplication preserves the selected width and message state.

Section 7.6's high bits of N1 are right-aligned and emitted in little-endian bytes, with unused high bits zero. This is an explicit prototype API encoding and asserts no production PKI/protocol profile. Default 32-bit output is unchanged. Missing/invalid tables, invalid keys, invalid widths and messages shorter than two blocks after padding are rejected.

Windows validation: six standalone O‘zMSt integration tests passed, including width/query/copy/recovery checks. The unrestricted all-target build also attempted a Unix-only upstream test that includes arpa/inet.h; only the supported standalone targets were built and verified here. Full upstream/platform CI remains open.
