# Ozmst 286 algorithm 2 raw C API

The independently authored core accepts explicit EC_GROUP/private/public values
and an explicit nonnegative digest integer. It implements numeric raw sign and
verify, without assigning a production curve OID, hash binding or PKI format.

Signing outputs r and s must be distinct writable objects, separate from the
private scalar and digest. Rejected output aliases leave all inputs and output
sentinels unchanged. Other failed signing operations clear the two writable
outputs. A regression in test_ozmst286.c covers all four private/digest output
aliases and preserves the supplied Annex B example and randomized verification.
The regression reproduced input corruption before the guard was added.

Windows validation: 22 scoped Ozmst CTests pass in a fresh standalone-provider
build at build-alias-review, including the core alias regression and EVP paths.
The attempted legacy all-target build at build-ozmst stopped in the unrelated
GOST/TLS test_tls12additional.c because arpa/inet.h is unavailable on Windows.
That legacy target is not represented as passed. No new Linux, full target-CI,
constant-time or security certification result is claimed here. The new CNG
adapter serializes digest/signature buffers and is validated separately.
