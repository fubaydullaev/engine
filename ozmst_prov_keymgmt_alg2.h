/* SPDX-License-Identifier: Apache-2.0 */
#ifndef OZMST_PROV_KEYMGMT_ALG2_H
#define OZMST_PROV_KEYMGMT_ALG2_H
#include <openssl/ec.h>
typedef struct {
    EC_KEY *ec;
    OSSL_LIB_CTX *libctx;
    int explicit_curve;
} OZMST286_KEY;
#endif
