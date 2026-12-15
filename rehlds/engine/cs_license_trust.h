#ifndef CS_LICENSE_TRUST_H
#define CS_LICENSE_TRUST_H

#include <stddef.h>
#include "bearssl.h"

#ifdef __cplusplus
extern "C" {
#endif

extern const br_x509_trust_anchor cslic_trust_anchors[];
extern const size_t cslic_trust_anchor_count;

#ifdef __cplusplus
}
#endif

#endif
