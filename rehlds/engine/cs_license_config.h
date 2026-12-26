#pragma once

/*
 * Per-customer engine identity.
 *
 * These values are compiled into engine_i486.so. A license token is only
 * accepted when its cid/bid claims match the two codes below. Rebuild the
 * engine when a customer or build code changes.
 */
#ifndef CSLIC_CUSTOMER_CODE
#define CSLIC_CUSTOMER_CODE   "CUST-000003"
#endif
#ifndef CSLIC_BUILD_CODE
#define CSLIC_BUILD_CODE      "CSMT-B-000003-SIMPLE"
#endif
#define CSLIC_FEATURE         "mt_pmove"

/* License server endpoint. */
#define CSLIC_API_HOST        "fury.optikl.ink"
#define CSLIC_API_PORT_TEXT   "443"
#define CSLIC_ACTIVATE_PATH   "/api/activate.php"
#define CSLIC_REVALIDATE_PATH "/api/revalidate.php"
#ifndef CSLIC_ENGINE_VERSION
#define CSLIC_ENGINE_VERSION  "cs-simple-engine-27015"
#endif

/*
 * Runtime files live next to engine_i486.so, which is the HLDS base
 * directory. The base directory is not exposed through FastDL.
 */
#define CSLIC_KEY_FILE        "cs_license.key"
#define CSLIC_TOKEN_FILE      "cs_license.token"
#define CSLIC_STATE_FILE      "cs_license.state"

/* Seconds. */
#define CSLIC_REVALIDATE_MAX            (6 * 3600)
#define CSLIC_RETRY_SECONDS             (5 * 60)
#define CSLIC_DEFINITIVE_RETRY_SECONDS  (15 * 60)
#define CSLIC_HTTP_TIMEOUT_SECONDS      12
#define CSLIC_CLOCK_SKEW                300

#define CSLIC_MAX_TOKEN_BYTES 4096
#define CSLIC_MAX_HTTP_BYTES  8192

/* Printed when the server cannot be reached and no invite is known yet. */
#define CSLIC_SUPPORT_URL      "https://fury.optikl.ink/"
#define CSLIC_DISCORD_FALLBACK ""

/*
 * Ed25519 public key. Fingerprint:
 * 55d13f1f98743816ccdfc544f3ad0948218dd87a8679076d86f831f787a0aa29
 */
static const unsigned char kCslicPublicKey[32] = {
	0x8e, 0xc8, 0x12, 0x23, 0x90, 0xd7, 0xc0, 0x65,
	0xd0, 0x5e, 0xde, 0xce, 0x54, 0x7c, 0x09, 0xb7,
	0xe1, 0x30, 0x2e, 0xdf, 0x5b, 0x48, 0x63, 0x60,
	0xe6, 0x82, 0x8a, 0x5e, 0x4f, 0x3c, 0x0a, 0x30
};
