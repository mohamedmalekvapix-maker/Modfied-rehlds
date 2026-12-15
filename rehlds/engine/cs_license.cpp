/*
 *
 *    This program is free software; you can redistribute it and/or modify it
 *    under the terms of the GNU General Public License as published by the
 *    Free Software Foundation; either version 2 of the License, or (at
 *    your option) any later version.
 *
 *    This program is distributed in the hope that it will be useful, but
 *    WITHOUT ANY WARRANTY; without even the implied warranty of
 *    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 *    General Public License for more details.
 *
 */

/*
 * Level 3 license gate for the multithreaded pmove feature.
 *
 * The worker thread never touches game state. It:
 *   - builds a stable machine fingerprint and instance id,
 *   - activates/revalidates against the license server over HTTPS,
 *   - verifies the Ed25519 token locally,
 *   - publishes one int (the MT gate) and queues console lines.
 *
 * The game thread only drains those console lines and reads the gate.
 */

#define _GNU_SOURCE 1

#include "precompiled.h"

#include "cs_license.h"
#include "cmd.h"
#include "cvar.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netpacket/packet.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "bearssl.h"
#include "monocypher-ed25519.h"

#include "cs_license_config.h"
#include "cs_license_trust.h"

// ---------------------------------------------------------------------------
// State shared with the game thread
// ---------------------------------------------------------------------------

struct cslic_claims
{
	int valid;
	int has_v;
	int has_cid;
	int has_bid;
	int has_iid;
	int has_fp;
	int has_feat;
	long long iat;
	long long exp;
	long long grace;
	char feat[256];
	char jti[40];
	char discord[256];
};

struct cslic_api_resp
{
	int ok;
	int complete;
	int http_status;
	char error[64];
	char state[32];
	char message[256];
	char token[CSLIC_MAX_TOKEN_BYTES + 1];
	char discord[256];
};

#define CSLIC_MSG_SLOTS 32
#define CSLIC_MSG_LEN   512

static pthread_mutex_t s_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t s_thread;
static int s_thread_started = 0;
static int s_stop_flag = 0;
static int s_mt_allowed = 0;
static int s_initialized = 0;

static char s_base_dir[512];
static char s_instance[40];
static char s_fingerprint[72];
static char s_key[40];
static char s_token[CSLIC_MAX_TOKEN_BYTES + 1];
static char s_discord[256];
static char s_last_error[512];
static cslic_claims s_claims;
static time_t s_next_action = 0;
static time_t s_last_success = 0;
static int s_force_request = 0;

static char s_msgs[CSLIC_MSG_SLOTS][CSLIC_MSG_LEN];
static int s_msg_head = 0;
static int s_msg_tail = 0;

static void cslic_cmd_key_f(void);
static void cslic_cmd_status_f(void);
static void cslic_cmd_activate_f(void);

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

static void cslic_copy(char *dst, size_t cap, const char *src)
{
	if (cap == 0)
		return;

	size_t n = src ? strlen(src) : 0;
	if (n >= cap)
		n = cap - 1;
	if (n)
		memcpy(dst, src, n);
	dst[n] = 0;
}

static void cslic_hex_encode(char *dst, const unsigned char *src, size_t len)
{
	static const char digits[] = "0123456789abcdef";

	for (size_t i = 0; i < len; i++)
	{
		dst[i * 2] = digits[src[i] >> 4];
		dst[i * 2 + 1] = digits[src[i] & 0x0f];
	}
	dst[len * 2] = 0;
}

static int cslic_is_hex(const char *value, size_t len)
{
	if (strlen(value) != len)
		return 0;

	for (size_t i = 0; i < len; i++)
	{
		if (!((value[i] >= '0' && value[i] <= '9') ||
			(value[i] >= 'a' && value[i] <= 'f')))
			return 0;
	}
	return 1;
}

static int cslic_parse_ll(const char *value, long long *out)
{
	size_t len = strlen(value);
	if (len == 0 || len > 12)
		return 0;

	long long result = 0;
	for (size_t i = 0; i < len; i++)
	{
		if (value[i] < '0' || value[i] > '9')
			return 0;
		result = result * 10 + (value[i] - '0');
	}
	*out = result;
	return 1;
}

static int cslic_random_bytes(unsigned char *out, size_t len)
{
	FILE *f = fopen("/dev/urandom", "rb");
	if (!f)
		return 0;

	size_t got = fread(out, 1, len, f);
	fclose(f);
	return got == len;
}

static void cslic_format_time(long long value, char *dst, size_t cap)
{
	time_t when = (time_t)value;
	struct tm tmv;

	if (gmtime_r(&when, &tmv) == NULL)
	{
		cslic_copy(dst, cap, "unknown");
		return;
	}
	if (strftime(dst, cap, "%Y-%m-%d %H:%M UTC", &tmv) == 0)
		cslic_copy(dst, cap, "unknown");
}

static void cslic_resolve_base_dir(void)
{
	Dl_info info;
	const char *name = NULL;

	if (dladdr((void *)(size_t)&cslic_resolve_base_dir, &info) != 0)
		name = info.dli_fname;

	if (!name || !name[0])
	{
		cslic_copy(s_base_dir, sizeof(s_base_dir), ".");
		return;
	}

	cslic_copy(s_base_dir, sizeof(s_base_dir), name);
	char *slash = strrchr(s_base_dir, '/');
	if (slash)
	{
		if (slash == s_base_dir)
			slash[1] = 0;
		else
			*slash = 0;
	}
	else
	{
		cslic_copy(s_base_dir, sizeof(s_base_dir), ".");
	}
}

static void cslic_path(char *dst, size_t cap, const char *file)
{
	if (s_base_dir[0] == 0 || strcmp(s_base_dir, ".") == 0)
		snprintf(dst, cap, "./%s", file);
	else
		snprintf(dst, cap, "%s/%s", s_base_dir, file);
}

static int cslic_read_text_file(const char *path, char *buf, size_t cap)
{
	if (cap == 0)
		return 0;

	FILE *f = fopen(path, "rb");
	if (!f)
		return 0;

	size_t n = fread(buf, 1, cap - 1, f);
	fclose(f);
	buf[n] = 0;

	while (n > 0)
	{
		char c = buf[n - 1];
		if (c != '\n' && c != '\r' && c != ' ' && c != '\t')
			break;
		buf[--n] = 0;
	}
	return n > 0;
}

static int cslic_write_text_file(const char *path, const char *data, size_t len)
{
	char tmp[768];
	snprintf(tmp, sizeof(tmp), "%s.tmp", path);

	FILE *f = fopen(tmp, "wb");
	if (!f)
		return 0;

	if (fwrite(data, 1, len, f) != len)
	{
		fclose(f);
		unlink(tmp);
		return 0;
	}

	fflush(f);
	fsync(fileno(f));
	fclose(f);

	if (rename(tmp, path) != 0)
	{
		unlink(tmp);
		return 0;
	}
	return 1;
}

static void cslic_queue_msg(const char *fmt, ...)
{
	char buf[CSLIC_MSG_LEN];
	va_list args;

	va_start(args, fmt);
	vsnprintf(buf, sizeof(buf), fmt, args);
	va_end(args);

	pthread_mutex_lock(&s_lock);
	int next = (s_msg_head + 1) % CSLIC_MSG_SLOTS;
	if (next == s_msg_tail)
		s_msg_tail = (s_msg_tail + 1) % CSLIC_MSG_SLOTS;
	cslic_copy(s_msgs[s_msg_head], CSLIC_MSG_LEN, buf);
	s_msg_head = next;
	pthread_mutex_unlock(&s_lock);
}

// ---------------------------------------------------------------------------
// Machine identity
// ---------------------------------------------------------------------------

static void cslic_read_machine_id(char *out, size_t cap)
{
	static const char *paths[] = {
		"/etc/machine-id",
		"/var/lib/dbus/machine-id"
	};

	out[0] = 0;

	for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++)
	{
		FILE *f = fopen(paths[i], "rb");
		if (!f)
			continue;

		if (fgets(out, (int)cap, f))
		{
			size_t n = strlen(out);
			while (n > 0)
			{
				char c = out[n - 1];
				if (c != '\n' && c != '\r' && c != ' ' && c != '\t')
					break;
				out[--n] = 0;
			}
		}
		fclose(f);

		if (out[0])
			return;
	}
}

static void cslic_primary_mac(char *out, size_t cap)
{
	struct ifaddrs *list = NULL;
	char best_name[IFNAMSIZ];
	unsigned char best_mac[6];
	int have_best = 0;

	out[0] = 0;
	best_name[0] = 0;
	memset(best_mac, 0, sizeof(best_mac));

	if (getifaddrs(&list) != 0)
		return;

	for (struct ifaddrs *it = list; it != NULL; it = it->ifa_next)
	{
		if (!it->ifa_addr || it->ifa_addr->sa_family != AF_PACKET)
			continue;
		if (it->ifa_flags & IFF_LOOPBACK)
			continue;

		const struct sockaddr_ll *ll =
			(const struct sockaddr_ll *)(const void *)it->ifa_addr;
		if (ll->sll_halen != 6)
			continue;

		int nonzero = 0;
		for (int i = 0; i < 6; i++)
		{
			if (ll->sll_addr[i] != 0)
				nonzero = 1;
		}
		if (!nonzero)
			continue;

		if (!have_best || strcmp(it->ifa_name, best_name) < 0)
		{
			cslic_copy(best_name, sizeof(best_name), it->ifa_name);
			memcpy(best_mac, ll->sll_addr, 6);
			have_best = 1;
		}
	}

	freeifaddrs(list);

	if (!have_best)
		return;

	size_t used = 0;
	for (int i = 0; i < 6 && used + 2 < cap; i++)
	{
		static const char digits[] = "0123456789abcdef";
		out[used++] = digits[best_mac[i] >> 4];
		out[used++] = digits[best_mac[i] & 0x0f];
		if (i != 5 && used + 1 < cap)
			out[used++] = ':';
	}
	out[used] = 0;
}

static void cslic_compute_fingerprint(char *out, size_t cap)
{
	char machine[128] = { 0 };
	char mac[32] = { 0 };
	char host[128] = { 0 };
	char material[512];
	unsigned char hash[32];
	char hex[65];

	cslic_read_machine_id(machine, sizeof(machine));
	cslic_primary_mac(mac, sizeof(mac));
	if (gethostname(host, sizeof(host) - 1) != 0)
		host[0] = 0;
	host[sizeof(host) - 1] = 0;

	snprintf(material, sizeof(material), "csmt-fp-v1|%s|%s|%s", machine, host, mac);
	crypto_blake2b(hash, sizeof(hash), (const uint8_t *)material, strlen(material));
	cslic_hex_encode(hex, hash, sizeof(hash));
	cslic_copy(out, cap, hex);
}

// ---------------------------------------------------------------------------
// State file
// ---------------------------------------------------------------------------

static int cslic_load_state(void)
{
	char path[768];
	char buf[1024];
	int have_instance = 0;
	int have_fingerprint = 0;

	cslic_path(path, sizeof(path), CSLIC_STATE_FILE);
	if (!cslic_read_text_file(path, buf, sizeof(buf)))
		return 0;

	char *line = buf;
	while (line && *line)
	{
		char *nl = strchr(line, '\n');
		if (nl)
			*nl = 0;

		if (!strncmp(line, "instance=", 9))
		{
			cslic_copy(s_instance, sizeof(s_instance), line + 9);
			have_instance = 1;
		}
		else if (!strncmp(line, "fingerprint=", 12))
		{
			cslic_copy(s_fingerprint, sizeof(s_fingerprint), line + 12);
			have_fingerprint = 1;
		}
		else if (!strncmp(line, "discord=", 8))
		{
			cslic_copy(s_discord, sizeof(s_discord), line + 8);
		}

		line = nl ? nl + 1 : NULL;
	}

	if (!have_instance || !cslic_is_hex(s_instance, 32))
		return 0;
	if (!have_fingerprint || !cslic_is_hex(s_fingerprint, 64))
		return 0;
	return 1;
}

static int cslic_save_state(void)
{
	char path[768];
	char buf[1024];

	cslic_path(path, sizeof(path), CSLIC_STATE_FILE);
	int n = snprintf(buf, sizeof(buf),
		"instance=%s\nfingerprint=%s\ndiscord=%s\n",
		s_instance, s_fingerprint, s_discord);
	if (n <= 0 || n >= (int)sizeof(buf))
		return 0;
	return cslic_write_text_file(path, buf, (size_t)n);
}

static int cslic_init_identity(void)
{
	if (cslic_load_state())
		return 1;

	unsigned char rnd[16];
	if (!cslic_random_bytes(rnd, sizeof(rnd)))
		return 0;

	s_instance[0] = 0;
	s_fingerprint[0] = 0;
	s_discord[0] = 0;

	cslic_hex_encode(s_instance, rnd, sizeof(rnd));
	cslic_compute_fingerprint(s_fingerprint, sizeof(s_fingerprint));
	cslic_copy(s_discord, sizeof(s_discord), CSLIC_DISCORD_FALLBACK);
	return cslic_save_state();
}

// ---------------------------------------------------------------------------
// License key and token files
// ---------------------------------------------------------------------------

static int cslic_normalize_key(const char *input, char *out, size_t cap)
{
	char compact[32];
	size_t n = 0;

	for (const char *p = input; p && *p; p++)
	{
		char c = *p;
		if (c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n')
			continue;
		if (c >= 'a' && c <= 'z')
			c = (char)(c - 'a' + 'A');
		if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')))
			return 0;
		if (n + 1 >= sizeof(compact))
			return 0;
		compact[n++] = c;
	}
	compact[n] = 0;

	if (n != 20 || strncmp(compact, "CSMT", 4) != 0)
		return 0;

	snprintf(out, cap, "%.4s-%.4s-%.4s-%.4s-%.4s",
		compact, compact + 4, compact + 8, compact + 12, compact + 16);
	return 1;
}

static int cslic_load_key(void)
{
	char path[768];
	char buf[256];
	char normalized[40];

	cslic_path(path, sizeof(path), CSLIC_KEY_FILE);
	if (!cslic_read_text_file(path, buf, sizeof(buf)))
		return 0;

	if (!cslic_normalize_key(buf, normalized, sizeof(normalized)))
		return -1;

	cslic_copy(s_key, sizeof(s_key), normalized);
	return 1;
}

static int cslic_b64_value(int c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '-')
		return 62;
	if (c == '_')
		return 63;
	return -1;
}

static int cslic_b64url_decode(const char *input, size_t input_len,
	unsigned char *out, size_t out_cap, size_t *out_len)
{
	uint32_t acc = 0;
	int bits = 0;
	size_t used = 0;

	for (size_t i = 0; i < input_len; i++)
	{
		if (input[i] == '=')
			break;

		int v = cslic_b64_value((unsigned char)input[i]);
		if (v < 0)
			return 0;

		acc = (acc << 6) | (uint32_t)v;
		bits += 6;

		if (bits >= 8)
		{
			bits -= 8;
			if (used >= out_cap)
				return 0;
			out[used++] = (unsigned char)((acc >> bits) & 0xff);
			if (bits == 0)
				acc = 0;
			else
				acc &= ((uint32_t)1 << bits) - 1;
		}
	}

	*out_len = used;
	return 1;
}

static int cslic_feature_present(const char *features)
{
	const char *p = features;
	size_t want = strlen(CSLIC_FEATURE);

	while (p && *p)
	{
		const char *comma = strchr(p, ',');
		size_t len = comma ? (size_t)(comma - p) : strlen(p);

		if (len == want && strncmp(p, CSLIC_FEATURE, want) == 0)
			return 1;

		if (!comma)
			break;
		p = comma + 1;
	}
	return 0;
}

static int cslic_parse_claims(const char *payload, cslic_claims *claims)
{
	char copy[CSLIC_MAX_TOKEN_BYTES + 1];
	size_t len = strlen(payload);

	if (len == 0 || len > CSLIC_MAX_TOKEN_BYTES)
		return 0;

	memcpy(copy, payload, len + 1);
	memset(claims, 0, sizeof(*claims));
	claims->iat = -1;
	claims->exp = -1;
	claims->grace = -1;

	char *line = copy;
	while (line && *line)
	{
		char *nl = strchr(line, '\n');
		if (nl)
			*nl = 0;

		if (*line)
		{
			char *eq = strchr(line, '=');
			if (!eq || eq == line)
				return 0;

			*eq = 0;
			const char *key = line;
			const char *value = eq + 1;

			if (!strcmp(key, "v"))
			{
				if (strcmp(value, "1") != 0)
					return 0;
				claims->has_v = 1;
			}
			else if (!strcmp(key, "cid"))
			{
				if (strcmp(value, CSLIC_CUSTOMER_CODE) != 0)
					return 0;
				claims->has_cid = 1;
			}
			else if (!strcmp(key, "bid"))
			{
				if (strcmp(value, CSLIC_BUILD_CODE) != 0)
					return 0;
				claims->has_bid = 1;
			}
			else if (!strcmp(key, "iid"))
			{
				if (strcmp(value, s_instance) != 0)
					return 0;
				claims->has_iid = 1;
			}
			else if (!strcmp(key, "fp"))
			{
				if (strcmp(value, s_fingerprint) != 0)
					return 0;
				claims->has_fp = 1;
			}
			else if (!strcmp(key, "feat"))
			{
				cslic_copy(claims->feat, sizeof(claims->feat), value);
				claims->has_feat = 1;
			}
			else if (!strcmp(key, "iat"))
			{
				if (!cslic_parse_ll(value, &claims->iat))
					return 0;
			}
			else if (!strcmp(key, "exp"))
			{
				if (!cslic_parse_ll(value, &claims->exp))
					return 0;
			}
			else if (!strcmp(key, "grace"))
			{
				if (!cslic_parse_ll(value, &claims->grace))
					return 0;
			}
			else if (!strcmp(key, "jti"))
			{
				cslic_copy(claims->jti, sizeof(claims->jti), value);
			}
			else if (!strcmp(key, "discord"))
			{
				cslic_copy(claims->discord, sizeof(claims->discord), value);
			}
		}

		line = nl ? nl + 1 : NULL;
	}

	if (!claims->has_v || !claims->has_cid || !claims->has_bid ||
		!claims->has_iid || !claims->has_fp || !claims->has_feat)
		return 0;
	if (claims->iat < 0 || claims->exp < 0 || claims->grace < 0)
		return 0;
	if (claims->exp <= claims->iat || claims->grace < claims->exp)
		return 0;
	if (!cslic_feature_present(claims->feat))
		return 0;

	claims->valid = 1;
	return 1;
}

static int cslic_verify_token(const char *token, cslic_claims *claims)
{
	const char *dot = strchr(token, '.');
	if (!dot || strchr(dot + 1, '.'))
		return 0;

	size_t payload_b64_len = (size_t)(dot - token);
	size_t signature_b64_len = strlen(dot + 1);
	if (payload_b64_len == 0 || signature_b64_len == 0)
		return 0;

	unsigned char payload[CSLIC_MAX_TOKEN_BYTES + 1];
	unsigned char signature[64];
	size_t payload_len = 0;
	size_t signature_len = 0;

	if (!cslic_b64url_decode(token, payload_b64_len,
		payload, sizeof(payload) - 1, &payload_len))
		return 0;
	if (!cslic_b64url_decode(dot + 1, signature_b64_len,
		signature, sizeof(signature), &signature_len))
		return 0;
	if (payload_len == 0 || signature_len != 64)
		return 0;

	payload[payload_len] = 0;

	if (crypto_ed25519_check(signature, kCslicPublicKey,
		payload, payload_len) != 0)
		return 0;

	return cslic_parse_claims((const char *)payload, claims);
}

static int cslic_load_token(void)
{
	char path[768];
	char buf[CSLIC_MAX_TOKEN_BYTES + 1];
	cslic_claims claims;

	cslic_path(path, sizeof(path), CSLIC_TOKEN_FILE);
	if (!cslic_read_text_file(path, buf, sizeof(buf)))
		return 0;

	if (!cslic_verify_token(buf, &claims))
		return 0;

	cslic_copy(s_token, sizeof(s_token), buf);
	s_claims = claims;
	if (claims.discord[0])
		cslic_copy(s_discord, sizeof(s_discord), claims.discord);
	return 1;
}

static int cslic_claims_allowed(const cslic_claims *claims, time_t now)
{
	if (!claims->valid)
		return 0;
	if (now + CSLIC_CLOCK_SKEW < (time_t)claims->iat)
		return 0;
	return now <= (time_t)claims->grace;
}

static time_t cslic_next_revalidate_time(const cslic_claims *claims, time_t now)
{
	long long ttl = claims->exp - claims->iat;
	long long interval = ttl / 4;

	if (interval < 3600)
		interval = 3600;
	if (interval > CSLIC_REVALIDATE_MAX)
		interval = CSLIC_REVALIDATE_MAX;

	long long next = claims->iat + interval;
	if (next > claims->exp - 60)
		next = claims->exp - 60;
	if (next < (long long)now)
		next = (long long)now;

	return (time_t)next;
}

// ---------------------------------------------------------------------------
// HTTPS client
// ---------------------------------------------------------------------------

/*
 * BearSSL does not check the server name inside br_x509_minimal, so wrap the
 * validator, keep the leaf certificate, and match its dNSName SAN against
 * CSLIC_API_HOST before the chain is accepted.
 */

struct cslic_x509
{
	const br_x509_class *vtable;
	const br_x509_class **inner;
	unsigned char *leaf;
	size_t leaf_cap;
	size_t leaf_len;
	int capturing;
	int leaf_done;
	int leaf_overflow;
	int name_ok;
};

static int cslic_der_tlv(const unsigned char **cursor, const unsigned char *end,
	int *tag, const unsigned char **value, size_t *len)
{
	const unsigned char *p = *cursor;
	if (end - p < 2)
		return 0;

	int t = *p++;
	unsigned l = *p++;

	if (l & 0x80)
	{
		unsigned count = l & 0x7f;
		if (count == 0 || count > 4 || (size_t)(end - p) < count)
			return 0;
		l = 0;
		for (unsigned i = 0; i < count; i++)
			l = (l << 8) | *p++;
	}

	if ((size_t)(end - p) < l)
		return 0;

	*tag = t;
	*value = p;
	*len = l;
	*cursor = p + l;
	return 1;
}

static int cslic_hostname_matches(const unsigned char *name, size_t len,
	const char *host)
{
	size_t host_len = strlen(host);

	if (memchr(name, 0, len) != NULL)
		return 0;

	if (len == host_len)
		return strncasecmp((const char *)name, host, host_len) == 0;

	if (len >= 2 && name[0] == '*' && name[1] == '.')
	{
		const char *dot = strchr(host, '.');
		if (!dot)
			return 0;
		const char *suffix = dot + 1;
		size_t suffix_len = strlen(suffix);
		if (suffix_len == len - 2 &&
			strncasecmp((const char *)name + 2, suffix, suffix_len) == 0)
			return 1;
	}
	return 0;
}

static int cslic_cert_san_matches(const unsigned char *cert, size_t cert_len,
	const char *host)
{
	const unsigned char *p = cert;
	const unsigned char *end = cert + cert_len;
	int tag;
	const unsigned char *value;
	size_t len;

	/* Certificate ::= SEQUENCE { tbsCertificate, ... } */
	if (!cslic_der_tlv(&p, end, &tag, &value, &len) || tag != 0x30)
		return 0;

	const unsigned char *tbs = value;
	const unsigned char *tbs_end = value + len;
	if (!cslic_der_tlv(&tbs, tbs_end, &tag, &value, &len) || tag != 0x30)
		return 0;

	const unsigned char *q = value;
	const unsigned char *q_end = value + len;

	/* Optional [0] version, then serialNumber. */
	if (!cslic_der_tlv(&q, q_end, &tag, &value, &len))
		return 0;
	if (tag == 0xa0)
	{
		if (!cslic_der_tlv(&q, q_end, &tag, &value, &len))
			return 0;
	}

	/* signature, issuer, validity, subject, subjectPublicKeyInfo */
	for (int i = 0; i < 5; i++)
	{
		if (!cslic_der_tlv(&q, q_end, &tag, &value, &len))
			return 0;
	}

	while (q < q_end)
	{
		const unsigned char *next = q;
		if (!cslic_der_tlv(&next, q_end, &tag, &value, &len))
			return 0;

		if (tag == 0xa3)
		{
			const unsigned char *ext = value;
			const unsigned char *ext_end = value + len;
			if (!cslic_der_tlv(&ext, ext_end, &tag, &value, &len) || tag != 0x30)
				return 0;

			const unsigned char *item = value;
			const unsigned char *item_end = value + len;

			while (item < item_end)
			{
				int itag;
				const unsigned char *ivalue;
				size_t ilen;

				if (!cslic_der_tlv(&item, item_end, &itag, &ivalue, &ilen) ||
					itag != 0x30)
					return 0;

				const unsigned char *field = ivalue;
				const unsigned char *field_end = ivalue + ilen;

				int ftag;
				const unsigned char *fvalue;
				size_t flen;

				if (!cslic_der_tlv(&field, field_end, &ftag, &fvalue, &flen) ||
					ftag != 0x06)
					return 0;

				int is_san = (flen == 3 && fvalue[0] == 0x55 &&
					fvalue[1] == 0x1d && fvalue[2] == 0x11);

				/* Optional critical BOOLEAN, then the OCTET STRING. */
				if (!cslic_der_tlv(&field, field_end, &ftag, &fvalue, &flen))
					return 0;
				if (ftag == 0x01)
				{
					if (!cslic_der_tlv(&field, field_end, &ftag, &fvalue, &flen))
						return 0;
				}
				if (ftag != 0x04)
					return 0;

				if (is_san)
				{
					const unsigned char *names = fvalue;
					const unsigned char *names_end = fvalue + flen;
					if (!cslic_der_tlv(&names, names_end, &ftag, &fvalue, &flen) ||
						ftag != 0x30)
						return 0;

					const unsigned char *name = fvalue;
					const unsigned char *name_end = fvalue + flen;

					while (name < name_end)
					{
						int ntag;
						const unsigned char *nvalue;
						size_t nlen;

						if (!cslic_der_tlv(&name, name_end, &ntag, &nvalue, &nlen))
							return 0;
						if (ntag == 0x82 &&
							cslic_hostname_matches(nvalue, nlen, host))
							return 1;
					}
					return 0;
				}
			}
			return 0;
		}

		q = next;
	}
	return 0;
}

static int cslic_dec_digits(const unsigned char *p, int count)
{
	int value = 0;
	for (int i = 0; i < count; i++)
	{
		if (p[i] < '0' || p[i] > '9')
			return -1;
		value = value * 10 + (p[i] - '0');
	}
	return value;
}

static int cslic_asn1_time_parts(int tag, const unsigned char *value,
	size_t len, int *year, int *month, int *day, int *hour, int *minute,
	int *second)
{
	const unsigned char *p = value;

	if (tag == 0x17)
	{
		if (len != 13 || value[12] != 'Z')
			return 0;
		int yy = cslic_dec_digits(p, 2);
		if (yy < 0)
			return 0;
		*year = yy >= 50 ? 1900 + yy : 2000 + yy;
		p += 2;
	}
	else if (tag == 0x18)
	{
		if (len != 15 || value[14] != 'Z')
			return 0;
		int yyyy = cslic_dec_digits(p, 4);
		if (yyyy < 0)
			return 0;
		*year = yyyy;
		p += 4;
	}
	else
	{
		return 0;
	}

	*month = cslic_dec_digits(p, 2);
	p += 2;
	*day = cslic_dec_digits(p, 2);
	p += 2;
	*hour = cslic_dec_digits(p, 2);
	p += 2;
	*minute = cslic_dec_digits(p, 2);
	p += 2;
	*second = cslic_dec_digits(p, 2);

	if (*month < 1 || *month > 12 || *day < 1 || *day > 31 ||
		*hour < 0 || *hour > 23 || *minute < 0 || *minute > 59 ||
		*second < 0 || *second > 60)
		return 0;
	return 1;
}

static void cslic_format_asn1_time(int tag, const unsigned char *value,
	size_t len, char *dst, size_t cap)
{
	int year, month, day, hour, minute, second;

	if (!cslic_asn1_time_parts(tag, value, len, &year, &month, &day,
		&hour, &minute, &second))
	{
		cslic_copy(dst, cap, "unknown");
		return;
	}

	snprintf(dst, cap, "%04d-%02d-%02d %02d:%02d:%02d UTC",
		year, month, day, hour, minute, second);
}

static int cslic_cert_validity(const unsigned char *cert, size_t cert_len,
	char *not_before, size_t nb_cap, char *not_after, size_t na_cap)
{
	const unsigned char *p = cert;
	const unsigned char *end = cert + cert_len;
	int tag;
	const unsigned char *value;
	size_t len;

	not_before[0] = 0;
	not_after[0] = 0;

	/* Certificate ::= SEQUENCE { tbsCertificate, ... } */
	if (!cslic_der_tlv(&p, end, &tag, &value, &len) || tag != 0x30)
		return 0;

	const unsigned char *tbs = value;
	const unsigned char *tbs_end = value + len;
	if (!cslic_der_tlv(&tbs, tbs_end, &tag, &value, &len) || tag != 0x30)
		return 0;

	const unsigned char *q = value;
	const unsigned char *q_end = value + len;

	/* Optional [0] version, then serialNumber. */
	if (!cslic_der_tlv(&q, q_end, &tag, &value, &len))
		return 0;
	if (tag == 0xa0)
	{
		if (!cslic_der_tlv(&q, q_end, &tag, &value, &len))
			return 0;
	}

	/* Skip signature and issuer; the next element is validity. */
	for (int i = 0; i < 2; i++)
	{
		if (!cslic_der_tlv(&q, q_end, &tag, &value, &len))
			return 0;
	}
	if (!cslic_der_tlv(&q, q_end, &tag, &value, &len) || tag != 0x30)
		return 0;

	const unsigned char *v = value;
	const unsigned char *v_end = value + len;
	int t1, t2;
	const unsigned char *v1, *v2;
	size_t l1, l2;

	if (!cslic_der_tlv(&v, v_end, &t1, &v1, &l1))
		return 0;
	if (!cslic_der_tlv(&v, v_end, &t2, &v2, &l2))
		return 0;

	cslic_format_asn1_time(t1, v1, l1, not_before, nb_cap);
	cslic_format_asn1_time(t2, v2, l2, not_after, na_cap);

	return strcmp(not_before, "unknown") != 0 &&
		strcmp(not_after, "unknown") != 0;
}

static void cslic_xwc_start_chain(const br_x509_class **ctx, const char *server_name)
{
	cslic_x509 *x = (cslic_x509 *)(void *)ctx;

	x->leaf_len = 0;
	x->capturing = 0;
	x->leaf_done = 0;
	x->leaf_overflow = 0;
	x->name_ok = 0;

	(*x->inner)->start_chain(x->inner, server_name);
}

static void cslic_xwc_start_cert(const br_x509_class **ctx, uint32_t length)
{
	cslic_x509 *x = (cslic_x509 *)(void *)ctx;

	(*x->inner)->start_cert(x->inner, length);

	if (!x->leaf_done)
	{
		x->capturing = 1;
		x->leaf_len = 0;
		x->leaf_overflow = (length > x->leaf_cap);
	}
}

static void cslic_xwc_append(const br_x509_class **ctx,
	const unsigned char *buf, size_t len)
{
	cslic_x509 *x = (cslic_x509 *)(void *)ctx;

	(*x->inner)->append(x->inner, buf, len);

	if (x->capturing && !x->leaf_overflow)
	{
		if (x->leaf_len + len <= x->leaf_cap)
		{
			memcpy(x->leaf + x->leaf_len, buf, len);
			x->leaf_len += len;
		}
		else
		{
			x->leaf_overflow = 1;
		}
	}
}

static void cslic_xwc_end_cert(const br_x509_class **ctx)
{
	cslic_x509 *x = (cslic_x509 *)(void *)ctx;

	(*x->inner)->end_cert(x->inner);

	if (x->capturing)
	{
		x->capturing = 0;
		x->leaf_done = 1;

		if (!x->leaf_overflow && x->leaf_len > 0)
			x->name_ok = cslic_cert_san_matches(x->leaf, x->leaf_len, CSLIC_API_HOST);
	}
}

static unsigned cslic_xwc_end_chain(const br_x509_class **ctx)
{
	cslic_x509 *x = (cslic_x509 *)(void *)ctx;
	unsigned result = (*x->inner)->end_chain(x->inner);

	if (result == 0 && !x->name_ok)
		return BR_ERR_X509_BAD_SERVER_NAME;
	return result;
}

static const br_x509_pkey *cslic_xwc_get_pkey(
	const br_x509_class *const *ctx, unsigned *usages)
{
	cslic_x509 *x = (cslic_x509 *)(void *)ctx;
	return (*x->inner)->get_pkey(x->inner, usages);
}

static const br_x509_class cslic_x509_vtable = {
	sizeof(cslic_x509),
	cslic_xwc_start_chain,
	cslic_xwc_start_cert,
	cslic_xwc_append,
	cslic_xwc_end_cert,
	cslic_xwc_end_chain,
	cslic_xwc_get_pkey
};

static void cslic_format_peer_ip(const struct sockaddr *addr, char *dst, size_t cap)
{
	if (cap == 0)
		return;
	if (!addr || addr->sa_family != AF_INET)
	{
		cslic_copy(dst, cap, "unknown");
		return;
	}

	const struct sockaddr_in *in = (const struct sockaddr_in *)(const void *)addr;
	const unsigned char *b = (const unsigned char *)&in->sin_addr.s_addr;
	snprintf(dst, cap, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

static int cslic_open_connection(time_t deadline, char *err, size_t err_cap,
	char *peer, size_t peer_cap)
{
	struct addrinfo hints;
	struct addrinfo *result = NULL;

	if (peer_cap > 0)
		peer[0] = 0;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;

	int gai = getaddrinfo(CSLIC_API_HOST, CSLIC_API_PORT_TEXT, &hints, &result);
	if (gai != 0)
	{
		snprintf(err, err_cap, "DNS lookup failed (%d)", gai);
		return -1;
	}

	int fd = -1;
	for (struct addrinfo *ai = result; ai != NULL; ai = ai->ai_next)
	{
		cslic_format_peer_ip(ai->ai_addr, peer, peer_cap);
		int type = ai->ai_socktype | SOCK_NONBLOCK;
		int s = socket(ai->ai_family, type, ai->ai_protocol);
		if (s < 0)
			continue;

		int rc = connect(s, ai->ai_addr, (socklen_t)ai->ai_addrlen);
		if (rc == 0)
		{
			fd = s;
			break;
		}

		if (errno == EINPROGRESS)
		{
			for (;;)
			{
				time_t now = time(NULL);
				if (now >= deadline)
					break;

				struct pollfd pfd;
				pfd.fd = s;
				pfd.events = POLLOUT;
				pfd.revents = 0;

				int pr = poll(&pfd, 1, 1000);
				if (pr < 0 && errno == EINTR)
					continue;
				if (pr > 0)
				{
					int so_error = 0;
					socklen_t so_len = sizeof(so_error);
					if (getsockopt(s, SOL_SOCKET, SO_ERROR,
						&so_error, &so_len) == 0 && so_error == 0)
					{
						fd = s;
					}
					break;
				}
			}
		}

		if (fd >= 0)
			break;
		close(s);
	}

	freeaddrinfo(result);

	if (fd < 0)
		snprintf(err, err_cap, "connection failed");
	return fd;
}

static int cslic_sock_send(int fd, const unsigned char *data, size_t len,
	time_t deadline, int *timed_out, int *sock_errno)
{
	*timed_out = 0;
	*sock_errno = 0;

	while (len > 0)
	{
		ssize_t n = send(fd, data, len, MSG_NOSIGNAL);
		if (n > 0)
		{
			data += n;
			len -= (size_t)n;
			continue;
		}
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
		{
			if (time(NULL) >= deadline)
			{
				*timed_out = 1;
				return 0;
			}
			struct pollfd pfd;
			pfd.fd = fd;
			pfd.events = POLLOUT;
			pfd.revents = 0;
			int pr = poll(&pfd, 1, 500);
			if (pr < 0 && errno != EINTR)
			{
				*sock_errno = errno;
				return 0;
			}
			continue;
		}
		*sock_errno = (n < 0) ? errno : EPIPE;
		return 0;
	}
	return 1;
}

static int cslic_sock_recv(int fd, unsigned char *data, size_t cap,
	time_t deadline, int *timed_out, int *sock_errno)
{
	*timed_out = 0;
	*sock_errno = 0;

	for (;;)
	{
		ssize_t n = recv(fd, data, cap, 0);
		if (n >= 0)
			return (int)n;
		if (errno == EINTR)
			continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK)
		{
			if (time(NULL) >= deadline)
			{
				*timed_out = 1;
				return -1;
			}
			struct pollfd pfd;
			pfd.fd = fd;
			pfd.events = POLLIN;
			pfd.revents = 0;
			int pr = poll(&pfd, 1, 500);
			if (pr < 0 && errno != EINTR)
			{
				*sock_errno = errno;
				return -1;
			}
			continue;
		}
		*sock_errno = errno;
		return -1;
	}
}

static const char *cslic_stristr(const char *haystack, const char *needle)
{
	size_t needle_len = strlen(needle);
	if (needle_len == 0)
		return haystack;

	for (; *haystack; haystack++)
	{
		size_t i = 0;
		while (i < needle_len && haystack[i] != 0 &&
			tolower((unsigned char)haystack[i]) ==
			tolower((unsigned char)needle[i]))
		{
			i++;
		}
		if (i == needle_len)
			return haystack;
	}
	return NULL;
}

static size_t cslic_dechunk(char *body)
{
	size_t in = 0;
	size_t out = 0;

	while (body[in] != 0)
	{
		char *end = NULL;
		unsigned long chunk = strtoul(body + in, &end, 16);
		if (!end || end == body + in)
			break;

		while (*end == '\r' || *end == '\n')
			end++;
		in = (size_t)(end - body);

		if (chunk == 0)
			break;

		size_t remaining = strlen(body + in);
		if (chunk > remaining)
			chunk = remaining;
		if (chunk == 0)
			break;

		memmove(body + out, body + in, chunk);
		out += chunk;
		in += chunk;

		while (body[in] == '\r' || body[in] == '\n')
			in++;
	}

	body[out] = 0;
	return out;
}

static int cslic_parse_http(char *raw, size_t raw_len, cslic_api_resp *resp)
{
	if (raw_len == 0)
		return 0;

	raw[raw_len] = 0;
	memset(resp, 0, sizeof(*resp));

	char *header_end = strstr(raw, "\r\n\r\n");
	size_t separator = 4;
	if (!header_end)
	{
		header_end = strstr(raw, "\n\n");
		separator = 2;
	}

	char *body = raw;
	if (header_end)
		body = header_end + separator;

	if (!strncmp(raw, "HTTP/", 5))
	{
		const char *space = strchr(raw, ' ');
		if (space)
			resp->http_status = atoi(space + 1);
	}

	int chunked = 0;
	if (header_end)
	{
		char saved = *header_end;
		*header_end = 0;
		const char *te = cslic_stristr(raw, "transfer-encoding:");
		if (te && cslic_stristr(te, "chunked"))
			chunked = 1;
		*header_end = saved;
	}

	if (chunked)
		cslic_dechunk(body);

	char *line = body;
	while (line && *line)
	{
		char *nl = strchr(line, '\n');
		if (nl)
			*nl = 0;

		size_t len = strlen(line);
		if (len > 0 && line[len - 1] == '\r')
			line[--len] = 0;

		char *eq = strchr(line, '=');
		if (eq && eq != line)
		{
			*eq = 0;
			const char *key = line;
			const char *value = eq + 1;

			if (!strcmp(key, "ok"))
			{
				resp->ok = (value[0] == '1' && value[1] == 0);
			}
			else if (!strcmp(key, "error"))
			{
				cslic_copy(resp->error, sizeof(resp->error), value);
			}
			else if (!strcmp(key, "state"))
			{
				cslic_copy(resp->state, sizeof(resp->state), value);
			}
			else if (!strcmp(key, "message"))
			{
				cslic_copy(resp->message, sizeof(resp->message), value);
			}
			else if (!strcmp(key, "token"))
			{
				cslic_copy(resp->token, sizeof(resp->token), value);
			}
			else if (!strcmp(key, "discord"))
			{
				cslic_copy(resp->discord, sizeof(resp->discord), value);
			}
			else if (!strcmp(key, "time"))
			{
				/* The API always sends time as the last field. */
				resp->complete = 1;
			}
		}

		line = nl ? nl + 1 : NULL;
	}

	return 1;
}

static int cslic_https_post(const char *path, const char *body,
	cslic_api_resp *resp, char *err, size_t err_cap)
{
	char request[CSLIC_MAX_HTTP_BYTES + 1024];
	int request_len = snprintf(request, sizeof(request),
		"POST %s HTTP/1.1\r\n"
		"Host: %s\r\n"
		"User-Agent: csmt-engine/%s\r\n"
		"Accept: text/plain\r\n"
		"Accept-Encoding: identity\r\n"
		"Content-Type: text/plain; charset=utf-8\r\n"
		"Content-Length: %u\r\n"
		"Connection: close\r\n"
		"\r\n"
		"%s",
		path, CSLIC_API_HOST, CSLIC_ENGINE_VERSION,
		(unsigned)strlen(body), body);

	if (request_len <= 0 || request_len >= (int)sizeof(request))
	{
		snprintf(err, err_cap, "request too large");
		return 0;
	}

	char peer[64];
	time_t deadline = time(NULL) + CSLIC_HTTP_TIMEOUT_SECONDS;
	int fd = cslic_open_connection(deadline, err, err_cap, peer, sizeof(peer));
	if (fd < 0)
		return 0;

	unsigned char *iobuf = (unsigned char *)malloc(32768);
	unsigned char *leaf = (unsigned char *)malloc(4096);
	char *raw = (char *)malloc(CSLIC_MAX_HTTP_BYTES + 1);

	if (!iobuf || !leaf || !raw)
	{
		snprintf(err, err_cap, "out of memory");
		free(iobuf);
		free(leaf);
		free(raw);
		close(fd);
		return 0;
	}

	br_ssl_client_context cc;
	br_x509_minimal_context xc;
	cslic_x509 xw;

	memset(&xw, 0, sizeof(xw));
	br_ssl_client_init_full(&cc, &xc, cslic_trust_anchors,
		cslic_trust_anchor_count);

	time_t now = time(NULL);
	/* BearSSL counts days since 0000-01-01, not since the Unix epoch. */
	br_x509_minimal_set_time(&xc, (uint32_t)(now / 86400) + 719528,
		(uint32_t)(now % 86400));

	xw.vtable = &cslic_x509_vtable;
	xw.inner = &xc.vtable;
	xw.leaf = leaf;
	xw.leaf_cap = 4096;

	br_ssl_engine_set_buffer(&cc.eng, iobuf, 32768, 1);

	br_ssl_engine_set_x509(&cc.eng, &xw.vtable);

	unsigned char entropy[32];
	if (!cslic_random_bytes(entropy, sizeof(entropy)))
	{
		snprintf(err, err_cap, "no random source");
		free(iobuf);
		free(leaf);
		free(raw);
		close(fd);
		return 0;
	}
	br_ssl_engine_inject_entropy(&cc.eng, entropy, sizeof(entropy));

	if (!br_ssl_client_reset(&cc, CSLIC_API_HOST, 0))
	{
		snprintf(err, err_cap, "TLS init failed");
		free(iobuf);
		free(leaf);
		free(raw);
		close(fd);
		return 0;
	}

	size_t request_off = 0;
	size_t raw_len = 0;
	int request_flushed = 0;
	int peer_closed = 0;
	unsigned last_state = 0;
	char io_error[160];
	io_error[0] = 0;

	for (;;)
	{
		unsigned state = br_ssl_engine_current_state(&cc.eng);
		last_state = state;

		if (state & BR_SSL_CLOSED)
		{
			if (!io_error[0])
				snprintf(io_error, sizeof(io_error), "TLS engine closed");
			break;
		}
		if (state == 0)
		{
			if (!io_error[0])
				snprintf(io_error, sizeof(io_error), "TLS engine not ready");
			break;
		}

		int did_work = 0;

		if (state & BR_SSL_SENDREC)
		{
			size_t len = 0;
			unsigned char *buf = br_ssl_engine_sendrec_buf(&cc.eng, &len);
			if (buf && len > 0)
			{
				int send_timed_out = 0;
				int send_errno = 0;
				if (!cslic_sock_send(fd, buf, len, deadline,
					&send_timed_out, &send_errno))
				{
					if (send_timed_out)
						snprintf(io_error, sizeof(io_error),
							"TLS send timeout");
					else
						snprintf(io_error, sizeof(io_error),
							"TLS send failed (errno %d)", send_errno);
					break;
				}
				br_ssl_engine_sendrec_ack(&cc.eng, len);
				did_work = 1;
			}
		}

		if (state & BR_SSL_RECVAPP)
		{
			size_t len = 0;
			unsigned char *buf = br_ssl_engine_recvapp_buf(&cc.eng, &len);
			if (buf && len > 0)
			{
				size_t room = CSLIC_MAX_HTTP_BYTES - raw_len;
				size_t copy = len < room ? len : room;
				if (copy > 0)
				{
					memcpy(raw + raw_len, buf, copy);
					raw_len += copy;
				}
				br_ssl_engine_recvapp_ack(&cc.eng, len);
				did_work = 1;
				if (raw_len >= CSLIC_MAX_HTTP_BYTES)
				{
					if (!io_error[0])
						snprintf(io_error, sizeof(io_error),
							"response buffer full");
					break;
				}
			}
		}

		/*
		 * Send application data before reading from the socket.
		 * Right after the handshake BearSSL reports SENDAPP and RECVREC
		 * together. Waiting for the peer first would deadlock until the
		 * timeout because the server is still waiting for the request.
		 */
		if (state & BR_SSL_SENDAPP)
		{
			if (request_off < (size_t)request_len)
			{
				size_t len = 0;
				unsigned char *buf = br_ssl_engine_sendapp_buf(&cc.eng, &len);
				if (buf && len > 0)
				{
					size_t copy = (size_t)request_len - request_off;
					if (copy > len)
						copy = len;
					memcpy(buf, request + request_off, copy);
					br_ssl_engine_sendapp_ack(&cc.eng, copy);
					request_off += copy;
					did_work = 1;
				}
			}

			/*
			 * A short request does not fill a TLS record on its own.
			 * Flush once so BearSSL emits the record instead of
			 * waiting for more application data.
			 */
			if (request_off == (size_t)request_len && !request_flushed)
			{
				br_ssl_engine_flush(&cc.eng, 0);
				request_flushed = 1;
				did_work = 1;
			}
		}

		if (!did_work && (state & BR_SSL_RECVREC))
		{
			size_t len = 0;
			unsigned char *buf = br_ssl_engine_recvrec_buf(&cc.eng, &len);
			if (buf && len > 0)
			{
				int recv_timed_out = 0;
				int recv_errno = 0;
				int n = cslic_sock_recv(fd, buf, len, deadline,
					&recv_timed_out, &recv_errno);
				if (n > 0)
				{
					br_ssl_engine_recvrec_ack(&cc.eng, (size_t)n);
					did_work = 1;
				}
				else if (n == 0)
				{
					peer_closed = 1;
					if (!io_error[0])
						snprintf(io_error, sizeof(io_error),
							"peer closed connection");
					break;
				}
				else if (recv_timed_out)
				{
					if (!io_error[0])
						snprintf(io_error, sizeof(io_error),
							request_flushed ? "response read timeout"
							: "handshake read timeout");
					break;
				}
				else
				{
					snprintf(io_error, sizeof(io_error),
						"TLS receive failed (errno %d)", recv_errno);
					break;
				}
			}
		}

		if (!did_work)
		{
			if (time(NULL) >= deadline)
			{
				if (!io_error[0])
					snprintf(io_error, sizeof(io_error),
						request_flushed ? "response timeout"
						: "handshake timeout");
				break;
			}

			struct pollfd pfd;
			pfd.fd = fd;
			pfd.events = POLLIN;
			pfd.revents = 0;
			poll(&pfd, 1, 500);
		}
	}

	close(fd);

	unsigned tls_error = br_ssl_engine_last_error(&cc.eng);
	last_state = br_ssl_engine_current_state(&cc.eng);
	int ok = 0;
	char sys_utc[64];
	cslic_format_time((long long)now, sys_utc, sizeof(sys_utc));

	if (raw_len > 0 && cslic_parse_http(raw, raw_len, resp) && resp->complete)
	{
		/*
		 * The full line-based response arrived. A late transport
		 * error (for example, the peer closing without a TLS
		 * close_notify) does not invalidate it.
		 */
		ok = 1;
	}
	else if (tls_error == BR_ERR_X509_BAD_SERVER_NAME)
	{
		snprintf(err, err_cap,
			"TLS certificate does not match %s (peer %s, system UTC %s)",
			CSLIC_API_HOST, peer[0] ? peer : "unknown", sys_utc);
	}
	else if (tls_error == BR_ERR_X509_NOT_TRUSTED)
	{
		snprintf(err, err_cap,
			"TLS certificate is not trusted (peer %s, system UTC %s)",
			peer[0] ? peer : "unknown", sys_utc);
	}
	else if (tls_error == BR_ERR_X509_EXPIRED)
	{
		char not_before[40];
		char not_after[40];
		if (!cslic_cert_validity(leaf, xw.leaf_len, not_before,
			sizeof(not_before), not_after, sizeof(not_after)))
		{
			cslic_copy(not_before, sizeof(not_before), "unknown");
			cslic_copy(not_after, sizeof(not_after), "unknown");
		}
		snprintf(err, err_cap,
			"TLS certificate expired/not yet valid "
			"(system UTC %s, x509 days=%u sec=%u, peer %s, cert %s -> %s)",
			sys_utc, (unsigned)xc.days, (unsigned)xc.seconds,
			peer[0] ? peer : "unknown", not_before, not_after);
	}
	else if (tls_error != 0)
	{
		snprintf(err, err_cap,
			"TLS error %u (io=%s, state=0x%x, sent=%u/%u, flushed=%d, raw=%u, peer_closed=%d, system UTC %s, peer %s)",
			tls_error, io_error[0] ? io_error : "none", last_state,
			(unsigned)request_off, (unsigned)request_len, request_flushed,
			(unsigned)raw_len, peer_closed, sys_utc,
			peer[0] ? peer : "unknown");
	}
	else
	{
		const char *base = "empty server response";
		if (raw_len > 0)
			base = "incomplete server response";
		else if (io_error[0])
			base = io_error;

		snprintf(err, err_cap,
			"%s (io=%s, state=0x%x tls=%u, sent=%u/%u, flushed=%d, raw=%u, peer_closed=%d, utc %s, peer %s)",
			base, io_error[0] ? io_error : "none", last_state, tls_error,
			(unsigned)request_off, (unsigned)request_len, request_flushed,
			(unsigned)raw_len, peer_closed, sys_utc,
			peer[0] ? peer : "unknown");
	}

	free(iobuf);
	free(leaf);
	free(raw);
	return ok;
}

// ---------------------------------------------------------------------------
// License requests
// ---------------------------------------------------------------------------

static int cslic_error_is_definitive(const char *code)
{
	static const char *codes[] = {
		"license_revoked",
		"license_expired",
		"invalid_license",
		"build_revoked",
		"license_mismatch",
		"hardware_mismatch",
		"activation_reset",
		"activation_missing",
		"instance_limit",
		"ip_mismatch",
		"invalid_token",
		"token_expired"
	};

	for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++)
	{
		if (!strcmp(code, codes[i]))
			return 1;
	}
	return 0;
}

static void cslic_set_last_error(const char *text)
{
	pthread_mutex_lock(&s_lock);
	cslic_copy(s_last_error, sizeof(s_last_error), text);
	pthread_mutex_unlock(&s_lock);
}

static int cslic_last_error_changed(const char *text)
{
	pthread_mutex_lock(&s_lock);
	int changed = strcmp(s_last_error, text) != 0;
	cslic_copy(s_last_error, sizeof(s_last_error), text);
	pthread_mutex_unlock(&s_lock);
	return changed;
}

static void cslic_perform_request(const char *key, const char *token,
	const char *instance, const char *fingerprint)
{
	unsigned char rnd[16];
	char nonce[33];
	char body[8192];
	const char *path;

	if (!cslic_random_bytes(rnd, sizeof(rnd)))
	{
		if (cslic_last_error_changed("random source unavailable"))
			cslic_queue_msg("[cs-license] Cannot read random bytes; license check skipped.");
		return;
	}
	cslic_hex_encode(nonce, rnd, sizeof(rnd));

	if (token && token[0])
	{
		path = CSLIC_REVALIDATE_PATH;
		snprintf(body, sizeof(body),
			"token=%s\nfingerprint=%s\ninstance=%s\nnonce=%s\nversion=%s",
			token, fingerprint, instance, nonce, CSLIC_ENGINE_VERSION);
	}
	else
	{
		path = CSLIC_ACTIVATE_PATH;
		snprintf(body, sizeof(body),
			"key=%s\nfingerprint=%s\ninstance=%s\nbuild=%s\ncustomer=%s\nnonce=%s\nversion=%s",
			key, fingerprint, instance, CSLIC_BUILD_CODE,
			CSLIC_CUSTOMER_CODE, nonce, CSLIC_ENGINE_VERSION);
	}

	cslic_api_resp *resp = (cslic_api_resp *)malloc(sizeof(*resp));
	if (!resp)
		return;

	char err[512];
	err[0] = 0;

	int ok = cslic_https_post(path, body, resp, err, sizeof(err));
	time_t now = time(NULL);

	if (!ok)
	{
		pthread_mutex_lock(&s_lock);
		s_next_action = now + CSLIC_RETRY_SECONDS;
		int allowed = cslic_claims_allowed(&s_claims, now);
		char discord[sizeof(s_discord)];
		cslic_copy(discord, sizeof(discord), s_discord);
		pthread_mutex_unlock(&s_lock);

		__atomic_store_n(&s_mt_allowed, allowed ? 1 : 0, __ATOMIC_RELEASE);

		if (cslic_last_error_changed(err))
		{
			cslic_queue_msg("[cs-license] License check failed: %s", err);
			if (discord[0])
				cslic_queue_msg("[cs-license] Support: %s", discord);
			else
				cslic_queue_msg("[cs-license] Support: %s", CSLIC_SUPPORT_URL);
			if (!allowed)
				cslic_queue_msg("[cs-license] MT features are disabled until the license can be validated.");
		}

		free(resp);
		return;
	}

	if (resp->ok && resp->token[0])
	{
		cslic_claims claims;
		if (cslic_verify_token(resp->token, &claims))
		{
			char token_path[768];
			char token_line[CSLIC_MAX_TOKEN_BYTES + 2];
			int line_len = snprintf(token_line, sizeof(token_line), "%s\n",
				resp->token);

			pthread_mutex_lock(&s_lock);
			cslic_copy(s_token, sizeof(s_token), resp->token);
			s_claims = claims;
			if (claims.discord[0])
				cslic_copy(s_discord, sizeof(s_discord), claims.discord);
			s_last_error[0] = 0;
			s_last_success = now;
			s_next_action = cslic_next_revalidate_time(&claims, now);
			cslic_path(token_path, sizeof(token_path), CSLIC_TOKEN_FILE);
			if (line_len > 0 && line_len < (int)sizeof(token_line))
				cslic_write_text_file(token_path, token_line, (size_t)line_len);
			cslic_save_state();
			pthread_mutex_unlock(&s_lock);

			__atomic_store_n(&s_mt_allowed, 1, __ATOMIC_RELEASE);

			char until[64];
			char grace[64];
			cslic_format_time(claims.exp, until, sizeof(until));
			cslic_format_time(claims.grace, grace, sizeof(grace));
			cslic_queue_msg("[cs-license] License OK for %s. Expires %s (grace %s).",
				CSLIC_BUILD_CODE, until, grace);
			cslic_queue_msg("[cs-license] MT gate OPEN. Set sv_mt_pmove 1 to use it.");
			if (s_discord[0])
				cslic_queue_msg("[cs-license] Support: %s", s_discord);

			free(resp);
			return;
		}

		cslic_last_error_changed("invalid_token");
		pthread_mutex_lock(&s_lock);
		s_token[0] = 0;
		memset(&s_claims, 0, sizeof(s_claims));
		/*
		 * A revalidation failure means the key is still present, so
		 * fall back to activation immediately. If activation itself
		 * produced the bad token, wait before trying again.
		 */
		s_next_action = (token && token[0]) ? now
			: now + CSLIC_DEFINITIVE_RETRY_SECONDS;
		pthread_mutex_unlock(&s_lock);
		__atomic_store_n(&s_mt_allowed, 0, __ATOMIC_RELEASE);
		cslic_queue_msg("[cs-license] License server returned an invalid token. MT gate CLOSED.");
		free(resp);
		return;
	}

	const char *code = resp->error[0] ? resp->error : "unknown_error";
	const char *message = resp->message[0] ? resp->message : code;
	int definitive = cslic_error_is_definitive(code);

	if (definitive)
	{
		char token_path[768];
		cslic_path(token_path, sizeof(token_path), CSLIC_TOKEN_FILE);
		unlink(token_path);

		pthread_mutex_lock(&s_lock);
		s_token[0] = 0;
		memset(&s_claims, 0, sizeof(s_claims));
		cslic_copy(s_last_error, sizeof(s_last_error), code);
		/*
		 * If this was a revalidation, activate with the stored key
		 * right away. Definitive activation errors keep the slow
		 * retry so the API is not hammered.
		 */
		s_next_action = (token && token[0]) ? now
			: now + CSLIC_DEFINITIVE_RETRY_SECONDS;
		if (resp->discord[0])
			cslic_copy(s_discord, sizeof(s_discord), resp->discord);
		cslic_save_state();
		pthread_mutex_unlock(&s_lock);

		__atomic_store_n(&s_mt_allowed, 0, __ATOMIC_RELEASE);

		cslic_queue_msg("[cs-license] License rejected: %s (%s)", message, code);
		if (s_discord[0])
			cslic_queue_msg("[cs-license] Support: %s", s_discord);
	}
	else
	{
		pthread_mutex_lock(&s_lock);
		s_next_action = now + CSLIC_RETRY_SECONDS;
		int allowed = cslic_claims_allowed(&s_claims, now);
		cslic_copy(s_last_error, sizeof(s_last_error), code);
		if (resp->discord[0])
			cslic_copy(s_discord, sizeof(s_discord), resp->discord);
		char discord[sizeof(s_discord)];
		cslic_copy(discord, sizeof(discord), s_discord);
		pthread_mutex_unlock(&s_lock);

		__atomic_store_n(&s_mt_allowed, allowed ? 1 : 0, __ATOMIC_RELEASE);

		cslic_queue_msg("[cs-license] License server: %s (%s)", message, code);
		if (!allowed)
			cslic_queue_msg("[cs-license] MT features are disabled until the license can be validated.");
		if (discord[0])
			cslic_queue_msg("[cs-license] Support: %s", discord);
	}

	free(resp);
}

// ---------------------------------------------------------------------------
// Worker thread
// ---------------------------------------------------------------------------

static void *cslic_thread_main(void *arg)
{
	(void)arg;

	for (;;)
	{
		if (__atomic_load_n(&s_stop_flag, __ATOMIC_ACQUIRE))
			break;

		int action = 0;
		char key[sizeof(s_key)];
		char token[sizeof(s_token)];
		char instance[sizeof(s_instance)];
		char fingerprint[sizeof(s_fingerprint)];

		pthread_mutex_lock(&s_lock);
		time_t now = time(NULL);
		int allowed = cslic_claims_allowed(&s_claims, now);
		__atomic_store_n(&s_mt_allowed, allowed ? 1 : 0, __ATOMIC_RELEASE);

		if (s_force_request)
		{
			action = 1;
			s_force_request = 0;
		}
		else if (s_key[0] && now >= s_next_action)
		{
			action = 1;
		}

		cslic_copy(key, sizeof(key), s_key);
		cslic_copy(token, sizeof(token), s_token);
		cslic_copy(instance, sizeof(instance), s_instance);
		cslic_copy(fingerprint, sizeof(fingerprint), s_fingerprint);
		pthread_mutex_unlock(&s_lock);

		if (action && key[0])
			cslic_perform_request(key, token, instance, fingerprint);

		struct timespec pause;
		pause.tv_sec = 0;
		pause.tv_nsec = 250000000L;
		nanosleep(&pause, NULL);
	}

	return NULL;
}

// ---------------------------------------------------------------------------
// Console commands
// ---------------------------------------------------------------------------

static void cslic_mask_key(const char *key, char *out, size_t cap)
{
	size_t len = strlen(key);
	if (len < 8)
	{
		cslic_copy(out, cap, "(invalid)");
		return;
	}
	snprintf(out, cap, "%.9s****%s", key, key + len - 4);
}

static void cslic_cmd_key_f(void)
{
	if (Cmd_Argc() < 2)
	{
		Con_Printf("usage: cs_license_key CSMT-XXXX-XXXX-XXXX-XXXX\n");
		return;
	}

	char normalized[40];
	if (!cslic_normalize_key(Cmd_Argv(1), normalized, sizeof(normalized)))
	{
		Con_Printf("[cs-license] Invalid license key. Expected CSMT-XXXX-XXXX-XXXX-XXXX.\n");
		return;
	}

	char path[768];
	char token_path[768];
	char line[64];
	cslic_path(path, sizeof(path), CSLIC_KEY_FILE);
	int len = snprintf(line, sizeof(line), "%s\n", normalized);
	if (len <= 0 || !cslic_write_text_file(path, line, (size_t)len))
	{
		Con_Printf("[cs-license] Could not write %s\n", path);
		return;
	}

	/* A new key must not be validated with the previous license token. */
	cslic_path(token_path, sizeof(token_path), CSLIC_TOKEN_FILE);
	unlink(token_path);

	pthread_mutex_lock(&s_lock);
	cslic_copy(s_key, sizeof(s_key), normalized);
	s_token[0] = 0;
	memset(&s_claims, 0, sizeof(s_claims));
	s_last_error[0] = 0;
	s_force_request = 1;
	s_next_action = 0;
	pthread_mutex_unlock(&s_lock);

	Con_Printf("[cs-license] License key saved to %s. Contacting the server...\n", path);
}

static void cslic_cmd_activate_f(void)
{
	pthread_mutex_lock(&s_lock);
	int have_key = s_key[0] != 0;
	if (have_key)
	{
		s_force_request = 1;
		s_next_action = 0;
	}
	pthread_mutex_unlock(&s_lock);

	if (!have_key)
	{
		char path[768];
		cslic_path(path, sizeof(path), CSLIC_KEY_FILE);
		Con_Printf("[cs-license] No license key. Put it in %s or run cs_license_key.\n", path);
		return;
	}

	Con_Printf("[cs-license] Contacting the license server...\n");
}

static void cslic_cmd_status_f(void)
{
	char key[sizeof(s_key)];
	char instance[sizeof(s_instance)];
	char fingerprint[sizeof(s_fingerprint)];
	char discord[sizeof(s_discord)];
	char last_error[sizeof(s_last_error)];
	cslic_claims claims;
	time_t next_action;
	time_t last_success;
	int gate;

	pthread_mutex_lock(&s_lock);
	cslic_copy(key, sizeof(key), s_key);
	cslic_copy(instance, sizeof(instance), s_instance);
	cslic_copy(fingerprint, sizeof(fingerprint), s_fingerprint);
	cslic_copy(discord, sizeof(discord), s_discord);
	cslic_copy(last_error, sizeof(last_error), s_last_error);
	claims = s_claims;
	next_action = s_next_action;
	last_success = s_last_success;
	pthread_mutex_unlock(&s_lock);

	gate = __atomic_load_n(&s_mt_allowed, __ATOMIC_ACQUIRE);

	Con_Printf("[cs-license] customer=%s build=%s feature=%s\n",
		CSLIC_CUSTOMER_CODE, CSLIC_BUILD_CODE, CSLIC_FEATURE);
	Con_Printf("[cs-license] api=%s port=%s\n", CSLIC_API_HOST, CSLIC_API_PORT_TEXT);

	if (key[0])
	{
		char masked[64];
		cslic_mask_key(key, masked, sizeof(masked));
		Con_Printf("[cs-license] key=%s\n", masked);
	}
	else
	{
		char path[768];
		cslic_path(path, sizeof(path), CSLIC_KEY_FILE);
		Con_Printf("[cs-license] key=(missing; expected at %s)\n", path);
	}

	Con_Printf("[cs-license] instance=%s\n", instance);
	Con_Printf("[cs-license] fingerprint=%s\n", fingerprint);

	if (claims.valid)
	{
		char expires[64];
		char grace[64];
		char next[64];
		cslic_format_time(claims.exp, expires, sizeof(expires));
		cslic_format_time(claims.grace, grace, sizeof(grace));
		cslic_format_time((long long)next_action, next, sizeof(next));
		Con_Printf("[cs-license] token=valid expires=%s grace=%s\n", expires, grace);
		Con_Printf("[cs-license] next_check=%s\n", next);
	}
	else
	{
		Con_Printf("[cs-license] token=none\n");
	}

	if (last_success)
	{
		char last[64];
		cslic_format_time((long long)last_success, last, sizeof(last));
		Con_Printf("[cs-license] last_success=%s\n", last);
	}

	Con_Printf("[cs-license] mt_gate=%s\n", gate ? "OPEN" : "CLOSED");

	cvar_t *mt = Cvar_FindVar("sv_mt_pmove");
	Con_Printf("[cs-license] sv_mt_pmove=%s (must be 1 as well)\n",
		mt && mt->string ? mt->string : "0");

	if (last_error[0])
		Con_Printf("[cs-license] last_error=%s\n", last_error);

	if (discord[0])
		Con_Printf("[cs-license] support=%s\n", discord);
	else
		Con_Printf("[cs-license] support=%s\n", CSLIC_SUPPORT_URL);
}

static void cslic_register_commands(void)
{
	Cmd_AddCommand("cs_license_key", cslic_cmd_key_f);
	Cmd_AddCommand("cs_license_status", cslic_cmd_status_f);
	Cmd_AddCommand("cs_license_activate", cslic_cmd_activate_f);
}

// ---------------------------------------------------------------------------
// Public interface
// ---------------------------------------------------------------------------

void CS_License_Init(void)
{
	if (s_initialized)
		return;
	s_initialized = 1;

	memset(&s_claims, 0, sizeof(s_claims));
	s_key[0] = 0;
	s_token[0] = 0;
	s_discord[0] = 0;
	s_last_error[0] = 0;

	cslic_resolve_base_dir();
	cslic_copy(s_discord, sizeof(s_discord), CSLIC_DISCORD_FALLBACK);

	if (!cslic_init_identity())
	{
		Con_Printf("[cs-license] ERROR: cannot create %s next to the engine. License checks are disabled.\n",
			CSLIC_STATE_FILE);
		cslic_register_commands();
		return;
	}

	int key_state = cslic_load_key();
	if (key_state < 0)
	{
		char path[768];
		cslic_path(path, sizeof(path), CSLIC_KEY_FILE);
		Con_Printf("[cs-license] Ignoring invalid key file %s\n", path);
	}

	cslic_load_token();
	cslic_register_commands();

	Con_Printf("[cs-license] customer=%s build=%s feature=%s\n",
		CSLIC_CUSTOMER_CODE, CSLIC_BUILD_CODE, CSLIC_FEATURE);
	Con_Printf("[cs-license] engine build %s %s\n", __DATE__, __TIME__);
	Con_Printf("[cs-license] base_dir=%s\n", s_base_dir);

#ifdef SV_FORCED_PORT
	Con_Printf("[cs-license] Engine pinned to port %d, license API %s\n",
		(int)SV_FORCED_PORT, CSLIC_API_HOST);
#endif

	char support[sizeof(s_discord)];
	if (s_discord[0])
		cslic_copy(support, sizeof(support), s_discord);
	else
		cslic_copy(support, sizeof(support), CSLIC_SUPPORT_URL);

	if (!s_key[0])
	{
		char path[768];
		cslic_path(path, sizeof(path), CSLIC_KEY_FILE);
		Con_Printf("[cs-license] No license key. Put it in %s or run: cs_license_key CSMT-XXXX-XXXX-XXXX-XXXX\n",
			path);
		Con_Printf("[cs-license] MT gate CLOSED. Support: %s\n", support);
	}
	else if (!s_claims.valid)
	{
		Con_Printf("[cs-license] License key loaded. Waiting for activation...\n");
		Con_Printf("[cs-license] MT gate CLOSED until activation succeeds. Support: %s\n",
			support);
	}
	else
	{
		char expires[64];
		char grace[64];
		cslic_format_time(s_claims.exp, expires, sizeof(expires));
		cslic_format_time(s_claims.grace, grace, sizeof(grace));
		int allowed = cslic_claims_allowed(&s_claims, time(NULL));

		Con_Printf("[cs-license] Token valid until %s (grace %s). MT gate %s.\n",
			expires, grace, allowed ? "OPEN" : "CLOSED");
		if (allowed)
			Con_Printf("[cs-license] Set sv_mt_pmove 1 to enable multithreaded movement.\n");
	}

	if (s_key[0])
	{
		time_t now = time(NULL);
		if (s_claims.valid)
			s_next_action = cslic_next_revalidate_time(&s_claims, now);
		else
			s_next_action = now;
	}

	__atomic_store_n(&s_mt_allowed,
		cslic_claims_allowed(&s_claims, time(NULL)) ? 1 : 0,
		__ATOMIC_RELEASE);

	if (pthread_create(&s_thread, NULL, cslic_thread_main, NULL) == 0)
	{
		s_thread_started = 1;
	}
	else
	{
		Con_Printf("[cs-license] ERROR: cannot start license worker. MT gate CLOSED.\n");
		__atomic_store_n(&s_mt_allowed, 0, __ATOMIC_RELEASE);
	}
}

void CS_License_Frame(void)
{
	for (;;)
	{
		char msg[CSLIC_MSG_LEN];

		pthread_mutex_lock(&s_lock);
		if (s_msg_tail == s_msg_head)
		{
			pthread_mutex_unlock(&s_lock);
			break;
		}
		cslic_copy(msg, sizeof(msg), s_msgs[s_msg_tail]);
		s_msg_tail = (s_msg_tail + 1) % CSLIC_MSG_SLOTS;
		pthread_mutex_unlock(&s_lock);

		Con_Printf("%s\n", msg);
	}
}

void CS_License_Shutdown(void)
{
	if (!s_thread_started)
		return;

	__atomic_store_n(&s_stop_flag, 1, __ATOMIC_RELEASE);
	pthread_join(s_thread, NULL);
	s_thread_started = 0;
	__atomic_store_n(&s_mt_allowed, 0, __ATOMIC_RELEASE);
}

int CS_License_MTAllowed(void)
{
	return __atomic_load_n(&s_mt_allowed, __ATOMIC_ACQUIRE);
}

int CS_License_ServerAllowed(void)
{
	return CS_License_MTAllowed();
}
