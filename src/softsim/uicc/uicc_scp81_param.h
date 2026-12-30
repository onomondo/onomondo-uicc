/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * SCP81 administration session triggering parameters (GP Amendment B v1.1.1 3.7):
 * parsing of the trigger TLV '81' (Table 3-3) and of the Security Domain
 * administration session parameters (Table 3-4), and merging them: values in
 * the trigger win, then the triggered SD's, then the ISD's.
 */

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define SS_SCP81_TAG_TRIGGER 0x81
#define SS_SCP81_TAG_SD_PARAMS 0x83
#define SS_SCP81_TAG_CONN 0x84
#define SS_SCP81_TAG_SECURITY 0x85
#define SS_SCP81_TAG_RETRY 0x86
#define SS_SCP81_TAG_HTTP_POST 0x89
#define SS_SCP81_TAG_HOST 0x8A
#define SS_SCP81_TAG_AGENT_ID 0x8B
#define SS_SCP81_TAG_URI 0x8C

#define SS_SCP81_CONN_MAX 128
/* PSK identity: opaque bytes (operator-defined or the SGP.02 hex form), up to what
 * the one-byte length in tag '85' allows (Amendment B Table 3-6; 3.7.3 asks for at
 * least 32). Copied unchanged into the TLS ClientKeyExchange (RFC 4279). */
#define SS_SCP81_PSK_ID_MAX 255
#define SS_SCP81_STR_MAX 192
#define SS_SCP81_REPORT_MAX 64

struct ss_scp81_params {
	/* '84': COMPREHENSION-TLVs for OPEN CHANNEL (Table 3-5) */
	bool have_conn;
	uint8_t conn[SS_SCP81_CONN_MAX];
	size_t conn_len;

	/* '85': PSK identity and key set (Table 3-6) */
	bool have_sec;
	uint8_t psk_id[SS_SCP81_PSK_ID_MAX];
	size_t psk_id_len;
	uint8_t kvn;
	uint8_t kid;

	/* '86': retry policy (Table 3-7) */
	bool have_retry;
	uint16_t retry_counter;
	uint32_t retry_delay_s;
	uint8_t retry_report[SS_SCP81_REPORT_MAX];
	size_t retry_report_len;

	/* '89' { '8A' Host, '8B' X-Admin-From, '8C' URI } (Tables 3-8 to 3-10) */
	bool have_host, have_agent_id, have_uri;
	char host[SS_SCP81_STR_MAX + 1];
	char agent_id[SS_SCP81_STR_MAX + 1];
	char uri[SS_SCP81_STR_MAX + 1];
};

/*! Parse a trigger: '81' L { ['83' L { '84' | '85' | '86' | '89' ... }] }.
 *  Fields that are present are set in p (which the caller zeroes).
 *  \returns 0 on success, -EINVAL on malformed input. */
int ss_scp81_trigger_parse(const uint8_t *trig, size_t len, struct ss_scp81_params *p);

/*! Complete p with the SD parameters (contents of Table 3-4 tag '85', i.e. the
 *  '84'/'85'/'86'/'89' TLVs). Only fields still missing in p are taken.
 *  \returns 0 on success, -EINVAL on malformed input (p is then unchanged). */
int ss_scp81_params_merge(struct ss_scp81_params *p, const uint8_t *sd, size_t len);

/*! Check that everything needed to open a session is present.
 *  \returns 0 if complete, -ENOENT otherwise. */
int ss_scp81_params_complete(const struct ss_scp81_params *p);

/*! Decode a Timer Value TLV ('25' or 'A5', length 3, swapped semi-octets,
 *  TS 102 223 8.38) into seconds. \returns 0 or -EINVAL. */
int ss_scp81_timer_value(const uint8_t *tlv, size_t len, uint32_t *seconds);

/*! Check that a header value is printable ASCII without CR/LF/SP/control
 *  characters (prevents header injection). */
bool ss_scp81_header_safe(const uint8_t *s, size_t len, bool allow_space);
