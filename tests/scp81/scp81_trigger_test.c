/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * Trigger parser (GP Amendment B 3.7) against the test vectors: decoded fields,
 * completion of missing fields from the SD defaults (Table 3-4), and truncations.
 */

#include <errno.h>
#include "src/softsim/uicc/uicc_scp81_param.h"
#include "vec_util.h"
#include "scp81_vectors.h"

#define N(a) (sizeof(a) / sizeof((a)[0]))

static void check(const struct v_trigger *v, const struct ss_scp81_params *p)
{
	uint8_t b[256];
	size_t n;

	if (v->conn) {
		n = h2b(v->conn, b, sizeof(b));
		assert(p->have_conn);
		expect_bytes("conn", p->conn, p->conn_len, b, n);
	} else {
		assert(!p->have_conn);
	}
	if (v->psk_id) {
		assert(p->have_sec);
		expect_bytes("psk_id", p->psk_id, p->psk_id_len, (const uint8_t *)v->psk_id, strlen(v->psk_id));
		assert(p->kvn == v->kvn && p->kid == v->kid);
	} else {
		assert(!p->have_sec);
	}
	if (v->retry) {
		assert(p->have_retry && p->retry_counter == v->retry_counter && p->retry_delay_s == v->retry_s);
	} else {
		assert(!p->have_retry);
	}
	assert(p->have_host == (v->host != NULL));
	assert(!v->host || strcmp(p->host, v->host) == 0);
	assert(p->have_agent_id == (v->agent != NULL));
	assert(!v->agent || strcmp(p->agent_id, v->agent) == 0);
	assert(p->have_uri == (v->uri != NULL));
	assert(!v->uri || strcmp(p->uri, v->uri) == 0);
}

int main(void)
{
	uint8_t t[512], sd[512];
	size_t i, n, k, sd_len;
	struct ss_scp81_params p;

	for (i = 0; i < N(v_triggers); i++) {
		const struct v_trigger *v = &v_triggers[i];
		n = h2b(v->tlv, t, sizeof(t));
		memset(&p, 0, sizeof(p));
		assert(ss_scp81_trigger_parse(t, n, &p) == 0);
		check(v, &p);
		/* every truncation is rejected (or, for a cut at a TLV boundary inside
		 * '83', parsed without reading past the end: ASan watches that) */
		for (k = 0; k < n; k++) {
			uint8_t *c = malloc(k ? k : 1);
			memcpy(c, t, k);
			memset(&p, 0, sizeof(p));
			assert(ss_scp81_trigger_parse(c, k, &p) == -EINVAL);
			free(c);
		}
		printf("trigger %s: ok\n", v->name);
	}

	sd_len = h2b(v_sd_defaults, sd, sizeof(sd));
	for (i = 0; i < N(v_missing); i++) {
		const struct v_trigger *v = &v_missing[i];
		n = h2b(v->tlv, t, sizeof(t));
		memset(&p, 0, sizeof(p));
		assert(ss_scp81_trigger_parse(t, n, &p) == 0);
		assert(ss_scp81_params_merge(&p, sd, sd_len) == 0);
		assert(ss_scp81_params_complete(&p) == 0);
		check(v, &p);
		printf("missing %s: ok\n", v->name);
	}

	/* Opaque PSK identities (operator-defined, any byte values) of 74, 128 and 255
	 * bytes, synthetic: '81' L '83' L '85' L { L(id) id '02' '40' '01' } */
	{
		static const size_t lens[] = { 74, 128, 255 };
		for (i = 0; i < N(lens); i++) {
			size_t idl = lens[i], sl = 1 + idl + 3, o = 0, il, j;
			uint8_t id[255];
			for (j = 0; j < idl; j++)
				id[j] = (uint8_t)(j * 37 + 11); /* includes 00, CR, LF, FF */
			il = sl + (sl < 0x80 ? 2 : sl < 0x100 ? 3 : 4);
			t[o++] = 0x81;
			t[o++] = 0x82;
			t[o++] = (il + 4) >> 8;
			t[o++] = (il + 4) & 0xff;
			t[o++] = 0x83;
			t[o++] = 0x82;
			t[o++] = il >> 8;
			t[o++] = il & 0xff;
			t[o++] = 0x85;
			if (sl >= 0x100) {
				t[o++] = 0x82;
				t[o++] = sl >> 8;
			} else if (sl >= 0x80) {
				t[o++] = 0x81;
			}
			t[o++] = sl & 0xff;
			t[o++] = idl;
			memcpy(&t[o], id, idl);
			o += idl;
			t[o++] = 0x02;
			t[o++] = 0x40;
			t[o++] = 0x01;
			memset(&p, 0, sizeof(p));
			assert(ss_scp81_trigger_parse(t, o, &p) == 0);
			assert(p.have_sec && p.kvn == 0x40 && p.kid == 0x01);
			expect_bytes("opaque psk id", p.psk_id, p.psk_id_len, id, idl);
			/* the SD defaults do not override it */
			assert(ss_scp81_params_merge(&p, sd, sd_len) == 0 && ss_scp81_params_complete(&p) == 0);
			expect_bytes("opaque psk id after merge", p.psk_id, p.psk_id_len, id, idl);
			printf("psk_id opaque %zu bytes: ok\n", idl);
		}
	}

	/* Timer TLV: 25/A5, swapped semi-octets (TS 102 223 8.38) */
	{
		static const uint8_t t1[] = { 0x25, 0x03, 0x00, 0x00, 0x10 }; /* 1 s */
		static const uint8_t t2[] = { 0xa5, 0x03, 0x10, 0x30, 0x54 }; /* 01:03:45 */
		static const uint8_t t3[] = { 0x25, 0x02, 0x00, 0x00 };
		uint32_t s;
		assert(ss_scp81_timer_value(t1, sizeof(t1), &s) == 0 && s == 1);
		assert(ss_scp81_timer_value(t2, sizeof(t2), &s) == 0 && s == 3600 + 3 * 60 + 45);
		assert(ss_scp81_timer_value(t3, sizeof(t3), &s) == -EINVAL);
		printf("timer: ok\n");
	}

	/* header values: no CR/LF/controls (header injection) */
	assert(ss_scp81_header_safe((const uint8_t *)"ras.example", 11, false));
	assert(!ss_scp81_header_safe((const uint8_t *)"a\r\nX: y", 7, true));
	assert(!ss_scp81_header_safe((const uint8_t *)"a b", 3, false));
	printf("header_safe: ok\n");
	return 0;
}
