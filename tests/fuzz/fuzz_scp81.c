/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * libFuzzer harnesses for the SCP81 parsers that see data from the network:
 *   FUZZ_SCP81_TRIGGER   trigger TLV (SMS) + merge with SD parameters
 *   FUZZ_SCP81_EXPANDED  expanded remote APDU format runner (SMS and HTTP bodies)
 *   FUZZ_SCP81_HTTP      HTTP response parser (from the admin server)
 * Inputs are copied to exact-size heap buffers so over-reads show up in ASan.
 */

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "src/softsim/uicc/uicc_scp81_param.h"
#include "src/softsim/uicc/uicc_expanded.h"
#include "src/softsim/uicc/uicc_scp81_http.h"

#ifdef NDEBUG
#error "the post-conditions are asserts"
#endif

#if defined(FUZZ_SCP81_EXPANDED)
/* A card that answers from the fuzz input: the C-APDU's first byte picks the SW
 * and the response length, so all response paths (data, warnings, errors,
 * truncation) are reachable. */
static size_t fake_apdu(void *priv, const uint8_t *capdu, size_t capdu_len, uint8_t *rapdu, size_t rapdu_max)
{
	size_t n;
	(void)priv;
	assert(capdu_len >= 4 && rapdu_max >= 2 && rapdu_max <= SS_EXP_RAPDU_MAX);
	n = (capdu[capdu_len - 1] * 5u) % (rapdu_max - 1);
	memset(rapdu, 0xa5, n);
	switch (capdu[0] & 3) {
	case 0:
		rapdu[n] = 0x90;
		rapdu[n + 1] = 0x00;
		break;
	case 1:
		rapdu[n] = 0x62;
		rapdu[n + 1] = 0xf1;
		break;
	case 2:
		rapdu[n] = 0x6a;
		rapdu[n + 1] = 0x82;
		break;
	default:
		rapdu[n] = 0x91;
		rapdu[n + 1] = 0x10;
		break;
	}
	return n + 2;
}
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	uint8_t *in;

	if (size > 8192)
		return 0;
	in = malloc(size ? size : 1);
	if (!in)
		return 0;
	memcpy(in, data, size);

#if defined(FUZZ_SCP81_TRIGGER)
	{
		struct ss_scp81_params p = { 0 };
		size_t half = size / 2;
		/* first half: trigger, second half: SD parameters */
		if (ss_scp81_trigger_parse(in, half, &p) == 0) {
			ss_scp81_params_merge(&p, in + half, size - half);
			ss_scp81_params_complete(&p);
			assert(p.conn_len <= sizeof(p.conn) && p.psk_id_len <= sizeof(p.psk_id));
			assert(strlen(p.host) < sizeof(p.host) && strlen(p.uri) < sizeof(p.uri));
		}
	}
#elif defined(FUZZ_SCP81_EXPANDED)
	{
		static uint8_t out[2048];
		size_t out_len = 0, out_max = 64 + (size % 1984);
		struct ss_exp_chain chain = { .active = size & 1 };
		struct ss_exp_result res;
		int rc = ss_expanded_run(in, size, (size & 2) ? &chain : NULL, fake_apdu, NULL, out, out_max, &out_len,
					 &res);
		assert(rc != 0 || (out_len >= 2 && out_len <= out_max));
		assert(rc != 0 || out[0] == 0xab || out[0] == 0xaf);
	}
#elif defined(FUZZ_SCP81_HTTP)
	{
		static uint8_t body[4096];
		struct ss_http_rsp rsp;
		int rc = ss_http_parse_response(in, size, body, sizeof(body), &rsp);
		assert(rc <= (int)size);
		if (rc > 0) {
			assert(rsp.body_len <= sizeof(body));
			assert(!rsp.have_next_uri || rsp.next_uri[0] == '/');
			assert(rsp.target_aid_len <= sizeof(rsp.target_aid));
		}
	}
#else
#error "define one of FUZZ_SCP81_TRIGGER, FUZZ_SCP81_EXPANDED, FUZZ_SCP81_HTTP"
#endif
	free(in);
	return 0;
}
