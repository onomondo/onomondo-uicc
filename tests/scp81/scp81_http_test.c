/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * HTTP POST requests and responses (GP Amendment B 3.4, SGP.02 2.4.4.2) against
 * the test vectors: the card's requests byte for byte, the server's responses
 * whole and in every prefix (more data needed), and malformed responses.
 */

#include <errno.h>
#include "src/softsim/uicc/uicc_scp81_http.h"
#include "vec_util.h"
#include "scp81_vectors.h"

#define N(a) (sizeof(a) / sizeof((a)[0]))

static enum ss_http_ct ct_of(const char *s)
{
	if (!s)
		return SS_HTTP_CT_NONE;
	if (strcmp(s, SS_HTTP_CT_GP_REQ) == 0)
		return SS_HTTP_CT_GP;
	if (strcmp(s, SS_HTTP_CT_ETSI_REQ) == 0)
		return SS_HTTP_CT_ETSI;
	printf("unknown request content type %s\n", s);
	assert(0);
	return SS_HTTP_CT_OTHER;
}

static int parse_str(const char *s, uint8_t *body, size_t body_max, struct ss_http_rsp *rsp)
{
	return ss_http_parse_response((const uint8_t *)s, strlen(s), body, body_max, rsp);
}

int main(void)
{
	static uint8_t in[8192], out[8192], body[4096], exp_body[4096];
	size_t i, k, n, out_len, exp_len;
	struct ss_http_rsp rsp;
	unsigned int nreq = 0, nrsp = 0;

	for (i = 0; i < N(v_http); i++) {
		const struct v_http *v = &v_http[i];
		n = h2b(v->bytes, in, sizeof(in));
		exp_len = h2b(v->body, exp_body, sizeof(exp_body));
		if (strcmp(v->kind, "request") == 0) {
			struct ss_http_req r = {
				.uri = v->uri,
				.host = v->host,
				.agent_id = v->agent,
				.ct = ct_of(v->ct),
				.script_status = v->script_status,
				.resume = v->resume,
				.chunked = v->framing && strcmp(v->framing, "chunked") == 0,
			};
			out_len = ss_http_build_request(out, sizeof(out), &r, exp_body, exp_len);
			if (out_len != n || memcmp(out, in, n) != 0)
				printf("request %s/%d:\n%.*s\n", v->name, v->step, (int)out_len, out);
			expect_bytes("request", out, out_len, in, n);
			/* too small a buffer is refused, never overrun */
			assert(ss_http_build_request(out, n - 1, &r, exp_body, exp_len) == 0);
			nreq++;
		} else {
			int rc = ss_http_parse_response(in, n, body, sizeof(body), &rsp);
			if (rc != (int)n)
				printf("response %s/%d: rc %d of %zu\n", v->name, v->step, rc, n);
			assert(rc == (int)n);
			assert(rsp.status == v->status);
			assert(rsp.proto_ok);
			expect_bytes("body", body, rsp.body_len, exp_body, exp_len);
			assert(rsp.have_next_uri == (v->next_uri != NULL));
			assert(!v->next_uri || strcmp(rsp.next_uri, v->next_uri) == 0);
			assert(rsp.have_target == (v->target != NULL) && !rsp.target_bad);
			for (k = 0; k < n; k++) {
				uint8_t *c = malloc(k ? k : 1);
				memcpy(c, in, k);
				assert(ss_http_parse_response(c, k, body, sizeof(body), &rsp) == 0);
				free(c);
			}
			nrsp++;
		}
		printf("http %s/%d %s: ok\n", v->name, v->step, v->kind);
	}

	/* malformed or hostile responses */
	assert(parse_str("HTTP/1.1 200 OK\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n"
			 "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nAA\r\n0\r\n\r\n",
			 body, sizeof(body), &rsp) == -EINVAL);
	printf("http cl_and_te: ok\n");
	assert(parse_str("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nAAA", body, sizeof(body),
			 &rsp) == -EINVAL);
	printf("http conflicting_cl: ok\n");
	assert(parse_str("HTTP/1.1 200 OK\r\nX-Foo: a\r\n b\r\nContent-Length: 0\r\n\r\n", body, sizeof(body), &rsp) ==
	       -EINVAL);
	printf("http obs_fold: ok\n");
	assert(parse_str("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", body, sizeof(body), &rsp) == -EINVAL);
	printf("http te_not_chunked: ok\n");
	assert(parse_str("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1000000\r\n", body, sizeof(body), &rsp) <
	       0);
	printf("http huge_chunk: ok\n");
	assert(parse_str("HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n", body, sizeof(body), &rsp) == -E2BIG);
	printf("http body_too_big: ok\n");
	assert(parse_str("HTTP/1.1 204 No Content\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n"
			 "X-Admin-Next-URI: http://evil/\r\n\r\n",
			 body, sizeof(body), &rsp) == -EINVAL);
	printf("http next_uri_absolute: ok\n");
	assert(parse_str("HTTP/1.1 204 No Content\r\nX-Admin-Next-URI: /a\rb\r\n\r\n", body, sizeof(body), &rsp) < 0);
	printf("http next_uri_cr: ok\n");
	assert(parse_str("garbage\r\n\r\n", body, sizeof(body), &rsp) == -EINVAL);
	printf("http not_http: ok\n");
	{
		/* a header block past the limit */
		static char big[SS_HTTP_HEADER_BLOCK_MAX + 64];
		strcpy(big, "HTTP/1.1 200 OK\r\nX-Pad: ");
		memset(big + strlen(big), 'a', SS_HTTP_HEADER_BLOCK_MAX);
		assert(parse_str(big, body, sizeof(body), &rsp) == -E2BIG);
		printf("http header_block_limit: ok\n");
	}

	/* targeted application: //aid/RID/PIX */
	{
		uint8_t aid[16];
		size_t aid_len;
		static const char *good = "//aid/A000000087/1002FFFFFFFF89B00140";
		assert(ss_http_parse_aid(good, strlen(good), aid, &aid_len) == 0 && aid_len == 15 && aid[0] == 0xa0 &&
		       aid[14] == 0x40);
		assert(ss_http_parse_aid("//aid/A0000000/00", 17, aid, &aid_len) == -EINVAL);
		assert(ss_http_parse_aid("//aid/A000000087/1", 18, aid, &aid_len) == -EINVAL);
		printf("http parse_aid: ok\n");
	}

	printf("http: %u requests, %u responses ok\n", nreq, nrsp);
	return 0;
}
