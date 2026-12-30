/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * HTTP for the SCP81 admin agent.
 *
 * Requests use the header spellings of GP Amendment B 3.4.1 (names are
 * case-insensitive per RFC 9110, the exact spelling is for picky peers). A body
 * goes out chunked in SGP.02 mode, with Content-Length otherwise; a request
 * without body has no framing header (RFC 9112 6.3: length 0).
 *
 * Responses are parsed with hard limits (header block, header count, body
 * size, chunk sizes) and these tolerances: LF-only line ends, an empty reason
 * phrase with or without the space, header-name case, optional whitespace and
 * case in media types, whitespace between a header name and its colon (SGP.02
 * 2.4.4.3 itself prints "Content-Type :"; RFC 9112 5.1 only obliges servers and
 * proxies to reject or remove it). Rejected: obsolete line folding, header lines without a
 * colon, conflicting Content-Length values, Content-Length together with
 * Transfer-Encoding, transfer codings other than chunked.
 */

#include <errno.h>
#include <string.h>
#include <stdio.h>
#include "uicc_scp81_param.h"
#include "uicc_scp81_http.h"

/* ---------------------------------------------------------------- builder */

struct wbuf {
	uint8_t *p;
	size_t max, o;
	bool err;
};

static void w(struct wbuf *b, const void *d, size_t l)
{
	if (b->err || l > b->max - b->o) {
		b->err = true;
		return;
	}
	memcpy(b->p + b->o, d, l);
	b->o += l;
}

static void ws(struct wbuf *b, const char *s)
{
	w(b, s, strlen(s));
}

static void header(struct wbuf *b, const char *name, const char *value)
{
	ws(b, name);
	ws(b, ": ");
	ws(b, value);
	ws(b, "\r\n");
}

size_t ss_http_build_request(uint8_t *out, size_t max, const struct ss_http_req *r, const uint8_t *body,
			     size_t body_len)
{
	struct wbuf b = { .p = out, .max = max };
	char num[32];

	/* Values come from the trigger/SD parameters, which were checked already;
	 * check again so no CR/LF can ever reach the wire. */
	if (!r->uri || !r->host || !r->agent_id ||
	    !ss_scp81_header_safe((const uint8_t *)r->uri, strlen(r->uri), false) ||
	    !ss_scp81_header_safe((const uint8_t *)r->host, strlen(r->host), false) ||
	    !ss_scp81_header_safe((const uint8_t *)r->agent_id, strlen(r->agent_id), false))
		return 0;

	ws(&b, "POST ");
	ws(&b, r->uri);
	ws(&b, " HTTP/1.1\r\n");
	header(&b, "Host", r->host);
	header(&b, "X-Admin-Protocol", SS_HTTP_ADMIN_PROTOCOL);
	header(&b, "X-Admin-From", r->agent_id);
	if (body_len) {
		if (r->ct == SS_HTTP_CT_GP)
			header(&b, "Content-Type", SS_HTTP_CT_GP_REQ);
		else if (r->ct == SS_HTTP_CT_ETSI)
			header(&b, "Content-Type", SS_HTTP_CT_ETSI_REQ);
		if (r->chunked) {
			header(&b, "Transfer-Encoding", "chunked");
		} else {
			snprintf(num, sizeof(num), "%zu", body_len);
			header(&b, "Content-Length", num);
		}
	}
	if (r->script_status)
		header(&b, "X-Admin-Script-Status", r->script_status);
	if (r->resume)
		header(&b, "X-Admin-Resume", "true");
	ws(&b, "\r\n");
	if (body_len) {
		if (r->chunked) {
			snprintf(num, sizeof(num), "%zX\r\n", body_len);
			ws(&b, num);
			w(&b, body, body_len);
			ws(&b, "\r\n0\r\n\r\n");
		} else {
			w(&b, body, body_len);
		}
	}
	return b.err ? 0 : b.o;
}

/* ---------------------------------------------------------------- parser helpers */

static int lc(int c)
{
	return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

static bool ieq(const uint8_t *a, size_t al, const char *b)
{
	size_t bl = strlen(b), i;
	if (al != bl)
		return false;
	for (i = 0; i < al; i++)
		if (lc(a[i]) != lc((unsigned char)b[i]))
			return false;
	return true;
}

/* Compare media types ignoring case and whitespace */
static bool media_eq(const uint8_t *v, size_t vl, const char *ref)
{
	size_t i = 0;
	const char *r = ref;
	for (;;) {
		while (i < vl && (v[i] == ' ' || v[i] == '\t'))
			i++;
		if (i == vl || *r == '\0')
			return i == vl && *r == '\0';
		if (lc(v[i]) != lc((unsigned char)*r))
			return false;
		i++;
		r++;
	}
}

static int hexval(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	c = lc(c);
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

int ss_http_parse_aid(const char *s, size_t len, uint8_t *aid, size_t *aid_len)
{
	size_t i, n = 0, pix_digits;
	const char *pix;

	/* "//aid/" RID(10) "/" PIX(0..22, even) */
	if (len < 6 + 10 + 1 || memcmp(s, "//aid/", 6) != 0 || s[16] != '/')
		return -EINVAL;
	pix = s + 17;
	pix_digits = len - 17;
	if (pix_digits > 22 || pix_digits % 2)
		return -EINVAL;
	for (i = 0; i < 10; i += 2) {
		int h = hexval(s[6 + i]), l = hexval(s[7 + i]);
		if (h < 0 || l < 0)
			return -EINVAL;
		aid[n++] = (h << 4) | l;
	}
	for (i = 0; i < pix_digits; i += 2) {
		int h = hexval(pix[i]), l = hexval(pix[i + 1]);
		if (h < 0 || l < 0)
			return -EINVAL;
		aid[n++] = (h << 4) | l;
	}
	*aid_len = n;
	return 0;
}

/* Find the end of a line starting at p. \returns pointer past the LF, or NULL. *le points at CR/LF. */
static const uint8_t *line_end(const uint8_t *p, const uint8_t *end, const uint8_t **le)
{
	const uint8_t *q = memchr(p, '\n', end - p);
	if (!q)
		return NULL;
	*le = (q > p && q[-1] == '\r') ? q - 1 : q;
	return q + 1;
}

static void trim(const uint8_t **v, size_t *l)
{
	while (*l && ((*v)[0] == ' ' || (*v)[0] == '\t')) {
		(*v)++;
		(*l)--;
	}
	while (*l && ((*v)[*l - 1] == ' ' || (*v)[*l - 1] == '\t'))
		(*l)--;
}

/* ---------------------------------------------------------------- parser */

int ss_http_parse_response(const uint8_t *in, size_t in_len, uint8_t *body, size_t body_max, struct ss_http_rsp *rsp)
{
	const uint8_t *p = in, *end = in + in_len, *le, *next, *hdr_end;
	size_t n_headers = 0, i;
	bool have_cl = false, chunked = false, have_te = false;
	size_t cl = 0;

	memset(rsp, 0, sizeof(*rsp));

	/* Locate the end of the header block first */
	{
		const uint8_t *q = in;
		size_t lim = in_len < SS_HTTP_HEADER_BLOCK_MAX ? in_len : SS_HTTP_HEADER_BLOCK_MAX;
		hdr_end = NULL;
		for (i = 0; i < lim; i++) {
			if (q[i] != '\n')
				continue;
			if (i + 1 < in_len && q[i + 1] == '\n') {
				hdr_end = q + i + 2;
				break;
			}
			if (i + 2 < in_len && q[i + 1] == '\r' && q[i + 2] == '\n') {
				hdr_end = q + i + 3;
				break;
			}
		}
		if (!hdr_end)
			return in_len >= SS_HTTP_HEADER_BLOCK_MAX ? -E2BIG : 0;
	}

	/* Status line: HTTP/1.x SP 3DIGIT [SP reason] */
	next = line_end(p, hdr_end, &le);
	if (!next)
		return -EINVAL;
	if (le - p < 12 || memcmp(p, "HTTP/1.", 7) != 0 || (p[7] != '0' && p[7] != '1') || p[8] != ' ')
		return -EINVAL;
	for (i = 9; i < 12; i++)
		if (p[i] < '0' || p[i] > '9')
			return -EINVAL;
	if (le - p > 12 && p[12] != ' ')
		return -EINVAL;
	rsp->status = (p[9] - '0') * 100 + (p[10] - '0') * 10 + (p[11] - '0');
	p = next;

	/* Header fields */
	for (;;) {
		const uint8_t *colon, *name, *val;
		size_t nl, vl;

		next = line_end(p, hdr_end, &le);
		if (!next)
			return -EINVAL;
		if (le == p)
			break; /* empty line */
		if (p[0] == ' ' || p[0] == '\t')
			return -EINVAL; /* obsolete line folding */
		if (++n_headers > SS_HTTP_MAX_HEADERS)
			return -E2BIG;
		colon = memchr(p, ':', le - p);
		if (!colon || colon == p)
			return -EINVAL;
		name = p;
		nl = colon - p;
		while (nl > 0 && (name[nl - 1] == ' ' || name[nl - 1] == '\t'))
			nl--;
		if (nl == 0)
			return -EINVAL;
		for (i = 0; i < nl; i++)
			if (name[i] <= 0x20 || name[i] >= 0x7f)
				return -EINVAL;
		val = colon + 1;
		vl = le - val;
		trim(&val, &vl);
		for (i = 0; i < vl; i++)
			if ((val[i] < 0x20 && val[i] != '\t') || val[i] == 0x7f)
				return -EINVAL;

		if (ieq(name, nl, "X-Admin-Protocol")) {
			rsp->proto_ok = ieq(val, vl, SS_HTTP_ADMIN_PROTOCOL);
		} else if (ieq(name, nl, "X-Admin-Next-URI") || ieq(name, nl, "SCWS-Next-URI")) {
			if (vl == 0 || vl > SS_HTTP_URI_MAX || val[0] != '/' || !ss_scp81_header_safe(val, vl, false))
				return -EINVAL;
			memcpy(rsp->next_uri, val, vl);
			rsp->next_uri[vl] = '\0';
			rsp->have_next_uri = true;
		} else if (ieq(name, nl, "Content-Type")) {
			if (media_eq(val, vl, SS_HTTP_CT_GP_RSP))
				rsp->ct = SS_HTTP_CT_GP;
			else if (media_eq(val, vl, SS_HTTP_CT_ETSI_RSP))
				rsp->ct = SS_HTTP_CT_ETSI;
			else
				rsp->ct = SS_HTTP_CT_OTHER;
		} else if (ieq(name, nl, "X-Admin-Targeted-Application")) {
			rsp->have_target = true;
			if (ss_http_parse_aid((const char *)val, vl, rsp->target_aid, &rsp->target_aid_len))
				rsp->target_bad = true;
		} else if (ieq(name, nl, "Content-Length")) {
			size_t v = 0;
			if (vl == 0 || vl > 7)
				return -EINVAL;
			for (i = 0; i < vl; i++) {
				if (val[i] < '0' || val[i] > '9')
					return -EINVAL;
				v = v * 10 + (val[i] - '0');
			}
			if (have_cl && v != cl)
				return -EINVAL;
			cl = v;
			have_cl = true;
		} else if (ieq(name, nl, "Transfer-Encoding")) {
			if (!ieq(val, vl, "chunked"))
				return -EINVAL;
			have_te = true;
			chunked = true;
		}
		p = next;
	}
	p = hdr_end;

	if (have_cl && have_te)
		return -EINVAL;

	/* 1xx, 204 and 304 responses have no body (RFC 9112 6.3) */
	if (rsp->status == 204 || rsp->status == 304 || rsp->status / 100 == 1)
		return p - in;

	if (chunked) {
		size_t total = 0;
		for (;;) {
			size_t sz = 0, digits = 0;
			const uint8_t *q;

			next = line_end(p, end, &le);
			if (!next)
				return (end - p) > 64 ? -EINVAL : 0;
			for (q = p; q < le && *q != ';'; q++) {
				int h = hexval(*q);
				if (h < 0) {
					if (*q == ' ' || *q == '\t')
						continue;
					return -EINVAL;
				}
				if (++digits > 6)
					return -E2BIG;
				sz = (sz << 4) | h;
			}
			if (!digits)
				return -EINVAL;
			p = next;
			if (sz == 0) {
				/* trailer fields until the empty line */
				for (;;) {
					next = line_end(p, end, &le);
					if (!next)
						return (end - p) > SS_HTTP_HEADER_BLOCK_MAX ? -E2BIG : 0;
					if (le == p) {
						rsp->body_len = total;
						return next - in;
					}
					p = next;
				}
			}
			if (sz > body_max - total)
				return -E2BIG;
			if ((size_t)(end - p) < sz)
				return 0;
			memcpy(body + total, p, sz);
			total += sz;
			p += sz;
			/* CRLF (or LF) after the chunk data */
			if (end - p < 1)
				return 0;
			if (p[0] == '\r') {
				if (end - p < 2)
					return 0;
				if (p[1] != '\n')
					return -EINVAL;
				p += 2;
			} else if (p[0] == '\n') {
				p += 1;
			} else {
				return -EINVAL;
			}
		}
	}

	if (have_cl) {
		if (cl > body_max)
			return -E2BIG;
		if ((size_t)(end - p) < cl)
			return 0;
		memcpy(body, p, cl);
		rsp->body_len = cl;
		return (p - in) + cl;
	}

	/* No framing: a 200 response carries a script or says it has none with
	 * Content-Length: 0. Its body would be delimited by closing the connection
	 * (RFC 9112 6.3), which an admin session cannot use: malformed. Other status
	 * codes end the session and their body is not used. */
	if (rsp->status == 200)
		return -EINVAL;
	return p - in;
}
