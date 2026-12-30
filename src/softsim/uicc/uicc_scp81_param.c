/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * SCP81 administration session triggering parameters, GP Amendment B v1.1.1 3.7.
 *
 * Readings:
 *  - Merging is per parameter: '84', '85', '86' are taken as a whole; the three
 *    HTTP POST parameters '8A', '8B', '8C' are completed one by one (3.7: "if
 *    parameters are missing ... they shall be completed").
 *  - Lengths may use 1, 2 or 3 bytes ('xx', '81 xx', '82 xx xx').
 *  - Unknown tags inside the templates are skipped; a bad length is an error.
 *  - The retry waiting delay is the whole Timer Value TLV (5 bytes): '25'/'A5'
 *    '03' hh mm ss in swapped semi-octets (TS 102 223 8.38).
 *  - Host, URI and Agent ID must be visible ASCII (no CR/LF): they end up in
 *    HTTP header lines.
 */

#include <errno.h>
#include <string.h>
#include "uicc_expanded.h"
#include "uicc_scp81_param.h"

bool ss_scp81_header_safe(const uint8_t *s, size_t len, bool allow_space)
{
	size_t i;
	for (i = 0; i < len; i++) {
		if (s[i] == ' ' && allow_space)
			continue;
		if (s[i] < 0x21 || s[i] > 0x7e)
			return false;
	}
	return true;
}

static int bcd_swapped(uint8_t b, unsigned int *v)
{
	unsigned int lo = b & 0x0f, hi = b >> 4;
	if (lo > 9 || hi > 9)
		return -EINVAL;
	*v = lo * 10 + hi;
	return 0;
}

int ss_scp81_timer_value(const uint8_t *tlv, size_t len, uint32_t *seconds)
{
	unsigned int h, m, s;
	if (len != 5 || (tlv[0] & 0x7f) != 0x25 || tlv[1] != 0x03)
		return -EINVAL;
	if (bcd_swapped(tlv[2], &h) || bcd_swapped(tlv[3], &m) || bcd_swapped(tlv[4], &s))
		return -EINVAL;
	if (m > 59 || s > 59)
		return -EINVAL;
	*seconds = h * 3600 + m * 60 + s;
	return 0;
}

/* Iterate single-byte-tag BER TLVs. \returns 1 with tag/value set, 0 at end, -EINVAL on error */
static int next_tlv(const uint8_t **pp, const uint8_t *end, uint8_t *tag, const uint8_t **val, size_t *len)
{
	const uint8_t *p = *pp;
	size_t lb;

	if (p >= end)
		return 0;
	if (end - p < 2)
		return -EINVAL;
	*tag = p[0];
	if ((p[0] & 0x1f) == 0x1f)
		return -EINVAL; /* multi-byte tags are not used here */
	lb = ss_expanded_ber_len(p + 1, end - p - 1, len);
	if (!lb || *len > (size_t)(end - p) - 1 - lb)
		return -EINVAL;
	*val = p + 1 + lb;
	*pp = *val + *len;
	return 1;
}

static int set_str(char *dst, bool *have, const uint8_t *v, size_t l)
{
	if (l == 0 || l > SS_SCP81_STR_MAX || !ss_scp81_header_safe(v, l, false))
		return -EINVAL;
	memcpy(dst, v, l);
	dst[l] = '\0';
	*have = true;
	return 0;
}

/* Walk simple COMPREHENSION-TLVs (1-byte tags, lengths 'xx' or '81 xx'). */
static int check_ctlvs(const uint8_t *v, size_t l)
{
	const uint8_t *p = v, *end = v + l;
	while (p < end) {
		size_t len, lb;
		if (end - p < 2 || p[0] == 0x00 || p[0] == 0x80 || p[0] == 0xff || p[0] == 0x7f)
			return -EINVAL;
		if (p[1] < 0x80) {
			len = p[1];
			lb = 1;
		} else if (p[1] == 0x81 && end - p >= 3 && p[2] >= 0x80) {
			len = p[2];
			lb = 2;
		} else {
			return -EINVAL;
		}
		if (len > (size_t)(end - p) - 1 - lb)
			return -EINVAL;
		p += 1 + lb + len;
	}
	return 0;
}

/* Parse the '84'/'85'/'86'/'89' TLVs into q (a scratch copy). */
static int parse_set(struct ss_scp81_params *q, const uint8_t *v, size_t l)
{
	const uint8_t *p = v, *end = v + l, *val;
	uint8_t tag;
	size_t len;
	int rc;

	while ((rc = next_tlv(&p, end, &tag, &val, &len)) == 1) {
		switch (tag) {
		case SS_SCP81_TAG_CONN:
			if (len == 0 || len > SS_SCP81_CONN_MAX || check_ctlvs(val, len))
				return -EINVAL;
			memcpy(q->conn, val, len);
			q->conn_len = len;
			q->have_conn = true;
			break;
		case SS_SCP81_TAG_SECURITY: {
			/* L(id) id '02' KVN KID */
			size_t idl;
			if (len < 1)
				return -EINVAL;
			idl = val[0];
			if (idl == 0 || idl > SS_SCP81_PSK_ID_MAX || len != 1 + idl + 3 || val[1 + idl] != 0x02)
				return -EINVAL;
			memcpy(q->psk_id, val + 1, idl);
			q->psk_id_len = idl;
			q->kvn = val[2 + idl];
			q->kid = val[3 + idl];
			q->have_sec = true;
			break;
		}
		case SS_SCP81_TAG_RETRY:
			if (len < 7 || len - 7 > SS_SCP81_REPORT_MAX)
				return -EINVAL;
			if (ss_scp81_timer_value(val + 2, 5, &q->retry_delay_s))
				return -EINVAL;
			q->retry_counter = (val[0] << 8) | val[1];
			memcpy(q->retry_report, val + 7, len - 7);
			q->retry_report_len = len - 7;
			q->have_retry = true;
			break;
		case SS_SCP81_TAG_HTTP_POST: {
			const uint8_t *hp = val, *hend = val + len, *hv;
			uint8_t htag;
			size_t hl;
			int hrc;
			while ((hrc = next_tlv(&hp, hend, &htag, &hv, &hl)) == 1) {
				switch (htag) {
				case SS_SCP81_TAG_HOST:
					if (set_str(q->host, &q->have_host, hv, hl))
						return -EINVAL;
					break;
				case SS_SCP81_TAG_AGENT_ID:
					if (set_str(q->agent_id, &q->have_agent_id, hv, hl))
						return -EINVAL;
					break;
				case SS_SCP81_TAG_URI:
					if (set_str(q->uri, &q->have_uri, hv, hl) || q->uri[0] != '/')
						return -EINVAL;
					break;
				default:
					break;
				}
			}
			if (hrc < 0)
				return -EINVAL;
			break;
		}
		default:
			/* unknown: skipped */
			break;
		}
	}
	return rc < 0 ? -EINVAL : 0;
}

int ss_scp81_trigger_parse(const uint8_t *trig, size_t len, struct ss_scp81_params *p)
{
	const uint8_t *q, *end, *val;
	size_t lb, l;
	uint8_t tag;
	int rc;
	struct ss_scp81_params tmp;

	if (len < 2 || trig[0] != SS_SCP81_TAG_TRIGGER)
		return -EINVAL;
	lb = ss_expanded_ber_len(trig + 1, len - 1, &l);
	if (!lb || l > len - 1 - lb)
		return -EINVAL;
	q = trig + 1 + lb;
	end = q + l;
	memcpy(&tmp, p, sizeof(tmp));
	while ((rc = next_tlv(&q, end, &tag, &val, &l)) == 1) {
		if (tag != SS_SCP81_TAG_SD_PARAMS)
			continue;
		if (parse_set(&tmp, val, l))
			return -EINVAL;
	}
	if (rc < 0)
		return -EINVAL;
	memcpy(p, &tmp, sizeof(tmp));
	return 0;
}

int ss_scp81_params_merge(struct ss_scp81_params *p, const uint8_t *sd, size_t len)
{
	struct ss_scp81_params d;

	memset(&d, 0, sizeof(d));
	if (parse_set(&d, sd, len))
		return -EINVAL;
	if (!p->have_conn && d.have_conn) {
		memcpy(p->conn, d.conn, d.conn_len);
		p->conn_len = d.conn_len;
		p->have_conn = true;
	}
	if (!p->have_sec && d.have_sec) {
		memcpy(p->psk_id, d.psk_id, d.psk_id_len);
		p->psk_id_len = d.psk_id_len;
		p->kvn = d.kvn;
		p->kid = d.kid;
		p->have_sec = true;
	}
	if (!p->have_retry && d.have_retry) {
		p->retry_counter = d.retry_counter;
		p->retry_delay_s = d.retry_delay_s;
		memcpy(p->retry_report, d.retry_report, d.retry_report_len);
		p->retry_report_len = d.retry_report_len;
		p->have_retry = true;
	}
	if (!p->have_host && d.have_host) {
		memcpy(p->host, d.host, sizeof(p->host));
		p->have_host = true;
	}
	if (!p->have_agent_id && d.have_agent_id) {
		memcpy(p->agent_id, d.agent_id, sizeof(p->agent_id));
		p->have_agent_id = true;
	}
	if (!p->have_uri && d.have_uri) {
		memcpy(p->uri, d.uri, sizeof(p->uri));
		p->have_uri = true;
	}
	return 0;
}

int ss_scp81_params_complete(const struct ss_scp81_params *p)
{
	/* Host and X-Admin-From are mandatory request headers (3.4.1), the URI is
	 * needed for the first POST, the connection and security parameters for
	 * OPEN CHANNEL and TLS. The retry policy is optional. */
	if (!p->have_conn || !p->have_sec || !p->have_host || !p->have_agent_id || !p->have_uri)
		return -ENOENT;
	return 0;
}
