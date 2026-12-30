/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * BIP command encoders and TERMINAL RESPONSE / EVENT DOWNLOAD parsers,
 * ETSI TS 102 223 6.4.27-6.4.30, 6.8, 7.5.10, 7.5.11, 8.
 */

#include <errno.h>
#include <string.h>
#include "uicc_bip.h"

#define TAG_CMD_DETAILS 0x01
#define TAG_DEV_ID 0x02
#define TAG_RESULT 0x03
#define TAG_ALPHA 0x05
#define TAG_EVENT_LIST 0x19
#define TAG_ICON 0x1E
#define TAG_BEARER 0x35
#define TAG_CH_DATA 0x36
#define TAG_CH_DATA_LEN 0x37
#define TAG_CH_STATUS 0x38
#define TAG_BUF_SIZE 0x39

#define DEV_UICC 0x81
#define DEV_TERMINAL 0x82
#define DEV_CHANNEL(n) (0x20 + (n))

#define CR 0x80

int ss_bip_next_ctlv(const uint8_t **pp, const uint8_t *end, uint8_t *tag, const uint8_t **val, size_t *len)
{
	const uint8_t *p = *pp;
	size_t lb;

	if (p >= end)
		return 0;
	if (end - p < 2)
		return -EINVAL;
	/* '00', '80', 'FF' are not valid tags; '7F' starts a 3-byte tag (not used here) */
	if (p[0] == 0x00 || p[0] == 0x80 || p[0] == 0xff || p[0] == 0x7f)
		return -EINVAL;
	*tag = p[0] & 0x7f;
	if (p[1] < 0x80) {
		*len = p[1];
		lb = 1;
	} else if (p[1] == 0x81 && end - p >= 3 && p[2] >= 0x80) {
		*len = p[2];
		lb = 2;
	} else {
		return -EINVAL;
	}
	if (*len > (size_t)(end - p) - 1 - lb)
		return -EINVAL;
	*val = p + 1 + lb;
	*pp = *val + *len;
	return 1;
}

static size_t hdr(uint8_t *out, size_t max, uint8_t cmd_no, uint8_t type, uint8_t qual, uint8_t dest)
{
	if (max < 9)
		return 0;
	out[0] = CR | TAG_CMD_DETAILS;
	out[1] = 3;
	out[2] = cmd_no;
	out[3] = type;
	out[4] = qual;
	out[5] = CR | TAG_DEV_ID;
	out[6] = 2;
	out[7] = DEV_UICC;
	out[8] = dest;
	return 9;
}

size_t ss_bip_open_channel(uint8_t *out, size_t max, uint8_t cmd_no, uint8_t qualifier, const uint8_t *conn,
			   size_t conn_len)
{
	const uint8_t *p = conn, *end = conn + conn_len, *start, *val;
	uint8_t tag;
	size_t o, len;
	int rc;

	o = hdr(out, max, cmd_no, 0x40, qualifier, DEV_TERMINAL);
	if (!o)
		return 0;
	for (;;) {
		start = p;
		rc = ss_bip_next_ctlv(&p, end, &tag, &val, &len);
		if (rc == 0)
			break;
		if (rc < 0)
			return 0;
		/* the Alpha Identifier stays as the server sent it (an empty one asks the
		 * terminal not to inform the user, TS 102 223 6.4.27). An Icon Identifier
		 * points at an EF(IMG) record on the card; this card has no EF(IMG), so
		 * the terminal could not resolve it */
		if (tag == TAG_ICON)
			continue;
		if ((size_t)(p - start) > max - o)
			return 0;
		memcpy(&out[o], start, p - start);
		o += p - start;
	}
	return o;
}

size_t ss_bip_send_data(uint8_t *out, size_t max, uint8_t cmd_no, uint8_t channel, bool immediate, const uint8_t *data,
			size_t len)
{
	size_t o = hdr(out, max, cmd_no, 0x43, immediate ? 0x01 : 0x00, DEV_CHANNEL(channel));
	if (!o || len > 0xff || max - o < 3 + len)
		return 0;
	out[o++] = CR | TAG_CH_DATA;
	if (len >= 0x80)
		out[o++] = 0x81;
	out[o++] = len;
	memcpy(&out[o], data, len);
	return o + len;
}

size_t ss_bip_receive_data(uint8_t *out, size_t max, uint8_t cmd_no, uint8_t channel, uint8_t len)
{
	size_t o = hdr(out, max, cmd_no, 0x42, 0x00, DEV_CHANNEL(channel));
	if (!o || max - o < 3 || len == 0)
		return 0;
	out[o++] = CR | TAG_CH_DATA_LEN;
	out[o++] = 1;
	out[o++] = len;
	return o;
}

size_t ss_bip_close_channel(uint8_t *out, size_t max, uint8_t cmd_no, uint8_t channel)
{
	return hdr(out, max, cmd_no, 0x41, 0x00, DEV_CHANNEL(channel));
}

size_t ss_bip_setup_event_list(uint8_t *out, size_t max, uint8_t cmd_no, const uint8_t *events, size_t n)
{
	size_t o = hdr(out, max, cmd_no, 0x05, 0x00, DEV_TERMINAL);
	if (!o || n > 0x7f || max - o < 2 + n)
		return 0;
	out[o++] = CR | TAG_EVENT_LIST;
	out[o++] = n;
	memcpy(&out[o], events, n);
	return o + n;
}

int ss_bip_parse_tr(const uint8_t *tr, size_t len, struct ss_bip_tr *out)
{
	const uint8_t *p = tr, *end = tr + len, *val;
	uint8_t tag;
	size_t l;
	int rc;
	bool have_cmd = false, have_res = false, have_dev = false;

	memset(out, 0, sizeof(*out));
	while ((rc = ss_bip_next_ctlv(&p, end, &tag, &val, &l)) == 1) {
		switch (tag) {
		case TAG_DEV_ID:
			/* terminal ('82') to UICC ('81') */
			if (l != 2 || have_dev || val[0] != 0x82 || val[1] != 0x81)
				return -EINVAL;
			have_dev = true;
			break;
		case TAG_CMD_DETAILS:
			if (l != 3 || have_cmd)
				return -EINVAL;
			out->cmd_no = val[0];
			out->cmd_type = val[1];
			out->cmd_qual = val[2];
			have_cmd = true;
			break;
		case TAG_RESULT:
			if (l < 1 || have_res)
				return -EINVAL;
			out->result = val[0];
			out->addl_len = l - 1 > sizeof(out->addl) ? sizeof(out->addl) : l - 1;
			memcpy(out->addl, val + 1, out->addl_len);
			have_res = true;
			break;
		case TAG_CH_STATUS:
			/* several channel status TLVs may be present; the first one is used */
			if (l == 2 && !out->have_ch_status) {
				out->ch_status[0] = val[0];
				out->ch_status[1] = val[1];
				out->have_ch_status = true;
			}
			break;
		case TAG_BUF_SIZE:
			if (l != 2 || out->have_buf_size)
				return -EINVAL;
			out->buf_size = (val[0] << 8) | val[1];
			out->have_buf_size = true;
			break;
		case TAG_CH_DATA_LEN:
			if (l != 1 || out->have_ch_data_len)
				return -EINVAL;
			out->ch_data_len = val[0];
			out->have_ch_data_len = true;
			break;
		case TAG_CH_DATA:
			if (out->data)
				return -EINVAL;
			out->data = val;
			out->data_len = l;
			break;
		default:
			break;
		}
	}
	if (rc < 0 || !have_cmd || !have_res || !have_dev)
		return -EINVAL;
	return 0;
}

int ss_bip_parse_event(const uint8_t *val_in, size_t len, struct ss_bip_event *ev)
{
	const uint8_t *p = val_in, *end = val_in + len, *val;
	uint8_t tag;
	size_t l;
	int rc;
	bool have_event = false;

	memset(ev, 0, sizeof(*ev));
	while ((rc = ss_bip_next_ctlv(&p, end, &tag, &val, &l)) == 1) {
		switch (tag) {
		case TAG_EVENT_LIST:
			if (l != 1)
				return -EINVAL;
			ev->event = val[0];
			have_event = true;
			break;
		case TAG_CH_STATUS:
			if (l == 2 && !ev->have_ch_status) {
				ev->ch_status[0] = val[0];
				ev->ch_status[1] = val[1];
				ev->have_ch_status = true;
			}
			break;
		case TAG_CH_DATA_LEN:
			if (l == 1) {
				ev->ch_data_len = val[0];
				ev->have_ch_data_len = true;
			}
			break;
		default:
			break;
		}
	}
	if (rc < 0 || !have_event)
		return -EINVAL;
	return 0;
}
