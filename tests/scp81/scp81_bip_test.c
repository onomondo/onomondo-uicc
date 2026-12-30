/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * BIP proactive commands, terminal responses and event downloads (TS 102 223)
 * against the test vectors (TS 31.124 sequences and an OPEN CHANNEL for TCP).
 */

#include <errno.h>
#include "src/softsim/uicc/uicc_bip.h"
#include "vec_util.h"
#include "scp81_vectors.h"

#define N(a) (sizeof(a) / sizeof((a)[0]))

static uint8_t vb[512];
static size_t vb_len;

/* the vector's bytes; with skip_hdr, without the 'D0'/'D6' tag and its length */
static const uint8_t *vec(const char *name, bool skip_hdr, size_t *len)
{
	size_t i, o = 0;
	for (i = 0; i < N(v_bip); i++) {
		if (strcmp(v_bip[i].name, name) == 0) {
			vb_len = h2b(v_bip[i].hex, vb, sizeof(vb));
			if (skip_hdr)
				o = vb[1] == 0x81 ? 3 : 2;
			*len = vb_len - o;
			return vb + o;
		}
	}
	printf("no vector %s\n", name);
	assert(0);
	return NULL;
}

static void cmd(const char *name, const uint8_t *got, size_t got_len)
{
	size_t n;
	const uint8_t *e = vec(name, true, &n);
	expect_bytes(name, got, got_len, e, n);
	printf("bip %s: ok\n", name);
}

int main(void)
{
	uint8_t out[512], conn[128], data[256];
	size_t n, conn_len, i;
	struct ss_bip_tr tr;
	struct ss_bip_event ev;
	const uint8_t *v;

	/* OPEN CHANNEL from the trigger's connection parameters (Amendment B 3.7.2) */
	conn_len = h2b("350103390205783C030220FB3E05217F000A3D", conn, sizeof(conn));
	n = ss_bip_open_channel(out, sizeof(out), 1, 0x01, conn, conn_len);
	cmd("open_channel_tcp", out, n);
	conn_len =
		h2b("35070200000300000239020578470A0947534D4165554943433C03021F413E05217F000001", conn, sizeof(conn));
	n = ss_bip_open_channel(out, sizeof(out), 1, 0x01, conn, conn_len);
	cmd("sgp11_open_channel_expected", out, n);
	/* an alpha identifier ('85') in the parameters is kept: an empty one asks the
	 * terminal not to inform the user (TS 102 223 6.4.27) */
	conn_len = h2b("8500350103390205783C0302AD9C3E052101010101", conn, sizeof(conn));
	n = ss_bip_open_channel(out, sizeof(out), 1, 0x03, conn, conn_len);
	v = vec("open_channel_3_1_1", true, &i);
	assert(n == i && memcmp(out, v, n) == 0);
	printf("bip open_channel_3_1_1 (alpha kept): ok\n");

	for (i = 0; i < 8; i++)
		data[i] = i;
	n = ss_bip_send_data(out, sizeof(out), 1, 1, true, data, 8);
	cmd("send_data_immediate_1_1_1", out, n);
	for (i = 0; i < 200; i++)
		data[i] = i;
	n = ss_bip_send_data(out, sizeof(out), 1, 1, false, data, 200);
	cmd("send_data_store_1_2_1", out, n);
	for (i = 0; i < 200; i++)
		data[i] = 200 + i;
	n = ss_bip_send_data(out, sizeof(out), 1, 1, false, data, 200);
	cmd("send_data_store_1_2_2", out, n);
	n = ss_bip_receive_data(out, sizeof(out), 1, 1, 200);
	cmd("receive_data_1_1_1", out, n);
	n = ss_bip_close_channel(out, sizeof(out), 1, 1);
	cmd("close_channel_1_1_1", out, n);

	/* terminal responses */
	v = vec("terminal_response_open_channel_tcp", false, &n);
	assert(ss_bip_parse_tr(v, n, &tr) == 0);
	assert(tr.cmd_type == 0x40 && tr.result == 0 && tr.have_ch_status && tr.ch_status[0] == 0x81 &&
	       tr.have_buf_size && tr.buf_size == 1400);
	printf("bip terminal_response_open_channel_tcp: ok\n");
	v = vec("terminal_response_open_channel_3_1_1A", false, &n);
	assert(ss_bip_parse_tr(v, n, &tr) == 0 && tr.cmd_qual == 0x03 && tr.ch_status[0] == 0x81 &&
	       tr.buf_size == 1400);
	printf("bip terminal_response_open_channel_3_1_1A: ok\n");
	v = vec("terminal_response_open_channel_3_1_1B", false, &n);
	assert(ss_bip_parse_tr(v, n, &tr) == 0 && tr.ch_status[0] == 0x81 && tr.have_buf_size && tr.buf_size == 1400);
	printf("bip terminal_response_open_channel_3_1_1B: ok\n");
	v = vec("terminal_response_send_data_1_1_1", false, &n);
	assert(ss_bip_parse_tr(v, n, &tr) == 0 && tr.cmd_type == 0x43 && tr.result == 0 && tr.have_ch_data_len &&
	       tr.ch_data_len == 0xff);
	printf("bip terminal_response_send_data_1_1_1: ok\n");
	v = vec("terminal_response_receive_data_1_1_1", false, &n);
	assert(ss_bip_parse_tr(v, n, &tr) == 0 && tr.cmd_type == 0x42 && tr.data && tr.data_len == 200 &&
	       tr.data[0] == 0 && tr.data[199] == 199 && tr.ch_data_len == 0xff);
	printf("bip terminal_response_receive_data_1_1_1: ok\n");
	v = vec("terminal_response_receive_data_1_1_5", false, &n);
	assert(ss_bip_parse_tr(v, n, &tr) == 0 && tr.data_len == 200 && tr.data[0] == 0x20 && tr.have_ch_data_len &&
	       tr.ch_data_len == 0);
	printf("bip terminal_response_receive_data_1_1_5: ok\n");
	v = vec("terminal_response_close_channel_1_1_1", false, &n);
	assert(ss_bip_parse_tr(v, n, &tr) == 0 && tr.cmd_type == 0x41 && tr.result == 0);
	printf("bip terminal_response_close_channel_1_1_1: ok\n");
	/* every truncation of a TR is either rejected or parsed within bounds */
	v = vec("terminal_response_receive_data_1_1_1", false, &n);
	for (i = 0; i < n; i++) {
		uint8_t *c = malloc(i ? i : 1);
		memcpy(c, v, i);
		if (ss_bip_parse_tr(c, i, &tr) == 0)
			assert(!tr.data || tr.data + tr.data_len <= c + i);
		free(c);
	}
	printf("bip tr truncations: ok\n");

	/* event downloads */
	v = vec("event_data_available_1_1_1_rx", true, &n);
	assert(ss_bip_parse_event(v, n, &ev) == 0 && ev.event == 0x09 && ev.have_ch_status && ev.ch_status[0] == 0x81 &&
	       ev.have_ch_data_len && ev.ch_data_len == 0xff);
	printf("bip event_data_available_1_1_1_rx: ok\n");
	v = vec("event_data_available_27_22_7_10_1_1", true, &n);
	assert(ss_bip_parse_event(v, n, &ev) == 0 && ev.event == 0x09 && ev.ch_data_len == 0x08);
	printf("bip event_data_available_27_22_7_10_1_1: ok\n");
	v = vec("event_channel_status_link_dropped", true, &n);
	assert(ss_bip_parse_event(v, n, &ev) == 0 && ev.event == 0x0a && ev.have_ch_status && ev.ch_status[0] == 0x01 &&
	       ev.ch_status[1] == SS_BIP_CHSTAT_LINK_DROPPED);
	printf("bip event_channel_status_link_dropped: ok\n");
	return 0;
}
