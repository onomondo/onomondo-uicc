/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * Bearer Independent Protocol (ETSI TS 102 223 6.4.27-6.4.30, 7.5.10/7.5.11):
 * encoders for the proactive command bodies (without the 'D0' wrapper that
 * ss_proactive_put() adds) and parsers for TERMINAL RESPONSE and EVENT
 * DOWNLOAD data. No terminal-specific assumptions.
 */

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* Event list values (TS 102 223 8.25) */
#define SS_BIP_EVENT_DATA_AVAILABLE 0x09
#define SS_BIP_EVENT_CHANNEL_STATUS 0x0A

/* General results (TS 102 223 8.12) */
#define SS_BIP_RES_OK 0x00
#define SS_BIP_RES_TERMINAL_BUSY 0x20
#define SS_BIP_RES_NETWORK_BUSY 0x21
#define SS_BIP_RES_BEYOND_CAPABILITY 0x30
#define SS_BIP_RES_BIP_ERROR 0x3A

/* BIP error additional information (TS 102 223 8.12.11) */
#define SS_BIP_ERR_NO_CHANNEL 0x01
#define SS_BIP_ERR_CHANNEL_CLOSED 0x02
#define SS_BIP_ERR_CHANNEL_ID_INVALID 0x03
#define SS_BIP_ERR_BUFFER_SIZE 0x04
#define SS_BIP_ERR_SECURITY 0x05
#define SS_BIP_ERR_TRANSPORT_LEVEL 0x06
#define SS_BIP_ERR_REMOTE_UNREACHABLE 0x07

/* Channel status, 2nd byte (TS 102 223 8.56) */
#define SS_BIP_CHSTAT_LINK_DROPPED 0x05

/* Biggest chunks that keep a FETCH (D0 81 xx ...) or TERMINAL RESPONSE within 255 bytes */
#define SS_BIP_SEND_CHUNK_MAX 236
#define SS_BIP_RECV_CHUNK_MAX 230

/*! OPEN CHANNEL: command details, device identities (UICC -> terminal), then the
 *  COMPREHENSION-TLVs from the connection parameters with any alpha identifier
 *  and icon identifier removed. \returns length, 0 if it does not fit. */
size_t ss_bip_open_channel(uint8_t *out, size_t max, uint8_t cmd_no, uint8_t qualifier, const uint8_t *conn,
			   size_t conn_len);

/*! SEND DATA ("store" unless immediate). \returns length, 0 if it does not fit. */
size_t ss_bip_send_data(uint8_t *out, size_t max, uint8_t cmd_no, uint8_t channel, bool immediate, const uint8_t *data,
			size_t len);

/*! RECEIVE DATA for up to len (1..255) bytes. */
size_t ss_bip_receive_data(uint8_t *out, size_t max, uint8_t cmd_no, uint8_t channel, uint8_t len);

/*! CLOSE CHANNEL */
size_t ss_bip_close_channel(uint8_t *out, size_t max, uint8_t cmd_no, uint8_t channel);

/*! SET UP EVENT LIST */
size_t ss_bip_setup_event_list(uint8_t *out, size_t max, uint8_t cmd_no, const uint8_t *events, size_t n);

/*! Parsed TERMINAL RESPONSE */
struct ss_bip_tr {
	uint8_t cmd_no, cmd_type, cmd_qual;
	uint8_t result;
	uint8_t addl[4];
	size_t addl_len;
	bool have_ch_status;
	uint8_t ch_status[2];
	bool have_buf_size;
	uint16_t buf_size;
	bool have_ch_data_len;
	uint8_t ch_data_len;
	const uint8_t *data; /* points into the TR, NULL if absent */
	size_t data_len;
};

/*! Parse a TERMINAL RESPONSE. \returns 0 or -EINVAL (missing command details or result). */
int ss_bip_parse_tr(const uint8_t *tr, size_t len, struct ss_bip_tr *out);

/*! Parsed EVENT DOWNLOAD (contents of the 'D6' template) */
struct ss_bip_event {
	uint8_t event;
	bool have_ch_status;
	uint8_t ch_status[2];
	bool have_ch_data_len;
	uint8_t ch_data_len;
};

/*! Parse an EVENT DOWNLOAD template value. \returns 0 or -EINVAL. */
int ss_bip_parse_event(const uint8_t *val, size_t len, struct ss_bip_event *ev);

/*! Iterate COMPREHENSION-TLVs (1-byte tags; lengths 'xx' or '81 xx').
 *  \returns 1 with tag (CR bit cleared)/value, 0 at the end, -EINVAL on error. */
int ss_bip_next_ctlv(const uint8_t **pp, const uint8_t *end, uint8_t *tag, const uint8_t **val, size_t *len);
