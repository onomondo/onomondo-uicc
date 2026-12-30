/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * HTTP/1.1 for the SCP81 admin agent (GP Amendment B v1.1.1 3.4, SGP.02 2.4.4,
 * ETSI TS 102 225 8): request builder and a bounded response parser.
 */

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define SS_HTTP_ADMIN_PROTOCOL "globalplatform-remote-admin/1.0"
#define SS_HTTP_CT_GP_REQ "application/vnd.globalplatform.card-content-mgt-response;version=1.0"
#define SS_HTTP_CT_GP_RSP "application/vnd.globalplatform.card-content-mgt;version=1.0"
#define SS_HTTP_CT_ETSI_REQ "application/vnd.etsi.scp.response-data;version=1.0"
#define SS_HTTP_CT_ETSI_RSP "application/vnd.etsi.scp.command-data;version=1.0"

#define SS_HTTP_HEADER_BLOCK_MAX 4096
#define SS_HTTP_MAX_HEADERS 32
#define SS_HTTP_URI_MAX 192

enum ss_http_ct {
	SS_HTTP_CT_NONE = 0,
	SS_HTTP_CT_GP, /* GlobalPlatform card content management (scripts for SDs) */
	SS_HTTP_CT_ETSI, /* ETSI SCP command/response data (RFM/RAM applications) */
	SS_HTTP_CT_OTHER,
};

/* X-Admin-Script-Status values (Amendment B 3.4.1) */
#define SS_HTTP_STATUS_OK "ok"
#define SS_HTTP_STATUS_UNKNOWN_APP "unknown-application"
#define SS_HTTP_STATUS_NOT_SD "not-a-security-domain"
#define SS_HTTP_STATUS_SECURITY_ERROR "security-error"

struct ss_http_req {
	const char *uri;
	const char *host;
	const char *agent_id;
	enum ss_http_ct ct; /* content type of the body; SS_HTTP_CT_NONE without body */
	const char *script_status; /* NULL: header omitted */
	bool resume; /* X-Admin-Resume: true */
	bool chunked; /* chunked transfer coding for a body (SGP.02); else Content-Length */
};

/*! Build a POST request.
 *  \returns length written, 0 if it does not fit. */
size_t ss_http_build_request(uint8_t *out, size_t max, const struct ss_http_req *r, const uint8_t *body,
			     size_t body_len);

struct ss_http_rsp {
	int status;
	bool proto_ok; /* X-Admin-Protocol present with the expected value */
	bool have_next_uri;
	char next_uri[SS_HTTP_URI_MAX + 1];
	enum ss_http_ct ct;
	bool have_target;
	bool target_bad; /* X-Admin-Targeted-Application present but malformed */
	uint8_t target_aid[16];
	size_t target_aid_len;
	size_t body_len; /* decoded body, in the caller's buffer */
};

/*! Parse one complete response from a byte stream.
 *  \param[in] in received bytes.
 *  \param[in] in_len number of received bytes.
 *  \param[out] body decoded body (Content-Length or chunked).
 *  \param[in] body_max size of body.
 *  \param[out] rsp parsed response.
 *  \returns bytes consumed (> 0) when a full response was parsed, 0 if more data
 *           is needed, -EINVAL on malformed input, -E2BIG if a limit is exceeded. */
int ss_http_parse_response(const uint8_t *in, size_t in_len, uint8_t *body, size_t body_max, struct ss_http_rsp *rsp);

/*! Parse "//aid/<RID: 10 hex>/<PIX: 0-22 hex>" (Amendment B 3.4.2). \returns 0 or -EINVAL */
int ss_http_parse_aid(const char *s, size_t len, uint8_t *aid, size_t *aid_len);
