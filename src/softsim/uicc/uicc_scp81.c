/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * SCP81 administration agent.
 *
 * One session at a time; triggers arriving meanwhile are queued (Amendment B 3.3.1).
 * The agent owns the single proactive command slot only between FETCH and
 * TERMINAL RESPONSE and is driven from:
 *   - its proactive task (poll timer: session start, retry delays, timeouts),
 *   - the TERMINAL RESPONSE of its own commands,
 *   - EVENT DOWNLOAD (Data available, Channel status),
 *   - ss_scp81_kick() after every TERMINAL RESPONSE / ENVELOPE.
 *
 * BIP (TS 102 223): SET UP EVENT LIST only if the terminal profile has it;
 * OPEN CHANNEL from the '84' connection parameters (alpha/icon identifiers
 * dropped); the channel number and buffer size are taken from the TR; SEND
 * DATA in chunks that fit one FETCH, "store" mode until the last chunk or until
 * the granted buffer is full; RECEIVE DATA until the terminal reports no
 * remaining bytes (the free-space value of SEND DATA is never used). Without
 * the Data available event, the agent polls with RECEIVE DATA once per poll
 * cycle while it expects data. "Terminal busy"/"network busy" results are
 * retried on the next poll cycle (bounded), never in a tight loop.
 *
 * TLS (Amendment B 3.3.2, SGP.02 2.4.4.1): TLS 1.2 only, PSK only,
 * TLS_PSK_WITH_AES_128_CBC_SHA256 then TLS_PSK_WITH_AES_128_GCM_SHA256, max
 * fragment length 512, no resumption/tickets/renegotiation/certificates. A TLS failure
 * ends the session without retry (Amendment B 3.5).
 *
 * HTTP (3.4): first POST without body; then one POST per response with the
 * script result; X-Admin-Next-URI/SCWS-Next-URI chain the session; 204 or an
 * empty body without Next-URI ends it; a body without Next-URI is executed and
 * the session ends without reply; any other status, a missing/wrong
 * X-Admin-Protocol or an unknown Content-Type with a body ends it.
 *
 * Retry/resume (3.5): after a transport breakdown the retry policy (counter,
 * delay) applies. Once a request has been sent completely ("valid requests have
 * been exchanged", 3.5: the server has the session's first request, even if no
 * response arrived), the next session sends the pending request again with
 * "X-Admin-Resume: true". The pending
 * request holds the result of a script that was already executed, so a
 * resumed session never runs the same APDUs twice.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <onomondo/softsim/log.h>
#include <onomondo/softsim/utils.h>
#include <onomondo/softsim/mem.h>
#include <onomondo/softsim/softsim.h>
#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/error.h>
#include "context.h"
#include "proactive.h"
#include "sw.h"
#include "utils.h"
#include "uicc_bip.h"
#include "uicc_expanded.h"
#include "uicc_gp.h"
#include "uicc_refresh.h"
#include "uicc_remote_cmd.h"
#include "uicc_scp81_param.h"
#include "uicc_scp81_http.h"
#include "uicc_scp81.h"

/* What the agent needs from the Mbed TLS configuration; config/scp81_mbedtls_config.h
 * is a minimal configuration that has it. */
#if !defined(MBEDTLS_SSL_CLI_C) || !defined(MBEDTLS_SSL_PROTO_TLS1_2) || !defined(MBEDTLS_KEY_EXCHANGE_PSK_ENABLED) || \
	!defined(MBEDTLS_SSL_MAX_FRAGMENT_LENGTH)
#error "SCP81 needs an Mbed TLS with a TLS 1.2 PSK client and max_fragment_length"
#endif
#if !defined(MBEDTLS_ENTROPY_C) || !defined(MBEDTLS_CTR_DRBG_C)
#error "SCP81 needs an Mbed TLS with MBEDTLS_ENTROPY_C and MBEDTLS_CTR_DRBG_C"
#endif

#define SCP81_QUEUE_MAX 4
#define SCP81_TX_MAX 4096
#define SCP81_RX_MAX 2048
#define SCP81_HRX_MAX 8192 /* one HTTP response as received (headers + framing) */
#define SCP81_BODY_MAX 4096 /* one decoded script */
#define SCP81_RESULT_MAX 2048 /* one response script */
#define SCP81_REQ_MAX (SCP81_RESULT_MAX + 1024)
#define SCP81_TIMEOUT_S 60 /* no progress while waiting for the server */
#define SCP81_BUSY_RETRIES 6 /* poll cycles a busy terminal is retried */

enum scp81_state {
	ST_IDLE,
	ST_START, /* session parameters ready, start at the next poll */
	ST_WAIT_RETRY, /* waiting for the retry delay */
	ST_EVENTS, /* SET UP EVENT LIST */
	ST_OPEN, /* OPEN CHANNEL */
	ST_TLS, /* TLS handshake */
	ST_HTTP, /* request/response loop */
	ST_CLOSE_TLS, /* close_notify, flush */
	ST_CLOSE_CH, /* CLOSE CHANNEL */
};

enum scp81_end {
	END_OK, /* normal end */
	END_BREAKDOWN, /* transport breakdown: retry policy */
	END_FATAL, /* TLS failure, protocol error, missing keys: no retry */
};

struct scp81 {
	enum scp81_state st;

	struct ss_scp81_params cur;
	struct ss_scp81_params queue[SCP81_QUEUE_MAX];
	size_t q_n;

	/* proactive */
	bool waiting_tr;
	uint8_t cmd_no;
	uint8_t cmd_type;
	size_t cmd_len; /* SEND DATA: bytes in flight; RECEIVE DATA: requested */
	unsigned int busy_count;
	bool retry_next_poll; /* a busy terminal: send again at the next poll */

	/* channel */
	uint8_t channel;
	uint16_t buf_size;
	size_t stored; /* bytes in the terminal's Tx buffer (store mode) */
	bool events; /* Data available event is armed (SET UP EVENT LIST performed) */
	bool ev_data_req; /* the pending SET UP EVENT LIST asks for Data available */
	uint8_t cmd_qual; /* qualifier of the pending command */
	bool link_up;
	size_t rx_pending; /* bytes the terminal still holds for us */
	bool rx_poll_due;

	/* byte streams below TLS */
	uint8_t tx[SCP81_TX_MAX];
	size_t tx_len, tx_off;
	uint8_t rx[SCP81_RX_MAX];
	size_t rx_len, rx_off;

	/* TLS */
	bool tls_init;
	bool tls_done;
	mbedtls_ssl_context ssl;
	mbedtls_ssl_config conf;
	mbedtls_entropy_context entropy;
	mbedtls_ctr_drbg_context drbg;
	struct ss_gp_key psk;

	/* HTTP */
	bool req_valid; /* a request is pending (to send or awaiting its response) */
	bool req_written;
	char req_uri[SS_HTTP_URI_MAX + 1];
	enum ss_http_ct req_ct;
	const char *req_status;
	uint8_t req_body[SCP81_RESULT_MAX];
	size_t req_body_len;
	uint8_t req_wire[SCP81_REQ_MAX];
	size_t req_wire_len, req_wire_off;
	bool resume; /* send the pending request with X-Admin-Resume */
	bool valid_exchange;
	uint8_t hrx[SCP81_HRX_MAX];
	size_t hrx_len;
	uint8_t body[SCP81_BODY_MAX];
	bool end_after_close; /* final response processed */
	bool close_sent; /* close_notify queued */

	/* command session (Amendment B 3.6) */
	bool cs_open;
	uint8_t cs_aid[16];
	size_t cs_aid_len;
	enum ss_http_ct cs_ct;
	bool cs_have_target;
	struct ss_context *rfm_ctx;
	struct ss_exp_chain chain;
	struct ss_gp_isd isd;

	/* retry policy */
	unsigned int retries_left;
	uint64_t retry_at_ms;
	uint64_t deadline_ms;
	bool fs_changed;
};

static const uint8_t isd_aid_default[] = SS_GP_ISD_AID_DEFAULT;

static const int ciphersuites[] = {
	MBEDTLS_TLS_PSK_WITH_AES_128_CBC_SHA256,
	MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256,
	0,
};

static uint64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static struct scp81 *S(struct ss_context *ctx)
{
	return (struct scp81 *)ctx->scp81;
}

static void tr_cb(struct ss_context *ctx, uint8_t *resp, uint8_t resp_len);
static void end_session(struct ss_context *ctx, enum scp81_end how, const char *why);

/* ---------------------------------------------------------------- TLS glue */

static int bio_send(void *p, const unsigned char *buf, size_t len)
{
	struct scp81 *s = p;
	size_t room;

	if (s->tx_off == s->tx_len)
		s->tx_off = s->tx_len = 0;
	room = sizeof(s->tx) - s->tx_len;
	if (room == 0)
		return MBEDTLS_ERR_SSL_WANT_WRITE;
	if (len > room)
		len = room;
	memcpy(&s->tx[s->tx_len], buf, len);
	s->tx_len += len;
	return len;
}

static int bio_recv(void *p, unsigned char *buf, size_t len)
{
	struct scp81 *s = p;
	size_t avail = s->rx_len - s->rx_off;

	if (avail == 0)
		return MBEDTLS_ERR_SSL_WANT_READ;
	if (len > avail)
		len = avail;
	memcpy(buf, &s->rx[s->rx_off], len);
	s->rx_off += len;
	if (s->rx_off == s->rx_len)
		s->rx_off = s->rx_len = 0;
	return len;
}

static void tls_free(struct scp81 *s)
{
	if (!s->tls_init)
		return;
	mbedtls_ssl_free(&s->ssl);
	mbedtls_ssl_config_free(&s->conf);
	mbedtls_ctr_drbg_free(&s->drbg);
	mbedtls_entropy_free(&s->entropy);
	s->tls_init = false;
	s->tls_done = false;
}

static int tls_setup(struct scp81 *s)
{
	static const char pers[] = "onomondo-uicc scp81";
	int rc;

	tls_free(s);
	mbedtls_ssl_init(&s->ssl);
	mbedtls_ssl_config_init(&s->conf);
	mbedtls_ctr_drbg_init(&s->drbg);
	mbedtls_entropy_init(&s->entropy);
	s->tls_init = true;

	rc = mbedtls_ctr_drbg_seed(&s->drbg, mbedtls_entropy_func, &s->entropy, (const unsigned char *)pers,
				   sizeof(pers) - 1);
	if (rc)
		return rc;
	rc = mbedtls_ssl_config_defaults(&s->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
					 MBEDTLS_SSL_PRESET_DEFAULT);
	if (rc)
		return rc;
	mbedtls_ssl_conf_min_tls_version(&s->conf, MBEDTLS_SSL_VERSION_TLS1_2);
	mbedtls_ssl_conf_max_tls_version(&s->conf, MBEDTLS_SSL_VERSION_TLS1_2);
	mbedtls_ssl_conf_ciphersuites(&s->conf, ciphersuites);
	mbedtls_ssl_conf_rng(&s->conf, mbedtls_ctr_drbg_random, &s->drbg);
	mbedtls_ssl_conf_authmode(&s->conf, MBEDTLS_SSL_VERIFY_NONE);
	rc = mbedtls_ssl_conf_max_frag_len(&s->conf, MBEDTLS_SSL_MAX_FRAG_LEN_512);
	if (rc)
		return rc;
	rc = mbedtls_ssl_conf_psk(&s->conf, s->psk.val, s->psk.len, s->cur.psk_id, s->cur.psk_id_len);
	if (rc)
		return rc;
	rc = mbedtls_ssl_setup(&s->ssl, &s->conf);
	if (rc)
		return rc;
	mbedtls_ssl_set_bio(&s->ssl, s, bio_send, bio_recv, NULL);
	return 0;
}

static void log_tls(const char *what, int rc)
{
	char buf[96];
	mbedtls_strerror(rc, buf, sizeof(buf));
	SS_LOGP(SREMOTECMD, LERROR, "scp81: %s failed: -0x%04x %s\n", what, (unsigned int)-rc, buf);
}

/* ---------------------------------------------------------------- command session */

static void cs_close(struct scp81 *s)
{
	if (s->rfm_ctx) {
		ss_free_ctx(s->rfm_ctx);
		s->rfm_ctx = NULL;
	}
	s->cs_open = false;
	memset(&s->chain, 0, sizeof(s->chain));
}

static bool aid_is_isd(const uint8_t *aid, size_t len)
{
	return len == sizeof(isd_aid_default) && memcmp(aid, isd_aid_default, len) == 0;
}

/* RFM application AID (TS 101 220 Annex E, TS 102 226 7): RID and application code
 * of the 3GPP USIM ('A0 00 00 00 87 10 02') or ETSI ('A0 00 00 00 09'), country and
 * provider 'FF FF FF FF', '89', then the RFM TAR. */
static bool aid_is_rfm(const uint8_t *aid, size_t len)
{
	static const uint8_t usim[] = { 0xa0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02 };
	static const uint8_t etsi[] = { 0xa0, 0x00, 0x00, 0x00, 0x09 };
	static const uint8_t mid[] = { 0xff, 0xff, 0xff, 0xff, 0x89 };

	if (len != 15 && len != 16)
		return false;
	if (memcmp(aid, usim, sizeof(usim)) != 0 && memcmp(aid, etsi, sizeof(etsi)) != 0)
		return false;
	return memcmp(&aid[7], mid, sizeof(mid)) == 0 && ss_uicc_remote_tar_is_rfm(&aid[12]);
}

/* Run one script; result goes to s->req_body. \returns the X-Admin-Script-Status value. */
static const char *run_script(struct ss_context *ctx, struct scp81 *s, const struct ss_http_rsp *rsp,
			      const uint8_t *body, size_t body_len)
{
	const uint8_t *aid = isd_aid_default;
	size_t aid_len = sizeof(isd_aid_default);
	ss_exp_apdu_fn fn;
	void *priv;
	int rc;

	s->req_body_len = 0;
	if (rsp->have_target) {
		if (rsp->target_bad) {
			cs_close(s);
			return SS_HTTP_STATUS_UNKNOWN_APP;
		}
		aid = rsp->target_aid;
		aid_len = rsp->target_aid_len;
	}

	if (!aid_is_isd(aid, aid_len) && !aid_is_rfm(aid, aid_len)) {
		cs_close(s);
		return SS_HTTP_STATUS_UNKNOWN_APP;
	}
	/* A change of target (also a Targeted-Application header appearing or going
	 * away) or of content type starts a new command session (3.6) */
	if (!s->cs_open || s->cs_aid_len != aid_len || memcmp(s->cs_aid, aid, aid_len) != 0 || s->cs_ct != rsp->ct ||
	    s->cs_have_target != rsp->have_target) {
		cs_close(s);
		memcpy(s->cs_aid, aid, aid_len);
		s->cs_aid_len = aid_len;
		s->cs_ct = rsp->ct;
		s->cs_have_target = rsp->have_target;
		s->cs_open = true;
	}
	/* RFM: a script that does not continue a chain starts from the default file
	 * and PIN context (TS 102 226 7.0) */
	if (!aid_is_isd(aid, aid_len) &&
	    (!s->rfm_ctx || !s->chain.active || !ss_expanded_continues_chain(body, body_len))) {
		if (s->rfm_ctx)
			ss_free_ctx(s->rfm_ctx);
		s->rfm_ctx = ss_uicc_remote_rfm_ctx(ctx->fs_chg_filelist, &aid[12]);
		if (!s->rfm_ctx)
			return SS_HTTP_STATUS_UNKNOWN_APP;
	}

	if (aid_is_isd(aid, aid_len)) {
		if (rsp->ct != SS_HTTP_CT_GP)
			return SS_HTTP_STATUS_UNKNOWN_APP;
		fn = ss_gp_isd_apdu;
		priv = &s->isd;
	} else {
		if (!s->rfm_ctx)
			return SS_HTTP_STATUS_UNKNOWN_APP;
		if (rsp->ct != SS_HTTP_CT_ETSI)
			return SS_HTTP_STATUS_NOT_SD;
		fn = ss_uicc_remote_rfm_apdu_fn(&aid[12]);
		priv = s->rfm_ctx;
		s->fs_changed = true;
	}

	rc = ss_expanded_run(body, body_len, &s->chain, fn, priv, s->req_body, sizeof(s->req_body), &s->req_body_len,
			     NULL);
	if (rc == -EINVAL) {
		/* not a command scripting template: a bad format, in the indefinite form
		 * HTTPS requires (TS 102 226 5.2.2, SGP.02 2.4.4.4) */
		s->req_body_len = ss_expanded_not_a_script(s->req_body, sizeof(s->req_body), true);
	} else if (rc < 0) {
		s->req_body_len = 0;
		SS_LOGP(SREMOTECMD, LERROR, "scp81: script execution failed (%d)\n", rc);
	}
	return SS_HTTP_STATUS_OK;
}

/* ---------------------------------------------------------------- HTTP */

static void req_set(struct scp81 *s, const char *uri, enum ss_http_ct ct, const char *status)
{
	snprintf(s->req_uri, sizeof(s->req_uri), "%s", uri);
	s->req_ct = s->req_body_len ? ct : SS_HTTP_CT_NONE;
	s->req_status = status;
	s->req_valid = true;
	s->req_written = false;
	s->req_wire_len = s->req_wire_off = 0;
}

static int req_serialize(struct scp81 *s)
{
	struct ss_http_req r = {
		.uri = s->req_uri,
		.host = s->cur.host,
		.agent_id = s->cur.agent_id,
		.ct = s->req_ct,
		.script_status = s->req_status,
		.resume = s->resume,
		.chunked = true, /* SGP.02 2.4.4.2 */
	};
	s->req_wire_len = ss_http_build_request(s->req_wire, sizeof(s->req_wire), &r, s->req_body, s->req_body_len);
	s->req_wire_off = 0;
	return s->req_wire_len ? 0 : -ENOSPC;
}

/* \returns true when the session goes on */
static bool handle_response(struct ss_context *ctx, struct scp81 *s, const struct ss_http_rsp *rsp, size_t body_len)
{
	const char *status = NULL;
	enum ss_http_ct ct = rsp->ct;

	s->valid_exchange = true;
	s->resume = false;
	s->req_valid = false;

	SS_LOGP(SREMOTECMD, LINFO, "scp81: HTTP %d, body %zu bytes, next URI %s\n", rsp->status, body_len,
		rsp->have_next_uri ? rsp->next_uri : "(none)");

	if (rsp->status != 200 && rsp->status != 204) {
		end_session(ctx, END_OK, "HTTP status ends the session");
		return false;
	}
	if (!rsp->proto_ok) {
		end_session(ctx, END_OK, "X-Admin-Protocol missing or wrong");
		return false;
	}
	if (rsp->status == 204)
		body_len = 0;
	if (ct == SS_HTTP_CT_OTHER || (body_len && ct != SS_HTTP_CT_GP && ct != SS_HTTP_CT_ETSI)) {
		end_session(ctx, END_OK, "unknown Content-Type");
		return false;
	}
	if (body_len)
		status = run_script(ctx, s, rsp, s->body, body_len);
	else if (s->cs_open && (s->cs_ct != rsp->ct || s->cs_have_target != rsp->have_target ||
				(rsp->have_target && (s->cs_aid_len != rsp->target_aid_len ||
						      memcmp(s->cs_aid, rsp->target_aid, s->cs_aid_len) != 0))))
		cs_close(s);

	if (!rsp->have_next_uri) {
		/* nothing to report back (3.4.2) */
		end_session(ctx, END_OK, body_len ? "last script executed" : "end of session");
		return false;
	}
	if (!body_len)
		s->req_body_len = 0;
	req_set(s, rsp->next_uri, ct == SS_HTTP_CT_ETSI ? SS_HTTP_CT_ETSI : SS_HTTP_CT_GP, status);
	return true;
}

/* Drive TLS and HTTP as far as the buffered data allows. */
static void tls_pump(struct ss_context *ctx, struct scp81 *s)
{
	int rc;
	unsigned int guard;

	for (guard = 0; guard < 16; guard++) {
		if (s->st == ST_TLS) {
			rc = mbedtls_ssl_handshake(&s->ssl);
			if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE)
				return;
			if (rc) {
				log_tls("handshake", rc);
				end_session(ctx, END_FATAL, "TLS handshake failure");
				return;
			}
			SS_LOGP(SREMOTECMD, LINFO, "scp81: TLS established, %s, max record payload %u\n",
				mbedtls_ssl_get_ciphersuite(&s->ssl),
				(unsigned int)mbedtls_ssl_get_max_out_record_payload(&s->ssl));
			s->tls_done = true;
			s->st = ST_HTTP;
			if (!s->req_valid) {
				/* first POST of the session: no body, no script status (3.4.1) */
				s->req_body_len = 0;
				req_set(s, s->cur.uri, SS_HTTP_CT_NONE, NULL);
			}
			continue;
		}
		if (s->st == ST_HTTP) {
			if (s->req_valid && !s->req_written) {
				if (s->req_wire_len == 0 && req_serialize(s)) {
					end_session(ctx, END_FATAL, "request does not fit");
					return;
				}
				while (s->req_wire_off < s->req_wire_len) {
					rc = mbedtls_ssl_write(&s->ssl, &s->req_wire[s->req_wire_off],
							       s->req_wire_len - s->req_wire_off);
					if (rc == MBEDTLS_ERR_SSL_WANT_WRITE || rc == MBEDTLS_ERR_SSL_WANT_READ)
						return;
					if (rc < 0) {
						log_tls("write", rc);
						end_session(ctx, END_FATAL, "TLS write failure");
						return;
					}
					s->req_wire_off += rc;
				}
				s->req_written = true;
				s->valid_exchange = true;
				s->hrx_len = 0;
				s->deadline_ms = now_ms() + SCP81_TIMEOUT_S * 1000;
				SS_LOGP(SREMOTECMD, LINFO, "scp81: POST %s sent (%zu body bytes%s%s%s)\n", s->req_uri,
					s->req_body_len, s->req_status ? ", status " : "",
					s->req_status ? s->req_status : "", s->resume ? ", resume" : "");
			}
			if (s->req_valid && s->req_written) {
				struct ss_http_rsp rsp;
				size_t room = sizeof(s->hrx) - s->hrx_len;
				if (room == 0) {
					end_session(ctx, END_OK, "HTTP response too large");
					return;
				}
				rc = mbedtls_ssl_read(&s->ssl, &s->hrx[s->hrx_len], room);
				if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE)
					return;
				if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || rc == 0) {
					end_session(ctx, END_BREAKDOWN, "server closed the connection");
					return;
				}
				if (rc < 0) {
					log_tls("read", rc);
					end_session(ctx, END_FATAL, "TLS read failure");
					return;
				}
				s->hrx_len += rc;
				s->deadline_ms = now_ms() + SCP81_TIMEOUT_S * 1000;
				rc = ss_http_parse_response(s->hrx, s->hrx_len, s->body, sizeof(s->body), &rsp);
				if (rc == 0)
					continue;
				if (rc < 0) {
					end_session(ctx, END_OK, "malformed HTTP response");
					return;
				}
				if ((size_t)rc < s->hrx_len) {
					SS_LOGP(SREMOTECMD, LINFO, "scp81: %zu bytes after the response dropped\n",
						s->hrx_len - rc);
				}
				s->hrx_len = 0;
				if (!handle_response(ctx, s, &rsp, rsp.body_len))
					return;
				continue;
			}
			return;
		}
		if (s->st == ST_CLOSE_TLS) {
			/* queue close_notify; issue() flushes it and then closes the channel */
			if (s->tls_done && !s->close_sent) {
				rc = mbedtls_ssl_close_notify(&s->ssl);
				if (rc == MBEDTLS_ERR_SSL_WANT_WRITE)
					return;
				s->close_sent = true;
			}
			return;
		}
		return;
	}
}

/* ---------------------------------------------------------------- session control */

static void session_clear(struct scp81 *s)
{
	tls_free(s);
	cs_close(s);
	ss_memzero(&s->psk, sizeof(s->psk));
	ss_memzero(&s->isd, sizeof(s->isd));
	/* a request still pending goes out again after a breakdown (3.5): keep it */
	if (!s->req_valid) {
		ss_memzero(s->req_body, sizeof(s->req_body));
		s->req_body_len = 0;
	}
	ss_memzero(s->req_wire, sizeof(s->req_wire));
	ss_memzero(s->body, sizeof(s->body));
	ss_memzero(s->hrx, sizeof(s->hrx));
	s->tx_len = s->tx_off = s->rx_len = s->rx_off = 0;
	s->rx_pending = 0;
	s->stored = 0;
	s->link_up = false;
	s->channel = 0;
}

static void next_from_queue(struct scp81 *s)
{
	if (s->q_n == 0) {
		s->st = ST_IDLE;
		return;
	}
	memcpy(&s->cur, &s->queue[0], sizeof(s->cur));
	memmove(&s->queue[0], &s->queue[1], (s->q_n - 1) * sizeof(s->queue[0]));
	s->q_n--;
	ss_memzero(&s->queue[s->q_n], sizeof(s->queue[0]));
	s->retries_left = s->cur.have_retry ? s->cur.retry_counter : 0;
	s->valid_exchange = false;
	s->req_valid = false;
	s->resume = false;
	s->st = ST_START;
}

/* Leave the session: tear the channel down and then either retry or go idle. */
static void end_session(struct ss_context *ctx, enum scp81_end how, const char *why)
{
	struct scp81 *s = S(ctx);

	/* already on the way out: a second failure only skips close_notify */
	if (s->st == ST_CLOSE_CH || s->st == ST_IDLE || s->st == ST_WAIT_RETRY || s->st == ST_START)
		return;
	if (s->st == ST_CLOSE_TLS) {
		tls_free(s);
		s->tx_len = s->tx_off = 0;
		s->st = ST_CLOSE_CH;
		return;
	}

	SS_LOGP(SREMOTECMD, how == END_OK ? LINFO : LERROR, "scp81: session %s: %s\n",
		how == END_OK ? "ends" : (how == END_BREAKDOWN ? "broke down" : "failed"), why);

	if (how == END_BREAKDOWN && s->retries_left > 0) {
		s->retries_left--;
		s->resume = s->valid_exchange && s->req_valid;
		if (s->req_valid)
			s->req_written = false, s->req_wire_len = 0;
		s->end_after_close = false;
	} else {
		if (how == END_BREAKDOWN && s->cur.retry_report_len) {
			SS_LOGP(SREMOTECMD, LINFO, "scp81: retries exhausted (retry report failure not sent)\n");
		}
		s->end_after_close = true;
		s->req_valid = false;
	}

	/* close_notify only after a good TLS session; never after a TLS failure */
	if (s->tls_init && s->tls_done && how == END_OK && s->link_up) {
		s->st = ST_CLOSE_TLS;
		s->close_sent = false;
		tls_pump(ctx, s);
	} else {
		tls_free(s);
		s->tx_len = s->tx_off = 0;
		/* CLOSE CHANNEL if a channel was allocated, else done */
		s->st = s->channel ? ST_CLOSE_CH : ST_IDLE;
	}
	if (s->st == ST_IDLE) {
		/* finish immediately */
		session_clear(s);
		if (s->end_after_close) {
			if (s->fs_changed) {
				s->fs_changed = false;
				ss_uicc_refresh_poll(ctx);
			}
			next_from_queue(s);
		} else {
			s->st = ST_WAIT_RETRY;
			s->retry_at_ms = now_ms() + (uint64_t)s->cur.retry_delay_s * 1000;
		}
	}
}

static void channel_closed(struct ss_context *ctx, struct scp81 *s)
{
	session_clear(s);
	if (s->end_after_close) {
		if (s->fs_changed) {
			s->fs_changed = false;
			ss_uicc_refresh_poll(ctx);
		}
		next_from_queue(s);
	} else {
		s->st = ST_WAIT_RETRY;
		s->retry_at_ms = now_ms() + (uint64_t)s->cur.retry_delay_s * 1000;
		SS_LOGP(SREMOTECMD, LINFO, "scp81: retry in %u s (%u retries left)\n",
			(unsigned int)s->cur.retry_delay_s, s->retries_left);
	}
}

/* A session that cannot start at all: drop it and go on with the queue. */
static void abort_start(struct ss_context *ctx, struct scp81 *s, const char *why)
{
	SS_LOGP(SREMOTECMD, LERROR, "scp81: session failed: %s\n", why);
	s->req_valid = false;
	session_clear(s);
	if (s->fs_changed) {
		s->fs_changed = false;
		ss_uicc_refresh_poll(ctx);
	}
	next_from_queue(s);
}

/* TERMINAL PROFILE support for the connection the trigger asks for (TS 102 223
 * 5.2): byte 17 b1 TCP client remote, b2 UDP client remote; byte 13 b2 GPRS/packet
 * bearer. Bearers whose support has no single profile bit are left to the terminal. */
static bool conn_supported(struct ss_context *ctx, const uint8_t *conn, size_t len)
{
	size_t i = 0;

	while (i + 2 <= len) {
		uint8_t tag = conn[i] & 0x7f;
		size_t l = conn[i + 1], h = 2;
		if (conn[i + 1] == 0x81 && i + 3 <= len) {
			l = conn[i + 2];
			h = 3;
		}
		if (i + h + l > len)
			return false;
		if (tag == 0x3c && l >= 1) {
			if (conn[i + h] == 0x02 && !ss_proactive_term_prof_bit(ctx, 17, 1))
				return false;
			if (conn[i + h] == 0x01 && !ss_proactive_term_prof_bit(ctx, 17, 2))
				return false;
		}
		if (tag == 0x35 && l >= 1 && conn[i + h] == 0x02 && !ss_proactive_term_prof_bit(ctx, 13, 2))
			return false;
		i += h + l;
	}
	return true;
}

static bool start_session(struct ss_context *ctx, struct scp81 *s)
{
	/* BIP support in the terminal profile (TS 102 223 5.2): byte 12 b1-b4 OPEN,
	 * CLOSE, RECEIVE, SEND DATA. */
	if (!ss_proactive_term_prof_bit(ctx, 12, 1) || !ss_proactive_term_prof_bit(ctx, 12, 2) ||
	    !ss_proactive_term_prof_bit(ctx, 12, 3) || !ss_proactive_term_prof_bit(ctx, 12, 4)) {
		abort_start(ctx, s, "terminal does not support BIP");
		return false;
	}
	if (!conn_supported(ctx, s->cur.conn, s->cur.conn_len)) {
		abort_start(ctx, s, "terminal does not support the requested transport or bearer");
		return false;
	}
	/* SGP.02 2.4.4.1: the PSK has at least 128 bits */
	if (ss_gp_key_load(s->cur.kvn, s->cur.kid, &s->psk) || s->psk.type != SS_GP_KEY_TYPE_PSK_TLS ||
	    s->psk.len < SS_GP_PSK_MIN) {
		abort_start(ctx, s, "PSK TLS key not found");
		return false;
	}
	/* DEK of the PSK key set: same KVN, KID + 1 (Amendment B 3.3.2) */
	memset(&s->isd, 0, sizeof(s->isd));
	s->isd.have_dek = ss_gp_key_load(s->cur.kvn, s->cur.kid + 1, &s->isd.dek) == 0;
	s->events = false;
	s->ev_data_req = false;
	s->busy_count = 0;
	s->rx_poll_due = false;
	s->st = ss_proactive_term_prof_bit(ctx, 5, 1) ? ST_EVENTS : ST_OPEN;
	SS_LOGP(SREMOTECMD, LINFO, "scp81: session starts (KVN %02x KID %02x, %s)\n", s->cur.kvn, s->cur.kid,
		s->resume ? "resume" : "new");
	return true;
}

/* ---------------------------------------------------------------- proactive commands */

static bool put_cmd(struct ss_context *ctx, struct scp81 *s, const uint8_t *body, size_t len, uint8_t type,
		    size_t cmd_len)
{
	size_t o;

	if (len == 0)
		return false;
	/* Command Details '81 03 <no> <type> <qualifier>', with or without the
	 * 'D0' proactive command wrapper around it */
	o = 0;
	if (body[0] == 0xd0)
		o = len > 1 && body[1] == 0x81 ? 3 : 2;
	if (len < o + 5 || (body[o] & 0x7f) != 0x01 || body[o + 1] != 3)
		return false;
	s->cmd_qual = body[o + 4];
	if (ss_proactive_put(ctx, tr_cb, body, len) != 0)
		return false;
	s->waiting_tr = true;
	s->cmd_type = type;
	s->cmd_len = cmd_len;
	return true;
}

static uint8_t next_cmd_no(struct scp81 *s)
{
	s->cmd_no = (s->cmd_no % 0xfe) + 1;
	return s->cmd_no;
}

static void issue(struct ss_context *ctx, struct scp81 *s)
{
	uint8_t buf[256];
	size_t n;

	switch (s->st) {
	case ST_EVENTS: {
		uint8_t ev[2];
		size_t ne = 0;
		if (ss_proactive_term_prof_bit(ctx, 6, 3))
			ev[ne++] = SS_BIP_EVENT_DATA_AVAILABLE;
		if (ss_proactive_term_prof_bit(ctx, 6, 4))
			ev[ne++] = SS_BIP_EVENT_CHANNEL_STATUS;
		if (ne == 0) {
			s->st = ST_OPEN;
			issue(ctx, s);
			return;
		}
		s->ev_data_req = ev[0] == SS_BIP_EVENT_DATA_AVAILABLE;
		n = ss_bip_setup_event_list(buf, sizeof(buf), next_cmd_no(s), ev, ne);
		put_cmd(ctx, s, buf, n, 0x05, 0);
		return;
	}
	case ST_OPEN:
		/* qualifier '01': immediate link establishment */
		n = ss_bip_open_channel(buf, sizeof(buf), next_cmd_no(s), 0x01, s->cur.conn, s->cur.conn_len);
		if (!n) {
			s->end_after_close = true;
			end_session(ctx, END_FATAL, "connection parameters do not fit OPEN CHANNEL");
			return;
		}
		put_cmd(ctx, s, buf, n, 0x40, 0);
		return;
	case ST_TLS:
	case ST_HTTP:
	case ST_CLOSE_TLS:
		if (s->tx_off < s->tx_len) {
			size_t chunk = s->tx_len - s->tx_off;
			size_t buf_room = s->buf_size > s->stored ? s->buf_size - s->stored : 0;
			bool immediate;
			if (chunk > SS_BIP_SEND_CHUNK_MAX)
				chunk = SS_BIP_SEND_CHUNK_MAX;
			if (buf_room == 0) {
				/* cannot happen: the last chunk that filled the buffer went immediate */
				s->stored = 0;
				buf_room = s->buf_size;
			}
			if (chunk > buf_room)
				chunk = buf_room;
			/* send now when this is the end of what TLS produced or the terminal's
			 * Tx buffer (granted size) would be full */
			immediate = s->tx_off + chunk == s->tx_len || s->stored + chunk >= s->buf_size;
			n = ss_bip_send_data(buf, sizeof(buf), next_cmd_no(s), s->channel, immediate, &s->tx[s->tx_off],
					     chunk);
			put_cmd(ctx, s, buf, n, 0x43, chunk);
			s->cmd_len |= immediate ? (size_t)1 << 30 : 0;
			return;
		}
		if (s->st == ST_CLOSE_TLS) {
			tls_free(s);
			s->st = ST_CLOSE_CH;
			issue(ctx, s);
			return;
		}
		if (s->rx_pending || s->rx_poll_due) {
			size_t want = s->rx_pending ? s->rx_pending : SS_BIP_RECV_CHUNK_MAX;
			size_t room = sizeof(s->rx) - s->rx_len;
			if (s->rx_off == s->rx_len)
				room = sizeof(s->rx);
			if (want > SS_BIP_RECV_CHUNK_MAX)
				want = SS_BIP_RECV_CHUNK_MAX;
			if (want > room)
				want = room;
			if (want == 0)
				return;
			s->rx_poll_due = false;
			n = ss_bip_receive_data(buf, sizeof(buf), next_cmd_no(s), s->channel, want);
			put_cmd(ctx, s, buf, n, 0x42, want);
		}
		return;
	case ST_CLOSE_CH:
		n = ss_bip_close_channel(buf, sizeof(buf), next_cmd_no(s), s->channel);
		if (!put_cmd(ctx, s, buf, n, 0x41, 0))
			return;
		return;
	default:
		return;
	}
}

static void handle_busy(struct ss_context *ctx, struct scp81 *s, const char *what)
{
	if (++s->busy_count > SCP81_BUSY_RETRIES) {
		if (s->st == ST_CLOSE_CH) {
			SS_LOGP(SREMOTECMD, LERROR, "scp81: CLOSE CHANNEL: %s, channel left to the terminal\n", what);
			channel_closed(ctx, s);
			return;
		}
		end_session(ctx, END_BREAKDOWN, what);
		return;
	}
	/* try again at the next poll cycle, not in a tight loop */
	s->retry_next_poll = true;
}

static void tr_cb(struct ss_context *ctx, uint8_t *resp, uint8_t resp_len)
{
	struct scp81 *s = S(ctx);
	struct ss_bip_tr tr;
	uint8_t type;
	size_t cmd_len;

	if (!s)
		return;
	type = s->cmd_type;
	cmd_len = s->cmd_len & ~((size_t)1 << 30);
	s->waiting_tr = false;

	/* the session already ended: only CLOSE CHANNEL matters now */
	if (s->st == ST_CLOSE_CH && type != 0x41)
		return;

	if (!resp) {
		/* no TERMINAL RESPONSE in time */
		if (type == 0x41) {
			channel_closed(ctx, s);
			return;
		}
		if (type == 0x05) {
			s->st = ST_OPEN;
			return;
		}
		end_session(ctx, END_BREAKDOWN, "terminal response timeout");
		return;
	}
	if (ss_bip_parse_tr(resp, resp_len, &tr) || tr.cmd_type != type || tr.cmd_no != s->cmd_no ||
	    tr.cmd_qual != s->cmd_qual) {
		SS_LOGP(SREMOTECMD, LERROR, "scp81: unexpected terminal response %s\n", ss_hexdump(resp, resp_len));
		if (type == 0x41) {
			channel_closed(ctx, s);
			return;
		}
		end_session(ctx, END_BREAKDOWN, "malformed terminal response");
		return;
	}
	if (tr.result == SS_BIP_RES_TERMINAL_BUSY || tr.result == SS_BIP_RES_NETWORK_BUSY) {
		if (type == 0x40) {
			end_session(ctx, END_BREAKDOWN, "terminal/network busy on OPEN CHANNEL");
			return;
		}
		handle_busy(ctx, s, "terminal stays busy");
		return;
	}
	s->busy_count = 0;

	switch (type) {
	case 0x05:
		/* whatever the result, open the channel; without events we poll */
		s->events = ss_proactive_rc_performed(tr.result) && s->ev_data_req;
		s->st = ST_OPEN;
		break;
	case 0x40:
		if (!ss_proactive_rc_performed(tr.result)) {
			SS_LOGP(SREMOTECMD, LERROR, "scp81: OPEN CHANNEL result %02x%s%02x\n", tr.result,
				tr.addl_len ? " additional " : "", tr.addl_len ? tr.addl[0] : 0);
			/* a channel may have been allocated even so (TS 102 223 6.4.27) */
			if (tr.have_ch_status && (tr.ch_status[0] & 0x07))
				s->channel = tr.ch_status[0] & 0x07;
			end_session(ctx, END_BREAKDOWN, "OPEN CHANNEL failed");
			return;
		}
		if (!tr.have_ch_status || (tr.ch_status[0] & 0x07) == 0) {
			end_session(ctx, END_BREAKDOWN, "OPEN CHANNEL without channel identifier");
			return;
		}
		s->channel = tr.ch_status[0] & 0x07;
		if (!tr.have_buf_size || tr.buf_size == 0) {
			end_session(ctx, END_BREAKDOWN, "OPEN CHANNEL without buffer size");
			return;
		}
		s->link_up = true;
		s->buf_size = tr.buf_size;
		s->stored = 0;
		SS_LOGP(SREMOTECMD, LINFO, "scp81: channel %u open (result %02x, buffer %u)\n", s->channel, tr.result,
			s->buf_size);
		if (tls_setup(s)) {
			s->end_after_close = true;
			end_session(ctx, END_FATAL, "TLS setup");
			return;
		}
		s->st = ST_TLS;
		s->deadline_ms = now_ms() + SCP81_TIMEOUT_S * 1000;
		break;
	case 0x43:
		if (!ss_proactive_rc_performed(tr.result)) {
			end_session(ctx, END_BREAKDOWN, "SEND DATA failed");
			return;
		}
		s->tx_off += cmd_len;
		if (s->tx_off == s->tx_len)
			s->tx_off = s->tx_len = 0;
		if (s->cmd_len & ((size_t)1 << 30))
			s->stored = 0;
		else
			s->stored += cmd_len;
		break;
	case 0x42:
		if (!ss_proactive_rc_performed(tr.result)) {
			if (tr.result == SS_BIP_RES_BIP_ERROR) {
				end_session(ctx, END_BREAKDOWN, "RECEIVE DATA: BIP error");
				return;
			}
			/* nothing there (e.g. when polling): wait for the next cycle */
			s->rx_pending = 0;
			break;
		}
		if (tr.data && tr.data_len) {
			size_t len = tr.data_len;
			if (s->rx_off == s->rx_len)
				s->rx_off = s->rx_len = 0;
			if (len > cmd_len || len > sizeof(s->rx) - s->rx_len) {
				end_session(ctx, END_FATAL, "RECEIVE DATA returned more than requested");
				return;
			}
			memcpy(&s->rx[s->rx_len], tr.data, len);
			s->rx_len += len;
			s->deadline_ms = now_ms() + SCP81_TIMEOUT_S * 1000;
		}
		/* channel data length = bytes still in the terminal ('FF': 255 or more) */
		s->rx_pending = tr.have_ch_data_len ? tr.ch_data_len : 0;
		break;
	case 0x41:
		channel_closed(ctx, s);
		return;
	default:
		break;
	}
	tls_pump(ctx, s);
}

/* ---------------------------------------------------------------- public API */

static struct scp81 *get_or_alloc(struct ss_context *ctx)
{
	struct scp81 *s = S(ctx);
	if (s)
		return s;
	s = SS_ALLOC_N(sizeof(*s));
	if (!s)
		return NULL;
	memset(s, 0, sizeof(*s));
	ctx->scp81 = s;
	return s;
}

int ss_scp81_trigger(struct ss_context *ctx, const uint8_t *trig, size_t len, const uint8_t *sd_aid, size_t sd_aid_len)
{
	struct ss_scp81_params p;
	uint8_t sd[512]; /* an A007 record holds at most 512 bytes */
	size_t n;
	struct scp81 *s;
	int rc;

	memset(&p, 0, sizeof(p));
	rc = ss_scp81_trigger_parse(trig, len, &p);
	if (rc) {
		SS_LOGP(SREMOTECMD, LERROR, "scp81: malformed trigger\n");
		return -EINVAL;
	}
	/* the triggered SD first, then the ISD (3.7) */
	n = ss_gp_sd_params(sd_aid, sd_aid_len, sd, sizeof(sd));
	if (n && ss_scp81_params_merge(&p, sd, n)) {
		SS_LOGP(SREMOTECMD, LERROR, "scp81: SD parameters malformed, ignored\n");
	}
	if (sd_aid_len != sizeof(isd_aid_default) || memcmp(sd_aid, isd_aid_default, sd_aid_len)) {
		n = ss_gp_sd_params(isd_aid_default, sizeof(isd_aid_default), sd, sizeof(sd));
		if (n && ss_scp81_params_merge(&p, sd, n)) {
			SS_LOGP(SREMOTECMD, LERROR, "scp81: ISD parameters malformed, ignored\n");
		}
	}
	if (ss_scp81_params_complete(&p)) {
		SS_LOGP(SREMOTECMD, LERROR, "scp81: trigger parameters incomplete\n");
		return -ENOENT;
	}

	s = get_or_alloc(ctx);
	if (!s)
		return -ENOMEM;
	if (s->q_n == SCP81_QUEUE_MAX) {
		SS_LOGP(SREMOTECMD, LERROR, "scp81: trigger queue full\n");
		return -EBUSY;
	}
	memcpy(&s->queue[s->q_n++], &p, sizeof(p));
	ss_memzero(&p, sizeof(p));
	SS_LOGP(SREMOTECMD, LINFO, "scp81: trigger accepted (%zu queued, agent %s)\n", s->q_n,
		s->st == ST_IDLE ? "idle" : "busy");
	if (s->st == ST_IDLE)
		next_from_queue(s);
	return 0;
}

void ss_scp81_kick(struct ss_context *ctx)
{
	struct scp81 *s = S(ctx);

	if (!s || s->st == ST_IDLE || s->st == ST_START || s->st == ST_WAIT_RETRY)
		return;
	if (s->waiting_tr || s->retry_next_poll || !ss_proactive_rts(ctx))
		return;
	if (s->st == ST_TLS || s->st == ST_HTTP || s->st == ST_CLOSE_TLS)
		tls_pump(ctx, s);
	if (!s->waiting_tr && ss_proactive_rts(ctx))
		issue(ctx, s);
}

void ss_scp81_poll(struct ss_context *ctx)
{
	struct scp81 *s = S(ctx);
	uint64_t now;

	if (!s)
		return;
	now = now_ms();
	s->retry_next_poll = false;

	switch (s->st) {
	case ST_START:
		if (!ss_proactive_rts(ctx))
			return; /* e.g. the PoR SMS goes first */
		if (!start_session(ctx, s))
			return;
		break;
	case ST_WAIT_RETRY:
		if (now < s->retry_at_ms)
			return;
		s->st = ST_START;
		if (!ss_proactive_rts(ctx) || !start_session(ctx, s))
			return;
		break;
	case ST_TLS:
	case ST_HTTP:
		if (!s->waiting_tr && now > s->deadline_ms) {
			end_session(ctx, END_BREAKDOWN, "no progress from the server");
			return;
		}
		/* without Data available events, poll the channel once per cycle */
		if (!s->events && !s->waiting_tr && s->tx_off == s->tx_len &&
		    (s->st == ST_TLS || (s->req_valid && s->req_written)))
			s->rx_poll_due = true;
		break;
	default:
		break;
	}
	ss_scp81_kick(ctx);
}

int ss_scp81_event(struct ss_context *ctx, const uint8_t *val, size_t len)
{
	struct scp81 *s = S(ctx);
	struct ss_bip_event ev;

	if (ss_bip_parse_event(val, len, &ev))
		return SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
	if (!s || !s->channel || !ev.have_ch_status || (ev.ch_status[0] & 0x07) != s->channel) {
		SS_LOGP(SREMOTECMD, LDEBUG, "scp81: event %02x not for an open channel, ignored\n", ev.event);
		return 0;
	}
	switch (ev.event) {
	case SS_BIP_EVENT_DATA_AVAILABLE:
		if (ev.have_ch_data_len && ev.ch_data_len > s->rx_pending)
			s->rx_pending = ev.ch_data_len;
		else if (!ev.have_ch_data_len && !s->rx_pending)
			s->rx_pending = SS_BIP_RECV_CHUNK_MAX;
		break;
	case SS_BIP_EVENT_CHANNEL_STATUS:
		if (ev.ch_status[1] == SS_BIP_CHSTAT_LINK_DROPPED || !(ev.ch_status[0] & 0x80)) {
			s->link_up = false;
			if (s->st == ST_TLS || s->st == ST_HTTP || s->st == ST_CLOSE_TLS)
				end_session(ctx, END_BREAKDOWN, "link dropped");
		}
		break;
	default:
		break;
	}
	ss_scp81_kick(ctx);
	return 0;
}

void ss_scp81_reset(struct ss_context *ctx)
{
	struct scp81 *s = S(ctx);
	if (!s)
		return;
	session_clear(s);
	ss_memzero(s, sizeof(*s));
	s->st = ST_IDLE;
}

void ss_scp81_free(struct ss_context *ctx)
{
	struct scp81 *s = S(ctx);
	if (!s)
		return;
	session_clear(s);
	ss_memzero(s, sizeof(*s));
	SS_FREE(s);
	ctx->scp81 = NULL;
}

bool ss_scp81_busy(const struct ss_context *ctx)
{
	const struct scp81 *s = ctx->scp81;
	return s && (s->st != ST_IDLE || s->q_n);
}
