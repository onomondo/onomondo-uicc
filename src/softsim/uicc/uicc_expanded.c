/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * Expanded remote APDU format runner, ETSI TS 102 226 clause 5.2.
 *
 * Readings of the spec that this code commits to:
 *  - Tags inside the templates are single-byte with the CR bit clear (TS 101 220
 *    Tables 7.19/7.20 notes); anything else is "unknown tag" (Table 5.12 '01').
 *  - A TLV whose length runs past the template is "wrong length" ('02'), as is a
 *    C-APDU TLV shorter than 4 bytes (5.2.2). A length field that cannot be
 *    decoded, or an indefinite template without '00 00', is "length not found" ('03').
 *    An indefinite script that ends in '00 00' has its end-of-contents there; TLVs
 *    are parsed up to it, so one that overruns into it is a wrong length.
 *  - Processing stops after the first C-APDU whose SW is not successful (not 9000,
 *    91xx or a 61xx-63xx warning) and after '62 F1' (truncated response, 5.2.1.1).
 *  - Processing also stops, before executing, when the response buffer cannot take
 *    another R-APDU (5.2.1.1); that C-APDU is not counted.
 *  - The executed count includes a bad-format TLV (5.2.2) and every Immediate
 *    Action, Error Action and Script Chaining TLV processed. It is coded as a
 *    minimal ISO/IEC 8825-1 integer (1 byte up to 127); SGP.11 Note 2 accepts both.
 *  - Definite response 'AB': '80' count, then the R-APDU of every executed case 2/4
 *    C-APDU, plus the R-APDU of the last executed C-APDU when it was case 1/3, or the
 *    bad-format / script-chaining-response TLV in that last position (Table 5.10).
 *  - Indefinite response 'AF 80': the R-APDU of every executed C-APDU, no count,
 *    then the optional error TLV and '00 00' (Table 5.10a).
 *  - Response TLVs use the shortest BER length that fits ('81 xx' from 128 bytes).
 *  - Proactive commands carried in Immediate/Error Action TLVs are length-checked
 *    but not issued (this card has no UI; files changed by a script are announced
 *    by the card's REFRESH logic). Referenced Immediate Actions '01'-'7F' (EF RMA)
 *    and '81' (proactive session indication) are accepted the same way; as no
 *    proactive command from a script is ever issued, the script is never suspended.
 *  - Immediate Action '82' (early response, 5.2.1.2): the response is fixed at that
 *    point (count up to and including that TLV, the R-APDUs so far); the rest of
 *    the script still executes, stops on error as usual, and adds nothing.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <onomondo/softsim/log.h>
#include <onomondo/softsim/utils.h>
#include <onomondo/softsim/mem.h>
#include "sw.h"
#include "utils.h"
#include "uicc_expanded.h"

size_t ss_expanded_not_a_script(uint8_t *out, size_t out_max, bool indefinite)
{
	/* one processed object, Bad format '01' (unknown tag) */
	static const uint8_t def[] = { SS_EXP_TAG_RSP_DEF,    0x06, SS_EXP_TAG_NUM_EXECUTED,	  0x01, 0x01,
				       SS_EXP_TAG_BAD_FORMAT, 0x01, SS_EXP_BAD_FORMAT_UNKNOWN_TAG };
	/* indefinite form: no count (Table 5.10a) */
	static const uint8_t indef[] = {
		SS_EXP_TAG_RSP_INDEF, 0x80, SS_EXP_TAG_BAD_FORMAT, 0x01, SS_EXP_BAD_FORMAT_UNKNOWN_TAG, 0x00, 0x00
	};
	const uint8_t *r = indefinite ? indef : def;
	size_t n = indefinite ? sizeof(indef) : sizeof(def);

	if (out_max < n)
		return 0;
	memcpy(out, r, n);
	return n;
}

bool ss_expanded_continues_chain(const uint8_t *script, size_t script_len)
{
	const uint8_t *p;
	size_t hl, l;

	if (!ss_expanded_is_cmd(script, script_len))
		return false;
	if (script[0] == SS_EXP_TAG_CMD_INDEF) {
		if (script_len < 2 || script[1] != 0x80)
			return false;
		p = script + 2;
	} else {
		hl = ss_expanded_ber_len(script + 1, script_len - 1, &l);
		if (!hl)
			return false;
		p = script + 1 + hl;
	}
	if (p >= script + script_len || p[0] != SS_EXP_TAG_SCRIPT_CHAINING)
		return false;
	hl = ss_expanded_ber_len(p + 1, script + script_len - p - 1, &l);
	if (!hl || l != 1 || (size_t)(script + script_len - p - 1 - hl) < 1)
		return false;
	return p[1 + hl] == 0x02 || p[1 + hl] == 0x03;
}

size_t ss_expanded_ber_len(const uint8_t *p, size_t avail, size_t *len)
{
	if (avail < 1)
		return 0;
	if (p[0] < 0x80) {
		*len = p[0];
		return 1;
	}
	switch (p[0]) {
	case 0x81:
		if (avail < 2)
			return 0;
		*len = p[1];
		return 2;
	case 0x82:
		if (avail < 3)
			return 0;
		*len = ((size_t)p[1] << 8) | p[2];
		return 3;
	case 0x83:
		if (avail < 4)
			return 0;
		*len = ((size_t)p[1] << 16) | ((size_t)p[2] << 8) | p[3];
		return 4;
	default:
		/* '80' (indefinite) is not allowed inside a template, '84'+ not supported */
		return 0;
	}
}

size_t ss_expanded_put_len(uint8_t *out, size_t out_max, size_t len)
{
	if (len < 0x80) {
		if (out_max < 1)
			return 0;
		out[0] = len;
		return 1;
	}
	if (len <= 0xff) {
		if (out_max < 2)
			return 0;
		out[0] = 0x81;
		out[1] = len;
		return 2;
	}
	if (len > 0xffff || out_max < 3)
		return 0;
	out[0] = 0x82;
	out[1] = len >> 8;
	out[2] = len & 0xff;
	return 3;
}

static size_t len_of_len(size_t len)
{
	return len < 0x80 ? 1 : (len <= 0xff ? 2 : 3);
}

/* ISO/IEC 8825-1 INTEGER, minimal two's complement, non-negative values */
static size_t put_integer(uint8_t *out, unsigned int v)
{
	uint8_t tmp[5];
	size_t n = 0, i;
	do {
		tmp[n++] = v & 0xff;
		v >>= 8;
	} while (v);
	if (tmp[n - 1] & 0x80)
		tmp[n++] = 0x00;
	for (i = 0; i < n; i++)
		out[i] = tmp[n - 1 - i];
	return n;
}

bool ss_expanded_capdu_has_le(const uint8_t *capdu, size_t capdu_len)
{
	size_t lc;
	if (capdu_len == 5)
		return true; /* case 2 */
	if (capdu_len < 5)
		return false; /* case 1 */
	lc = capdu[4];
	return capdu_len == 6 + lc; /* case 4 (case 3 is 5 + lc) */
}

struct rapdu_entry {
	size_t off;
	size_t len; /* whole TLV */
	bool le;
};

/* Worst-case frame bytes around the retained R-APDUs: template tag and length
 * (1 + 3), count TLV (2 + 3), error TLV (3), end-of-contents (2). */
#define FRAME_MAX (4 + 5 + 3 + 2)

#define SET_TAIL(t, v)            \
	do {                      \
		tail[0] = (t);    \
		tail[1] = 1;      \
		tail[2] = (v);    \
		tail_len = 3;     \
		r.aborted = true; \
	} while (0)

int ss_expanded_run(const uint8_t *script, size_t script_len, struct ss_exp_chain *chain, ss_exp_apdu_fn fn, void *priv,
		    uint8_t *out, size_t out_max, size_t *out_len, struct ss_exp_result *res)
{
	struct ss_exp_result r = { 0 };
	const uint8_t *p = NULL, *end = NULL;
	size_t tlv_len, lenbytes;
	uint8_t *rbuf = NULL;
	struct rapdu_entry *ent = NULL;
	size_t n_ent = 0, max_ent, rbuf_used = 0;
	uint8_t tail[3];
	size_t tail_len = 0;
	bool first = true, eoc = false, eoc_last = false, chain_end_after = false;
	/* early response: the response as it stood at the '81 01 82' TLV */
	bool early = false;
	unsigned int early_executed = 0;
	size_t early_n_ent = 0;
	uint8_t rapdu[SS_EXP_RAPDU_MAX];
	size_t i, o;
	int rc = 0;

	*out_len = 0;
	if (!ss_expanded_is_cmd(script, script_len))
		return -EINVAL;
	if (out_max < FRAME_MAX)
		return -ENOSPC;

	r.indefinite = script[0] == SS_EXP_TAG_CMD_INDEF;

	max_ent = script_len / 5 + 1;
	ent = SS_ALLOC_N(max_ent * sizeof(*ent));
	rbuf = SS_ALLOC_N(out_max);
	if (!ent || !rbuf) {
		rc = -ENOMEM;
		goto leave;
	}

	/* Template header */
	if (r.indefinite) {
		if (script_len < 2 || script[1] != 0x80) {
			SET_TAIL(SS_EXP_TAG_BAD_FORMAT, SS_EXP_BAD_FORMAT_LENGTH_NOT_FOUND);
			r.executed = 1;
			goto build;
		}
		p = script + 2;
		end = script + script_len;
		/* The script arrives whole (SMS or HTTP body), so when it ends with '00 00'
		 * that is the end-of-contents, and no TLV may run into it: a C-APDU whose
		 * length overruns into those bytes is a wrong length ('02'), never executed. */
		if (script_len >= 4 && end[-1] == 0x00 && end[-2] == 0x00) {
			end -= 2;
			eoc_last = true;
		}
	} else {
		lenbytes = ss_expanded_ber_len(script + 1, script_len - 1, &tlv_len);
		if (lenbytes == 0) {
			SET_TAIL(SS_EXP_TAG_BAD_FORMAT, SS_EXP_BAD_FORMAT_LENGTH_NOT_FOUND);
			r.executed = 1;
			goto build;
		}
		if (tlv_len > script_len - 1 - lenbytes) {
			SET_TAIL(SS_EXP_TAG_BAD_FORMAT, SS_EXP_BAD_FORMAT_WRONG_LENGTH);
			r.executed = 1;
			goto build;
		}
		p = script + 1 + lenbytes;
		end = p + tlv_len;
		if (end < script + script_len) {
			SS_LOGP(SREMOTECMD, LINFO, "expanded: %zu bytes after the command template ignored\n",
				(size_t)(script + script_len - end));
		}
	}

	while (p < end) {
		uint8_t tag;
		const uint8_t *val;

		/* end of contents of an indefinite template */
		if (r.indefinite && end - p >= 2 && p[0] == 0x00 && p[1] == 0x00) {
			eoc = true;
			if (end - p > 2) {
				SS_LOGP(SREMOTECMD, LINFO, "expanded: %zu bytes after end-of-contents ignored\n",
					(size_t)(end - p - 2));
			}
			break;
		}

		tag = p[0];
		r.executed++;
		lenbytes = ss_expanded_ber_len(p + 1, end - p - 1, &tlv_len);
		if (lenbytes == 0) {
			SET_TAIL(SS_EXP_TAG_BAD_FORMAT, SS_EXP_BAD_FORMAT_LENGTH_NOT_FOUND);
			break;
		}
		if (tlv_len > (size_t)(end - p) - 1 - lenbytes) {
			/* The trailing '00 00' was taken as the end-of-contents, but this TLV
			 * ends exactly at the end of the body: those bytes are its own, and the
			 * end-of-contents is missing (reported after the TLV is processed). A
			 * TLV that ends anywhere else overruns: wrong length. */
			if (eoc_last && tlv_len == (size_t)(end + 2 - p) - 1 - lenbytes) {
				end += 2;
				eoc_last = false;
			} else {
				SET_TAIL(SS_EXP_TAG_BAD_FORMAT, SS_EXP_BAD_FORMAT_WRONG_LENGTH);
				break;
			}
		}
		val = p + 1 + lenbytes;

		switch (tag) {
		case SS_EXP_TAG_CAPDU: {
			size_t rlen, retained = 0, room;
			bool le;
			uint16_t sw;

			if (tlv_len < 4) {
				SET_TAIL(SS_EXP_TAG_BAD_FORMAT, SS_EXP_BAD_FORMAT_WRONG_LENGTH);
				goto stop;
			}

			if (early) {
				/* the response was already fixed: execute only */
				rlen = fn(priv, val, tlv_len, rapdu, SS_EXP_RAPDU_MAX);
				if (rlen < 2 || rlen > SS_EXP_RAPDU_MAX) {
					rapdu[0] = 0x6f;
					rapdu[1] = 0x00;
					rlen = 2;
				}
				sw = (rapdu[rlen - 2] << 8) | rapdu[rlen - 1];
				r.last_sw = sw;
				if (sw == SS_SW_WARN_MORE_DATA_AVAIL || !ss_sw_is_successful(sw)) {
					r.aborted = true;
					goto stop;
				}
				break;
			}

			/* Space left for this R-APDU: everything already retained in the final
			 * response (and the previous last R-APDU, which stays if this one is
			 * not executed) plus the frame. */
			for (i = 0; i < n_ent; i++)
				if (r.indefinite || ent[i].le || i == n_ent - 1)
					retained += ent[i].len;
			room = out_max > FRAME_MAX + retained + 4 ? out_max - FRAME_MAX - retained - 4 : 0;
			if (room > SS_EXP_RAPDU_MAX)
				room = SS_EXP_RAPDU_MAX;
			if (room < 2 || n_ent >= max_ent) {
				SS_LOGP(SREMOTECMD, LINFO, "expanded: response buffer full, script ends here\n");
				r.executed--;
				r.aborted = true;
				goto stop;
			}

			le = ss_expanded_capdu_has_le(val, tlv_len);
			rlen = fn(priv, val, tlv_len, rapdu, room);
			if (rlen < 2 || rlen > room) {
				/* executor contract violated: report a processing error */
				rapdu[0] = 0x6f;
				rapdu[1] = 0x00;
				rlen = 2;
			}
			sw = (rapdu[rlen - 2] << 8) | rapdu[rlen - 1];
			r.last_sw = sw;

			/* A definite response keeps a case 1/3 R-APDU only while it is the last
			 * one: drop it now, so rbuf holds exactly what the room check counted. */
			if (!r.indefinite && n_ent && !ent[n_ent - 1].le) {
				n_ent--;
				ss_memzero(&rbuf[ent[n_ent].off], ent[n_ent].len);
				rbuf_used = ent[n_ent].off;
			}

			/* R-APDU TLV, CR clear (TS 101 220 Table 7.20 note) */
			o = rbuf_used;
			rbuf[o++] = SS_EXP_TAG_RAPDU;
			o += ss_expanded_put_len(&rbuf[o], out_max - o, rlen);
			memcpy(&rbuf[o], rapdu, rlen);
			o += rlen;
			ent[n_ent].off = rbuf_used;
			ent[n_ent].len = o - rbuf_used;
			ent[n_ent].le = le;
			n_ent++;
			rbuf_used = o;

			if (sw == SS_SW_WARN_MORE_DATA_AVAIL || !ss_sw_is_successful(sw)) {
				r.aborted = true;
				goto stop;
			}
			break;
		}
		case SS_EXP_TAG_IMMEDIATE_ACTION:
			/* Table 5.3 (proactive command TLVs) or Table 5.4 (1-byte reference) */
			if (tlv_len == 0) {
				SET_TAIL(SS_EXP_TAG_BAD_FORMAT, SS_EXP_BAD_FORMAT_WRONG_LENGTH);
				goto stop;
			}
			if (tlv_len == 1 && val[0] == 0x82) {
				if (!early) {
					early = true;
					early_executed = r.executed;
					early_n_ent = n_ent;
				}
				break;
			}
			SS_LOGP(SREMOTECMD, LINFO, "expanded: immediate action (%zu bytes) accepted, not issued\n",
				tlv_len);
			break;
		case SS_EXP_TAG_ERROR_ACTION:
			/* Tables 5.6 to 5.8: empty (no action), reference or proactive command */
			SS_LOGP(SREMOTECMD, LDEBUG, "expanded: error action (%zu bytes) noted, not issued\n", tlv_len);
			break;
		case SS_EXP_TAG_SCRIPT_CHAINING:
			if (!first) {
				/* only valid as the first command TLV (5.2.1.4) */
				SET_TAIL(SS_EXP_TAG_BAD_FORMAT, SS_EXP_BAD_FORMAT_UNKNOWN_TAG);
				goto stop;
			}
			if (tlv_len != 1) {
				SET_TAIL(SS_EXP_TAG_BAD_FORMAT, SS_EXP_BAD_FORMAT_WRONG_LENGTH);
				goto stop;
			}
			if (!chain) {
				SET_TAIL(SS_EXP_TAG_SCRIPT_CHAINING_RSP, SS_EXP_CHAINING_NOT_SUPPORTED);
				goto stop;
			}
			switch (val[0]) {
			case 0x01:
				chain->active = true;
				break;

			case 0x02:
			case 0x03:
				if (!chain->active) {
					SET_TAIL(SS_EXP_TAG_SCRIPT_CHAINING_RSP, SS_EXP_CHAINING_NO_PREVIOUS);
					goto stop;
				}
				chain_end_after = val[0] == 0x03;
				break;
			default:
				/* includes '11': a chain kept across a card reset is not implemented */
				SET_TAIL(SS_EXP_TAG_SCRIPT_CHAINING_RSP, SS_EXP_CHAINING_UNABLE);
				goto stop;
			}
			break;
		default:
			SET_TAIL(SS_EXP_TAG_BAD_FORMAT, SS_EXP_BAD_FORMAT_UNKNOWN_TAG);
			goto stop;
		}

		/* A script that does not start with a chaining TLV ends an open chain */
		if (first && tag != SS_EXP_TAG_SCRIPT_CHAINING && chain)
			chain->active = false;
		first = false;
		p = val + tlv_len;
	}

stop:
	/* An indefinite template without its end-of-contents is a bad format "encountered
	 * while processing the command script" (TS 102 226 5.2.2): the commands before it
	 * were processed in order (also when one of them stopped the script with an error
	 * status), then the Bad format TLV '03' (length not found) is reported, counted as
	 * one more processed TLV. */
	if (r.indefinite && tail_len == 0 && !eoc && !eoc_last) {
		r.executed++;
		SET_TAIL(SS_EXP_TAG_BAD_FORMAT, SS_EXP_BAD_FORMAT_LENGTH_NOT_FOUND);
	}
	if (chain && chain_end_after && !r.aborted)
		chain->active = false;
	if (chain && tail_len && tail[0] == SS_EXP_TAG_SCRIPT_CHAINING_RSP)
		chain->active = false;

build:
	if (early) {
		/* nothing after the early response is reported (5.2.1.2) */
		r.executed = early_executed;
		n_ent = early_n_ent;
		tail_len = 0;
	}
	o = 0;
	if (r.indefinite) {
		size_t need = 2 + tail_len + 2;
		for (i = 0; i < n_ent; i++)
			need += ent[i].len;
		if (need > out_max) {
			rc = -ENOSPC;
			goto leave;
		}
		out[o++] = SS_EXP_TAG_RSP_INDEF;
		out[o++] = 0x80;
		for (i = 0; i < n_ent; i++) {
			memcpy(&out[o], &rbuf[ent[i].off], ent[i].len);
			o += ent[i].len;
		}
		memcpy(&out[o], tail, tail_len);
		o += tail_len;
		out[o++] = 0x00;
		out[o++] = 0x00;
	} else {
		uint8_t cnt[6];
		size_t cnt_len = put_integer(cnt, r.executed);
		size_t body = 2 + cnt_len + tail_len;
		/* the last executed C-APDU's R-APDU is included even for case 1/3, unless a
		 * bad-format/chaining TLV takes the last position */
		size_t last_extra = (n_ent && !tail_len) ? n_ent - 1 : (size_t)-1;

		for (i = 0; i < n_ent; i++)
			if (ent[i].le || i == last_extra)
				body += ent[i].len;
		if (1 + len_of_len(body) + body > out_max) {
			rc = -ENOSPC;
			goto leave;
		}
		out[o++] = SS_EXP_TAG_RSP_DEF;
		o += ss_expanded_put_len(&out[o], out_max - o, body);
		out[o++] = SS_EXP_TAG_NUM_EXECUTED;
		out[o++] = cnt_len;
		memcpy(&out[o], cnt, cnt_len);
		o += cnt_len;
		for (i = 0; i < n_ent; i++) {
			if (ent[i].le || i == last_extra) {
				memcpy(&out[o], &rbuf[ent[i].off], ent[i].len);
				o += ent[i].len;
			}
		}
		memcpy(&out[o], tail, tail_len);
		o += tail_len;
	}
	*out_len = o;

leave:
	if (rbuf) {
		ss_memzero(rbuf, out_max);
		SS_FREE(rbuf);
	}
	if (ent)
		SS_FREE(ent);
	ss_memzero(rapdu, sizeof(rapdu));
	if (res)
		*res = r;
	return rc;
}
