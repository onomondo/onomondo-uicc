/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * Expanded remote APDU format (ETSI TS 102 226 clause 5.2, tag values from
 * ETSI TS 101 220 Tables 7.18 to 7.20): command scripting templates 'AA'
 * (definite length) and 'AE 80 .. 00 00' (indefinite length), and the
 * matching response scripting templates 'AB' and 'AF 80 .. 00 00'.
 */

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* TS 101 220 Table 7.18 */
#define SS_EXP_TAG_CMD_DEF 0xAA
#define SS_EXP_TAG_RSP_DEF 0xAB
#define SS_EXP_TAG_CMD_INDEF 0xAE
#define SS_EXP_TAG_RSP_INDEF 0xAF

/* TS 101 220 Table 7.19 (command scripting template), CR bit clear */
#define SS_EXP_TAG_CAPDU 0x22
#define SS_EXP_TAG_IMMEDIATE_ACTION 0x81
#define SS_EXP_TAG_ERROR_ACTION 0x82
#define SS_EXP_TAG_SCRIPT_CHAINING 0x83

/* TS 101 220 Table 7.20 (response scripting template), CR bit clear */
#define SS_EXP_TAG_RAPDU 0x23
#define SS_EXP_TAG_NUM_EXECUTED 0x80
#define SS_EXP_TAG_IMMEDIATE_ACTION_RSP 0x81
#define SS_EXP_TAG_SCRIPT_CHAINING_RSP 0x83
#define SS_EXP_TAG_BAD_FORMAT 0x90

/* TS 102 226 Table 5.12 */
#define SS_EXP_BAD_FORMAT_UNKNOWN_TAG 0x01
#define SS_EXP_BAD_FORMAT_WRONG_LENGTH 0x02
#define SS_EXP_BAD_FORMAT_LENGTH_NOT_FOUND 0x03

/* TS 102 226 Table 5.16 */
#define SS_EXP_CHAINING_NO_PREVIOUS 0x01
#define SS_EXP_CHAINING_NOT_SUPPORTED 0x02
#define SS_EXP_CHAINING_UNABLE 0x03

/* Largest R-APDU one C-APDU can produce here. Le='00' asks for all available
 * data and "the limitation of 256 bytes does not apply" (TS 102 226 5.2.1.1), so
 * an executor may return more than 256 bytes; beyond this it truncates ('62 F1'). */
#define SS_EXP_RAPDU_MAX (1024 + 2)

/*! Execute one C-APDU.
 *  \param[in] priv caller context.
 *  \param[in] capdu value of the C-APDU TLV: CLA INS P1 P2 [Lc Data] [Le] (TS 102 223 8.35).
 *  \param[in] capdu_len length of capdu (>= 4).
 *  \param[out] rapdu response data followed by SW1 SW2.
 *  \param[in] rapdu_max space left in the response for this R-APDU (2..SS_EXP_RAPDU_MAX).
 *                       An executor whose response data does not fit truncates the data and
 *                       returns SW '62 F1' (TS 102 226 5.2.1.1), which ends the script.
 *  \returns length written to rapdu, 2..rapdu_max. */
typedef size_t (*ss_exp_apdu_fn)(void *priv, const uint8_t *capdu, size_t capdu_len, uint8_t *rapdu, size_t rapdu_max);

/*! Script chaining state of one application (TS 102 226 5.2.1.4). */
struct ss_exp_chain {
	/* a chain is open: the next script may say "subsequent script". A chain kept
	 * across a card reset ('11') is refused, so a reset always ends it. */
	bool active;
};

struct ss_exp_result {
	/* number of executed command TLV objects (includes a bad-format TLV) */
	unsigned int executed;
	/* processing stopped early (error SW, bad format, chaining error, full buffer) */
	bool aborted;
	/* the command template used indefinite length coding */
	bool indefinite;
	/* SW of the last executed C-APDU, 0 if none */
	uint16_t last_sw;
};

/*! Detect whether data starts with an expanded command scripting template. */
static inline bool ss_expanded_is_cmd(const uint8_t *data, size_t len)
{
	return len >= 1 && (data[0] == SS_EXP_TAG_CMD_DEF || data[0] == SS_EXP_TAG_CMD_INDEF);
}

/*! Parse a BER length (definite forms '00'-'7F', '81', '82', '83').
 *  \returns number of length bytes consumed, 0 if the length is missing/invalid. */
size_t ss_expanded_ber_len(const uint8_t *p, size_t avail, size_t *len);

/*! \returns true when the script opens with a "subsequent script" chaining TLV
 *  ('83 01 02' or '83 01 03'), i.e. it continues the chain's file and PIN context. */
bool ss_expanded_continues_chain(const uint8_t *script, size_t script_len);

/*! Response to a body that is no command scripting template at all (TS 102 226
 *  5.2.2, Bad format '01'): definite 'AB' { '80' 01 01, '90' 01 01 } or, where the
 *  indefinite form is required (SGP.02 2.4.4.4, HTTPS), 'AF 80' { '90' 01 01 } '00 00'.
 *  \returns bytes written, 0 if out_max is too small. */
size_t ss_expanded_not_a_script(uint8_t *out, size_t out_max, bool indefinite);

/*! Encode a BER/COMPREHENSION length ('00'-'7F', '81 xx', '82 xx xx').
 *  \returns number of bytes written (1..3), 0 if out_max is too small. */
size_t ss_expanded_put_len(uint8_t *out, size_t out_max, size_t len);

/*! Run an expanded command script and build the response scripting template.
 *  \param[in] script command scripting template ('AA ..' or 'AE 80 .. 00 00').
 *  \param[in] script_len length of script.
 *  \param[inout] chain script chaining state of the target application (may be NULL: chaining unsupported).
 *  \param[in] fn C-APDU executor.
 *  \param[in] priv context passed to fn.
 *  \param[out] out response scripting template ('AB ..' or 'AF 80 .. 00 00').
 *  \param[in] out_max size of out.
 *  \param[out] out_len bytes written to out.
 *  \param[out] res summary (may be NULL).
 *  \returns 0 on success (a response was built, possibly reporting a bad format),
 *           -EINVAL if script is not a command scripting template, -ENOSPC if out cannot
 *           hold even an empty response. */
int ss_expanded_run(const uint8_t *script, size_t script_len, struct ss_exp_chain *chain, ss_exp_apdu_fn fn, void *priv,
		    uint8_t *out, size_t out_max, size_t *out_len, struct ss_exp_result *res);

/*! Classify a C-APDU TLV value: true if it carries an Le field (case 2 or 4). */
bool ss_expanded_capdu_has_le(const uint8_t *capdu, size_t capdu_len);
