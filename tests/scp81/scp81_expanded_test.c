/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * Expanded remote APDU format (TS 102 226 5.2) against the test vectors
 * (TS 103 481 test cases and more), definite and indefinite forms. The card is
 * simulated by replaying each step's card trace: the runner must send exactly
 * those C-APDUs, in order, and build the expected response template from the
 * R-APDUs. Script chaining state is kept across the steps of one case.
 */

#include <errno.h>
#include "src/softsim/uicc/uicc_expanded.h"
#include "vec_util.h"
#include "scp81_vectors.h"

#define N(a) (sizeof(a) / sizeof((a)[0]))

struct sim {
	const struct v_apdu *trace;
	size_t i;
};

static size_t sim_apdu(void *priv, const uint8_t *capdu, size_t capdu_len, uint8_t *rapdu, size_t rapdu_max)
{
	struct sim *s = priv;
	uint8_t exp[300];
	size_t n;

	assert(s->trace[s->i].rapdu); /* more C-APDUs than the trace has */
	if (s->trace[s->i].capdu) {
		n = h2b(s->trace[s->i].capdu, exp, sizeof(exp));
		expect_bytes("capdu", capdu, capdu_len, exp, n);
	}
	n = h2b(s->trace[s->i].rapdu, rapdu, SS_EXP_RAPDU_MAX);
	assert(n <= rapdu_max);
	s->i++;
	return n;
}

int main(void)
{
	static uint8_t script[2048], out[2048], exp[2048];
	struct ss_exp_chain chain = { 0 };
	struct ss_exp_result res;
	const char *prev = "";
	size_t i, j, n, out_len, exp_len;
	unsigned int ok = 0, skipped = 0;

	for (i = 0; i < N(v_expanded); i++) {
		const struct v_exp *v = &v_expanded[i];
		struct sim s = { v->trace, 0 };
		bool match = false;

		if (strcmp(prev, v->name) != 0)
			memset(&chain, 0, sizeof(chain));
		prev = v->name;
		if (v->skip) {
			printf("expanded %s/%d: skip (%s)\n", v->name, v->step, v->skip);
			skipped++;
			continue;
		}

		n = h2b(v->script, script, sizeof(script));
		assert(ss_expanded_run(script, n, &chain, sim_apdu, &s, out, sizeof(out), &out_len, &res) == 0);
		assert(v->trace[s.i].rapdu == NULL); /* every traced C-APDU was sent */

		exp_len = h2b(v->expected, exp, sizeof(exp));
		match = out_len == exp_len && memcmp(out, exp, exp_len) == 0;
		for (j = 0; !match && j < N(v->alt) && v->alt[j]; j++) {
			exp_len = h2b(v->alt[j], exp, sizeof(exp));
			match = out_len == exp_len && memcmp(out, exp, exp_len) == 0;
		}
		if (!match) {
			exp_len = h2b(v->expected, exp, sizeof(exp));
			printf("expanded %s/%d:\n", v->name, v->step);
			expect_bytes("response", out, out_len, exp, exp_len);
		}
		printf("expanded %s/%d: ok\n", v->name, v->step);
		ok++;
	}

	/* no chaining support (SMS path): '83 01 02' */
	{
		static const uint8_t sc[] = { 0xaa, 0x0c, 0x83, 0x01, 0x01, 0x22, 0x07,
					      0x00, 0xa4, 0x00, 0x0c, 0x02, 0x3f, 0x00 };
		static const uint8_t er[] = { 0xab, 0x06, 0x80, 0x01, 0x01, 0x83, 0x01, 0x02 };
		struct sim s = { NULL, 0 };
		assert(ss_expanded_run(sc, sizeof(sc), NULL, sim_apdu, &s, out, sizeof(out), &out_len, &res) == 0);
		expect_bytes("no chaining", out, out_len, er, sizeof(er));
		printf("expanded chaining_unsupported: ok\n");
	}

	/* not a command template */
	{
		static const uint8_t bad[] = { 0x22, 0x02, 0x00, 0x00 };
		assert(ss_expanded_run(bad, sizeof(bad), NULL, sim_apdu, NULL, out, sizeof(out), &out_len, &res) ==
		       -EINVAL);
		printf("expanded not_a_template: ok\n");
	}

	/* the response to a body that is no template: definite on SMS, indefinite on HTTPS */
	{
		static const uint8_t def[] = { 0xab, 0x06, 0x80, 0x01, 0x01, 0x90, 0x01, 0x01 };
		static const uint8_t indef[] = { 0xaf, 0x80, 0x90, 0x01, 0x01, 0x00, 0x00 };
		out_len = ss_expanded_not_a_script(out, sizeof(out), false);
		expect_bytes("not a script (definite)", out, out_len, def, sizeof(def));
		out_len = ss_expanded_not_a_script(out, sizeof(out), true);
		expect_bytes("not a script (indefinite)", out, out_len, indef, sizeof(indef));
		assert(ss_expanded_not_a_script(out, 6, true) == 0);
		printf("expanded not_a_script responses: ok\n");
	}

	/* indefinite template without '00 00' whose command fails: the command runs, then the
	 * missing end-of-contents is reported (TS 102 226 5.2.2) */
	{
		static const uint8_t sc[] = { 0xae, 0x80, 0x22, 0x07, 0x00, 0xa4, 0x00, 0x0c, 0x02, 0x3f, 0x00 };
		static const uint8_t er[] = { 0xaf, 0x80, 0x23, 0x02, 0x6e, 0x00, 0x90, 0x01, 0x03, 0x00, 0x00 };
		static const struct v_apdu tr[] = { { .capdu = "00A4000C023F00", .rapdu = "6E00" }, { 0 } };
		struct sim s = { tr, 0 };
		assert(ss_expanded_run(sc, sizeof(sc), NULL, sim_apdu, &s, out, sizeof(out), &out_len, &res) == 0);
		expect_bytes("missing eoc after an error", out, out_len, er, sizeof(er));
		assert(s.i == 1);
		printf("expanded missing_eoc_after_error: ok\n");
	}
	/* the same with a successful command */
	{
		static const uint8_t sc[] = { 0xae, 0x80, 0x22, 0x07, 0x00, 0xa4, 0x00, 0x0c, 0x02, 0x3f, 0x00 };
		static const uint8_t er[] = { 0xaf, 0x80, 0x23, 0x02, 0x90, 0x00, 0x90, 0x01, 0x03, 0x00, 0x00 };
		static const struct v_apdu tr[] = { { .capdu = "00A4000C023F00", .rapdu = "9000" }, { 0 } };
		struct sim s = { tr, 0 };
		assert(ss_expanded_run(sc, sizeof(sc), NULL, sim_apdu, &s, out, sizeof(out), &out_len, &res) == 0);
		expect_bytes("missing eoc", out, out_len, er, sizeof(er));
		printf("expanded missing_eoc: ok\n");
	}
	/* the last TLV ends in '00 00' and there is no end-of-contents: GET STATUS
	 * runs, then the missing end-of-contents is reported */
	{
		static const uint8_t sc[] = { 0xae, 0x80, 0x22, 0x08, 0x80, 0xf2, 0x80, 0x00, 0x02, 0x4f, 0x00, 0x00 };
		static const uint8_t er[] = { 0xaf, 0x80, 0x23, 0x04, 0x01, 0x02, 0x90,
					      0x00, 0x90, 0x01, 0x03, 0x00, 0x00 };
		static const struct v_apdu tr[] = { { .capdu = "80F28000024F0000", .rapdu = "01029000" }, { 0 } };
		struct sim s = { tr, 0 };
		assert(ss_expanded_run(sc, sizeof(sc), NULL, sim_apdu, &s, out, sizeof(out), &out_len, &res) == 0);
		expect_bytes("missing eoc, TLV ends in 00 00", out, out_len, er, sizeof(er));
		printf("expanded missing_eoc_tlv_ends_in_zeros: ok\n");
	}

	printf("expanded: %u ok, %u skipped\n", ok, skipped);
	return 0;
}
