/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * ISD PUT KEY / GET DATA (GP CS 11.8, Amendment B 3.8 / Table 3-11, TS 102 226
 * 8.2.1.5) against the test vectors: a new SCP81 key set (KVN 41) protected by
 * the SCP80 DEK (KID 3) or by the SCP81 key set's DEK (KVN 40 KID 2). Runs on a
 * copy of files/ with a fresh key store (A006) per vector.
 */

#define _GNU_SOURCE /* memmem */
#include <errno.h>
#include "src/softsim/uicc/uicc_gp.h"
#include "src/softsim/uicc/uicc_expanded.h"
#include "vec_util.h"
#include "scp81_vectors.h"

#define N(a) (sizeof(a) / sizeof((a)[0]))

static void write_text(const char *path, const char *s)
{
	FILE *f = fopen(path, "w");
	assert(f);
	fputs(s, f);
	fclose(f);
}

/* key store: 8 free records of 36 bytes (linear fixed, as ota/scp81/gen_card.py makes it) */
static void reset_keystore(void)
{
	char buf[36 * 8 * 2 + 1];
	memset(buf, 'f', sizeof(buf) - 1);
	buf[sizeof(buf) - 1] = 0;
	write_text("files/3f00/a006.def", "6219820542210024088302a0068a01058b032f0606800201208800");
	write_text("files/3f00/a006", buf);
}

static size_t run(struct ss_gp_isd *isd, const char *hex, uint8_t *rapdu)
{
	uint8_t capdu[300];
	size_t n = h2b(hex, capdu, sizeof(capdu));
	return ss_gp_isd_apdu(isd, capdu, n, rapdu, SS_EXP_RAPDU_MAX);
}

int main(void)
{
	uint8_t rapdu[SS_EXP_RAPDU_MAX], exp[64], tmp[64];
	size_t i, n, e;
	struct ss_gp_key k;

	for (i = 0; i < N(v_putkeys); i++) {
		const struct v_putkey *v = &v_putkeys[i];
		struct ss_gp_isd isd = { .have_dek = true };

		reset_keystore();
		isd.dek.type = SS_GP_KEY_TYPE_AES;
		isd.dek.len = h2b(v->enc_key, isd.dek.val, sizeof(isd.dek.val));

		n = run(&isd, v->apdu, rapdu);
		/* KVN, KCV of each key, SW */
		e = 0;
		exp[e++] = v->kvn;
		e += h2b(v->kcv_psk, exp + e, sizeof(exp) - e);
		e += h2b(v->kcv_dek, exp + e, sizeof(exp) - e);
		exp[e++] = 0x90;
		exp[e++] = 0x00;
		expect_bytes(v->name, rapdu, n, exp, e);

		assert(ss_gp_key_load(v->kvn, 0x01, &k) == 0 && k.type == SS_GP_KEY_TYPE_PSK_TLS);
		e = h2b(v->psk, tmp, sizeof(tmp));
		expect_bytes("stored psk", k.val, k.len, tmp, e);
		assert(ss_gp_key_load(v->kvn, 0x02, &k) == 0 && k.type == SS_GP_KEY_TYPE_AES);
		e = h2b(v->dek, tmp, sizeof(tmp));
		expect_bytes("stored dek", k.val, k.len, tmp, e);

		/* GET DATA key information template: both keys of the new key set */
		n = run(&isd, "80CA00E000", rapdu);
		assert(n > 2 && rapdu[0] == 0xe0 && rapdu[n - 2] == 0x90 && rapdu[n - 1] == 0x00);
		assert(memmem(rapdu, n, (uint8_t[]){ 0xc0, 0x04, 0x01, v->kvn, 0x85, 0x10 }, 6));
		assert(memmem(rapdu, n, (uint8_t[]){ 0xc0, 0x04, 0x02, v->kvn, 0x88, 0x10 }, 6));

		/* adding the same KVN again (P1 = 00) is refused, the store is unchanged */
		n = run(&isd, v->apdu, rapdu);
		assert(n == 2 && rapdu[0] != 0x90);
		printf("putkey %s: ok\n", v->name);
	}

	/* wrong DEK: KCV mismatch, nothing stored */
	{
		struct ss_gp_isd isd = { .have_dek = true };
		reset_keystore();
		isd.dek.type = SS_GP_KEY_TYPE_AES;
		isd.dek.len = 16;
		memset(isd.dek.val, 0x11, 16);
		n = run(&isd, v_putkeys[0].apdu, rapdu);
		assert(n == 2 && rapdu[0] == 0x6a && rapdu[1] == 0x80);
		assert(ss_gp_key_load(v_putkeys[0].kvn, 0x01, &k) == -ENOENT);
		printf("putkey wrong_dek: ok\n");
	}
	/* no DEK: conditions of use not satisfied */
	{
		struct ss_gp_isd isd = { .have_dek = false };
		reset_keystore();
		n = run(&isd, v_putkeys[0].apdu, rapdu);
		assert(n == 2 && rapdu[0] == 0x69 && rapdu[1] == 0x85);
		printf("putkey no_dek: ok\n");
	}
	/* GET STATUS of the ISD: the GP-content scripts of the test vectors,
	 * then the formats and error cases (GP CS 2.3.1 11.4) */
	for (i = 0; i < N(v_isd_scripts); i++) {
		struct ss_gp_isd isd = { .have_dek = false };
		uint8_t script[64], out[SS_EXP_RAPDU_MAX + 16], want[64];
		size_t sl = h2b(v_isd_scripts[i].script, script, sizeof(script)), ol, wl;
		struct ss_exp_result res;
		assert(ss_expanded_run(script, sl, NULL, ss_gp_isd_apdu, &isd, out, sizeof(out), &ol, &res) == 0);
		wl = h2b(v_isd_scripts[i].expected, want, sizeof(want));
		expect_bytes(v_isd_scripts[i].name, out, ol, want, wl);
		printf("get_status %s: ok\n", v_isd_scripts[i].name);
	}
	{
		static const struct {
			const char *name, *capdu, *rapdu;
		} gs[] = {
			{ "legacy_all", "80F28000024F0000", "08A0000001510000000F9E9000" },
			{ "tagged_all", "80F28002024F0000", "E3134F08A0000001510000009F70010FC5039E00009000" },
			{ "aid_exact", "80F280000A4F08A00000015100000000", "08A0000001510000000F9E9000" },
			{ "aid_prefix", "80F28002074F05A00000015100",
			  "E3134F08A0000001510000009F70010FC5039E00009000" },
			{ "aid_no_match", "80F28000094F07A000000087100200", "6A88" },
			{ "apps_p1_40", "80F24000024F0000", "6A86" },
			{ "next_p2_01", "80F28001024F0000", "6A86" },
			{ "no_criteria", "80F2800000", "6A80" },
			{ "other_criteria", "80F28000049F70010F00", "6A80" },
		};
		struct ss_gp_isd isd = { .have_dek = false };
		for (i = 0; i < N(gs); i++) {
			n = run(&isd, gs[i].capdu, rapdu);
			e = h2b(gs[i].rapdu, exp, sizeof(exp));
			expect_bytes(gs[i].name, rapdu, n, exp, e);
		}
		printf("get_status formats and errors: ok\n");
	}
	/* every truncation of the PUT KEY data is refused, except the cut right after
	 * the first key (KVN + PSK key field, 1 + 23 bytes), which is a valid one-key PUT KEY */
	{
		struct ss_gp_isd isd = { .have_dek = true };
		uint8_t capdu[300];
		size_t len = h2b(v_putkeys[0].apdu, capdu, sizeof(capdu)), cut;
		isd.dek.type = SS_GP_KEY_TYPE_AES;
		isd.dek.len = h2b(v_putkeys[0].enc_key, isd.dek.val, sizeof(isd.dek.val));
		for (cut = 6; cut < len - 1; cut++) {
			uint8_t *c = malloc(cut + 1);
			reset_keystore();
			memcpy(c, capdu, cut);
			c[4] = cut - 5; /* Lc of the shortened data, no Le */
			n = ss_gp_isd_apdu(&isd, c, cut, rapdu, sizeof(rapdu));
			if (cut == 5 + 1 + 23)
				assert(n == 2 && rapdu[0] == 0x90);
			else
				assert(n == 2 && rapdu[0] != 0x90);
			free(c);
		}
		printf("putkey truncations: ok\n");
	}
	/* replacing one key of a set (P1 = KVN, only the PSK) keeps the set's other
	 * key (TS 102 226 8.2.1.5.0); a new KVN in the data moves the whole set */
	{
		struct ss_gp_isd isd = { .have_dek = true };
		const struct v_putkey *v = &v_putkeys[0];
		uint8_t capdu[300];
		size_t len = h2b(v->apdu, capdu, sizeof(capdu));
		isd.dek.type = SS_GP_KEY_TYPE_AES;
		isd.dek.len = h2b(v->enc_key, isd.dek.val, sizeof(isd.dek.val));
		reset_keystore();
		n = ss_gp_isd_apdu(&isd, capdu, len, rapdu, sizeof(rapdu));
		assert(n > 2 && rapdu[n - 2] == 0x90);
		capdu[2] = v->kvn; /* replace */
		capdu[4] = 1 + 23; /* KVN + the PSK only */
		n = ss_gp_isd_apdu(&isd, capdu, 5 + 1 + 23, rapdu, sizeof(rapdu));
		assert(n == 2 && rapdu[0] == 0x90);
		assert(ss_gp_key_load(v->kvn, 0x01, &k) == 0 && k.type == SS_GP_KEY_TYPE_PSK_TLS);
		assert(ss_gp_key_load(v->kvn, 0x02, &k) == 0 && k.type == SS_GP_KEY_TYPE_AES);
		n = run(&isd, "80CA00E000", rapdu);
		/* exactly two keys: 'E0' len { 'C0' 04 ... } x 2, SW */
		assert(n == 2 + 2 * 6 + 2 && rapdu[1] == 12);
		printf("putkey replace_one_key_keeps_set: ok\n");
		capdu[5] = v->kvn + 1; /* new KVN */
		n = ss_gp_isd_apdu(&isd, capdu, 5 + 1 + 23, rapdu, sizeof(rapdu));
		assert(n == 2 && rapdu[0] == 0x90);
		assert(ss_gp_key_load(v->kvn, 0x01, &k) == -ENOENT && ss_gp_key_load(v->kvn, 0x02, &k) == -ENOENT);
		assert(ss_gp_key_load(v->kvn + 1, 0x01, &k) == 0 && ss_gp_key_load(v->kvn + 1, 0x02, &k) == 0);
		printf("putkey replace_set_new_kvn_moves_set: ok\n");
		/* moving a set onto a KVN that exists would duplicate keys: refused */
		len = h2b(v->apdu, capdu, sizeof(capdu)); /* the set again under KVN (P1 = 00) */
		n = ss_gp_isd_apdu(&isd, capdu, len, rapdu, sizeof(rapdu));
		assert(n > 2 && rapdu[n - 2] == 0x90);
		capdu[2] = v->kvn; /* replace KVN with KVN + 1, which exists */
		capdu[5] = v->kvn + 1;
		n = ss_gp_isd_apdu(&isd, capdu, len, rapdu, sizeof(rapdu));
		assert(n == 2 && rapdu[0] == 0x6a && rapdu[1] == 0x80);
		assert(ss_gp_key_load(v->kvn, 0x02, &k) == 0 && ss_gp_key_load(v->kvn + 1, 0x02, &k) == 0);
		printf("putkey move_onto_existing_kvn_refused: ok\n");
	}
	/* a PSK shorter than 128 bits is refused (SGP.02 2.4.4.1) */
	{
		struct ss_gp_isd isd = { .have_dek = true };
		isd.dek.type = SS_GP_KEY_TYPE_AES;
		isd.dek.len = 16;
		memset(isd.dek.val, 0x22, 16);
		reset_keystore();
		n = run(&isd,
			"80D8000118"
			"41"
			"85"
			"11"
			"0F"
			"00000000000000000000000000000000"
			"03"
			"000000",
			rapdu);
		assert(n == 2 && rapdu[0] == 0x6a && rapdu[1] == 0x80);
		assert(ss_gp_key_load(0x41, 0x01, &k) == -ENOENT);
		printf("putkey short_psk_refused: ok\n");
	}

	/* SD administration parameters (A007) with an opaque 128-byte PSK identity:
	 * '4F' 08 ISD AID '85' 81 L { '85' 81 L { 80 id 02 40 01 } } in a 512-byte record */
	{
		static const uint8_t isd[] = SS_GP_ISD_AID_DEFAULT;
		char rec[512 * 2 * 2 + 1], *w = rec;
		uint8_t r[512], sdp[512];
		size_t o = 0, j;
		memset(r, 0xff, sizeof(r));
		r[o++] = 0x4f;
		r[o++] = sizeof(isd);
		memcpy(&r[o], isd, sizeof(isd));
		o += sizeof(isd);
		r[o++] = 0x85;
		r[o++] = 0x81;
		r[o++] = 3 + 1 + 128 + 3;
		r[o++] = 0x85;
		r[o++] = 0x81;
		r[o++] = 1 + 128 + 3;
		r[o++] = 128;
		for (j = 0; j < 128; j++)
			r[o++] = (uint8_t)(255 - j);
		r[o++] = 0x02;
		r[o++] = 0x40;
		r[o++] = 0x01;
		for (j = 0; j < 2 * sizeof(r); j++)
			w += sprintf(w, "%02x", j < sizeof(r) ? r[j] : 0xff);
		write_text("files/3f00/a007.def", "6219820542210200028302a0078a01058b032f0606800204008800");
		write_text("files/3f00/a007", rec);
		n = ss_gp_sd_params(isd, sizeof(isd), sdp, sizeof(sdp));
		expect_bytes("sd params", sdp, n, r + 2 + sizeof(isd) + 3, 3 + 1 + 128 + 3);
		printf("sd_params opaque 128-byte psk id: ok\n");
	}
	return 0;
}
