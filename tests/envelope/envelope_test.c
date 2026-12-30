/*
 * Copyright (c) 2024 Onomondo ApS. All rights reserved.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <onomondo/softsim/softsim.h>
#include <onomondo/softsim/utils.h>
extern uint32_t ss_log_mask;

/* The shipped TAR record mandates ciphering (MSL 0x06), which rejects an
 * unciphered command packet before the header is parsed. Relax it so the
 * cleartext header path becomes reachable. Patches the build-dir copy only. */
static void relax_tar_msl(void)
{
	FILE *f = fopen("files/3f00/a004", "r+");
	size_t written;
	int rc;

	assert(f);
	/* Records are stored as ASCII hex; MSL is byte 3 of struct tar_record.
	 * The seek and the write stay outside the asserts: NDEBUG drops the whole
	 * expression, and the patch has to happen for the test to mean anything. */
	rc = fseek(f, 6, SEEK_SET);
	assert(rc == 0);
	written = fwrite("00", 1, 2, f);
	assert(written == 2);
	fclose(f);
}

static uint16_t transact_hex_apdu(struct ss_context *ctx, const char *hex, uint8_t *resp, size_t resp_bufsize,
				  size_t *out_resp_len)
{
	uint8_t cmd[300];
	size_t cmd_len = ss_binary_from_hexstr(cmd, sizeof(cmd), hex);
	size_t resp_len = ss_application_apdu_transact(ctx, resp, resp_bufsize, cmd, &cmd_len);
	if (out_resp_len)
		*out_resp_len = resp_len;
	if (resp_len >= 2)
		return (uint16_t)((resp[resp_len - 2] << 8) | resp[resp_len - 1]);
	return 0;
}

/* TERMINAL PROFILE (enable proactive SIM), then a valid single-part OTA
 * command packet through ENVELOPE, FETCH of the resulting proactive SEND
 * SHORT MESSAGE, and TERMINAL RESPONSE acknowledging it.
 * ss_application_apdu_transact handles the internal SW=61xx / GET RESPONSE
 * loop; the proactive pending indicator SW=913F is returned after the loop,
 * together with the OTA response. */
static void command_packet_test(void)
{
	struct ss_context *ctx;
	uint8_t resp[300];
	size_t resp_len;
	uint16_t sw;
	char *dump;

	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	sw = transact_hex_apdu(ctx, "8010000014ffffffffffffffffffffffffffffffffffffffff", resp, sizeof(resp),
			       &resp_len);
	printf("TERMINAL PROFILE: %04x\n", sw);
	assert(sw == 0x9000);

	sw = transact_hex_apdu(ctx,
			       "80c200005b"
			       "d15982028381860510426587f98b4c60039121437ff662408011"
			       "9342803d02700000381516393232b00011d5cbcbd7ad00edcae5"
			       "fb251618e04ed8502924dbad65b15be802a9d9e28267110d433c"
			       "06103268db6a2a9d618fe8ab74",
			       resp, sizeof(resp), &resp_len);
	dump = ss_hexdump(resp, resp_len >= 2 ? resp_len - 2 : 0);
	printf("ENVELOPE: %s %04x\n", dump, sw);
	assert(sw == 0x913f);

	/* FETCH — retrieve the proactive SEND SHORT MESSAGE command (63 bytes) */
	sw = transact_hex_apdu(ctx, "801200003f", resp, sizeof(resp), &resp_len);
	dump = ss_hexdump(resp, resp_len >= 2 ? resp_len - 2 : 0);
	printf("FETCH: %s %04x\n", dump, sw);
	assert(sw == 0x9000);

	/* TERMINAL RESPONSE — acknowledge successful SEND SHORT MESSAGE */
	sw = transact_hex_apdu(ctx, "801400000c810301130082028281830100", resp, sizeof(resp), &resp_len);
	printf("TERMINAL RESPONSE: %04x\n", sw);
	assert(sw == 0x9000);

	ss_free_ctx(ctx);
}

/* SPI2 PoR modes (TS 102 225 5.1.1): the command packets of command_packet_test()
 * with SELECT MF (3F00), SELECT of a missing file (FFFF) or VERIFY ADM1 without
 * data (which asks for the retry counter, 63Cx), counters 2 to 6.
 *   SPI2 38: no PoR, so no response data and no SMS
 *   SPI2 3A: PoR only on error, none after SELECT MF, one after the failed SELECT
 *            (its additional data: 1 command executed, SW 6A82) and one after the
 *            warning 63Cx
 *   SPI2 3B: reserved, refused on the header with 6200 */
static void por_mode_test(void)
{
	struct ss_context *ctx;
	uint8_t resp[300];
	size_t resp_len;
	uint16_t sw;
	char *dump;

	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	sw = transact_hex_apdu(ctx, "8010000014ffffffffffffffffffffffffffffffffffffffff", resp, sizeof(resp),
			       &resp_len);
	assert(sw == 0x9000);

	sw = transact_hex_apdu(ctx,
			       "80c200004bd14982028381860510426587f98b3c60039121437ff6624080119342802d0270000028"
			       "1516383232b0001115700425a5be6cd5c5fcfb1fb56b6c2cf5c2069b6cb3db565437c5a435b6bd6c",
			       resp, sizeof(resp), &resp_len);
	printf("ENVELOPE no PoR: %zu %04x\n", resp_len, sw);
	assert(sw == 0x9000 && resp_len == 2);

	sw = transact_hex_apdu(ctx,
			       "80c200004bd14982028381860510426587f98b3c60039121437ff6624080119342802d0270000028"
			       "15163a3232b000116f40dce15548e1c7400d8060198082eba8e1e36078795964abf899a33cc26b39",
			       resp, sizeof(resp), &resp_len);
	printf("ENVELOPE PoR on error, no error: %zu %04x\n", resp_len, sw);
	assert(sw == 0x9000 && resp_len == 2);

	sw = transact_hex_apdu(ctx,
			       "80c200004bd14982028381860510426587f98b3c60039121437ff6624080119342802d0270000028"
			       "15163a3232b0001186464f5ba6f70b4019e7a815df6865aa2818a1b4364d5f9b1aa39bdd241f1114",
			       resp, sizeof(resp), &resp_len);
	dump = ss_hexdump(resp, resp_len >= 2 ? resp_len - 2 : 0);
	printf("ENVELOPE PoR on error, error: %s %04x\n", dump, sw);
	assert(sw == 0x913f);

	/* FETCH: the PoR in a SEND SHORT MESSAGE, then its TERMINAL RESPONSE */
	sw = transact_hex_apdu(ctx, "801200003f", resp, sizeof(resp), &resp_len);
	dump = ss_hexdump(resp, resp_len >= 2 ? resp_len - 2 : 0);
	printf("FETCH: %s %04x\n", dump, sw);
	assert(sw == 0x9000);
	sw = transact_hex_apdu(ctx, "801400000c810301130082028281830100", resp, sizeof(resp), &resp_len);
	assert(sw == 0x9000);

	sw = transact_hex_apdu(ctx,
			       "80c200004bd14982028381860510426587f98b3c60039121437ff6624080119342802d0270000028"
			       "15163a3232b0001188581ebc9f35eca863b724d464bbff57be87e42ae26462114751d33c778f83e3",
			       resp, sizeof(resp), &resp_len);
	dump = ss_hexdump(resp, resp_len >= 2 ? resp_len - 2 : 0);
	printf("ENVELOPE PoR on error, warning: %s %04x\n", dump, sw);
	assert(sw == 0x913f);

	sw = transact_hex_apdu(ctx, "801200003f", resp, sizeof(resp), &resp_len);
	dump = ss_hexdump(resp, resp_len >= 2 ? resp_len - 2 : 0);
	printf("FETCH: %s %04x\n", dump, sw);
	assert(sw == 0x9000);
	sw = transact_hex_apdu(ctx, "801400000c810301130082028281830100", resp, sizeof(resp), &resp_len);
	assert(sw == 0x9000);

	sw = transact_hex_apdu(ctx,
			       "80c200004bd14982028381860510426587f98b3c60039121437ff6624080119342802d0270000028"
			       "15163b3232b0001133fecb7efde5518146bda4d44c1c622756dd2135cb724b1e66fa356b779c7ec4",
			       resp, sizeof(resp), &resp_len);
	printf("ENVELOPE PoR mode reserved: %04x\n", sw);
	assert(sw == 0x6200);

	ss_free_ctx(ctx);
}

/* Valid command packets with 3DES as the cipher (KIc 35) or as the checksum
 * (KID 35), AES for the other: refused on the header with 6200. */
static void triple_des_refused_test(void)
{
	struct ss_context *ctx;
	uint8_t resp[300];
	uint16_t sw;

	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	sw = transact_hex_apdu(ctx,
			       "80c2000053"
			       "d15182028381860510426587f98b4460039121437ff662408011"
			       "9342803502700000301516393532b0001126de7ae87a053a18d7"
			       "e9cbf59a8dbb58f58fa729f620acd843936b6fd7dc80a2a07448"
			       "7d5b9df7e1",
			       resp, sizeof(resp), NULL);
	printf("ENVELOPE 3DES KIc: %04x\n", sw);
	assert(sw == 0x6200);

	sw = transact_hex_apdu(ctx,
			       "80c200005b"
			       "d15982028381860510426587f98b4c60039121437ff662408011"
			       "9342803d02700000381516393235b000114b4bf2c97820de9af0"
			       "b2e728f831db76aadbee8cdd724612edf4138bfca914d3a81985"
			       "af68a9c22e4f33d541c6bbe5f2",
			       resp, sizeof(resp), NULL);
	printf("ENVELOPE 3DES KID: %04x\n", sw);
	assert(sw == 0x6200);

	ss_free_ctx(ctx);
}

/* Unciphered command packet whose encrypted part is a single byte. The
 * CNTR/PCNTR header is 6 bytes, so it must be rejected on length before
 * anything reads it -- first under the shipped strict MSL, then again after
 * relax_tar_msl() makes the cleartext header path reachable. */
static void short_header_msl_test(void)
{
	struct ss_context *ctx;
	uint8_t resp[300];
	size_t resp_len;
	uint16_t sw;
	const char *short_hdr = "80c200002c"
				"d12a"
				"82028381"
				"860510426587f9"
				"8b1d"
				"60039121437ff6"
				"62408011934280"
				"0e"
				"027000"
				"00090d00010000b00011aa";

	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	sw = transact_hex_apdu(ctx, short_hdr, resp, sizeof(resp), &resp_len);
	printf("ENVELOPE short header, strict MSL: %04x\n", sw);
	assert(sw == 0x6200);

	relax_tar_msl();
	sw = transact_hex_apdu(ctx, short_hdr, resp, sizeof(resp), &resp_len);
	printf("ENVELOPE short header, permissive MSL: %04x\n", sw);
	assert(sw == 0x6700);

	ss_free_ctx(ctx);
}

/* SMS-PP DOWNLOAD whose CAT template is nothing but 0xff padding. That
 * decodes to a valid but empty COMPREHENSION-TLV list, which is the case
 * ss_ctlv_free() used to return from without freeing the list head. The
 * status word is incidental; the point is that the sanitizer sees no leak. */
static void padding_only_template_test(void)
{
	struct ss_context *ctx;
	uint8_t resp[300];
	size_t resp_len;
	uint16_t sw;

	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	sw = transact_hex_apdu(ctx, "80c2000005d103ffffff", resp, sizeof(resp), &resp_len);
	printf("ENVELOPE padding-only template: %04x\n", sw);
	assert(sw == 0x6a80);

	ss_free_ctx(ctx);
}

/* Same defect in ss_tlv8_free(): an SMS-DELIVER with TP-UDHI set and a
 * zero-length user data header decodes to a valid but empty TLV8 list. The
 * 6f00 is the dispatcher's mapping for the unknown IEIa=00 that follows; the
 * point is again that the sanitizer sees no leak. */
static void empty_user_data_header_test(void)
{
	struct ss_context *ctx;
	uint8_t resp[300];
	size_t resp_len;
	uint16_t sw;

	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	sw = transact_hex_apdu(ctx,
			       "80c2000018" /* ENVELOPE, Lc=24 */
			       "d116" /* SMS-PP download CAT template */
			       "82028381" /* device identities: network -> UICC */
			       "8b10" /* SMS-TPDU IE, 16 bytes */
			       "60" /* SMS-DELIVER, TP-UDHI set */
			       "03912143" /* TP-OA */
			       "7ff6" /* TP-PID, TP-DCS */
			       "62408011934280" /* TP-SCTS */
			       "01" /* TP-UDL = 1 */
			       "00", /* TP-UD: UDHL = 0 */
			       resp, sizeof(resp), &resp_len);
	printf("ENVELOPE empty user data header: %04x\n", sw);
	assert(sw == 0x6f00);

	ss_free_ctx(ctx);
}

/* Part 1 of a concatenated SM without the CPI IE must be rejected
 * immediately, without buffering anything -- TS 23.048 puts the CPI IE only
 * on part 1 of a concatenation; uicc_sms_rx used to check whichever part
 * happened to complete reassembly instead. Doesn't need relax_tar_msl():
 * rejection happens before the message is ever reassembled, let alone
 * reaches crypto validation. */
static void concat_sm_missing_cpi_test(void)
{
	struct ss_context *ctx;
	uint8_t resp[300];
	size_t resp_len;
	uint16_t sw;

	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	sw = transact_hex_apdu(ctx,
			       "80c2000029" /* ENVELOPE, Lc=41 */
			       "d127" /* SMS-PP download CAT template */
			       "82028381" /* device identities: network -> UICC */
			       "860510426587f9" /* address */
			       "8b1a" /* SMS-TPDU IE, 26 bytes */
			       "60" /* SMS-DELIVER, TP-UDHI set */
			       "03912143" /* TP-OA */
			       "7ff6" /* TP-PID, TP-DCS */
			       "62408011934280" /* TP-SCTS */
			       "0b" /* TP-UDL = 11 */
			       "05" /* TP-UD: UDHL = 5 */
			       "0003"
			       "0602"
			       "01" /* concat SM IE: ref=06, parts=2, part=1 -- no CPI IE */
			       "00090d0001", /* part 1 payload (5 of 11 bytes) */
			       resp, sizeof(resp), &resp_len);
	printf("ENVELOPE concatenated SM, part 1 without CPI: %04x\n", sw);
	assert(sw == 0x6a80);

	ss_free_ctx(ctx);
}

/* Part 1 with CPI, followed by part 2, must reassemble byte-for-byte and
 * reach the same crypto validation as the single-part short header case in
 * short_header_msl_test() (11 bytes, rejected on length before any
 * CNTR/crypto state is touched -- split across two SM parts here, so
 * resending it doesn't collide with anti-replay state). Relaxes the TAR MSL
 * itself (idempotent) so the completing part reaches the same
 * permissive-MSL validation (0x6700), independent of whether
 * short_header_msl_test() already ran. */
static void concat_sm_reassembly_test(void)
{
	struct ss_context *ctx;
	uint8_t resp[300];
	size_t resp_len;
	uint16_t sw;

	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	relax_tar_msl();

	sw = transact_hex_apdu(ctx,
			       "80c200002b" /* ENVELOPE, Lc=43 */
			       "d129" /* SMS-PP download CAT template */
			       "82028381"
			       "860510426587f9"
			       "8b1c" /* SMS-TPDU IE, 28 bytes */
			       "60"
			       "03912143"
			       "7ff6"
			       "62408011934280"
			       "0d" /* TP-UDL = 13 */
			       "07" /* TP-UD: UDHL = 7 */
			       "7000" /* CPI IE, part 1 only */
			       "0003"
			       "0502"
			       "01" /* concat SM IE: ref=05, parts=2, part=1 */
			       "00090d0001", /* part 1 payload */
			       resp, sizeof(resp), &resp_len);
	printf("ENVELOPE concatenated SM, part 1 with CPI: %04x\n", sw);
	assert(sw == 0x9000);

	sw = transact_hex_apdu(ctx,
			       "80c200002a" /* ENVELOPE, Lc=42 */
			       "d128"
			       "82028381"
			       "860510426587f9"
			       "8b1b" /* SMS-TPDU IE, 27 bytes */
			       "60"
			       "03912143"
			       "7ff6"
			       "62408011934280"
			       "0c" /* TP-UDL = 12 */
			       "05" /* TP-UD: UDHL = 5 */
			       "0003"
			       "0502"
			       "02" /* concat SM IE: ref=05, parts=2, part=2 */
			       "0000b00011aa", /* part 2 payload, completes the message */
			       resp, sizeof(resp), &resp_len);
	printf("ENVELOPE concatenated SM, part 2 completes: %04x\n", sw);
	assert(sw == 0x6700);

	ss_free_ctx(ctx);
}

/* Same reassembly as concat_sm_reassembly_test(), but with part 1's UDH
 * elements in the order TS 23.048 section 6.3's own Table 7 example uses:
 * concatenation IE first, then CPI -- the reverse of the order used above.
 * TS 23.048 section 6.3 is explicit that "the ordering of the various
 * elements of the UDH is not important", so this must be accepted exactly
 * like the CPI-first case; uicc_sms_rx used to check only ud_hdr[0] for the
 * CPI tag, which rejected this ordering with 0x6a80. */
static void concat_sm_table7_ie_order_test(void)
{
	struct ss_context *ctx;
	uint8_t resp[300];
	size_t resp_len;
	uint16_t sw;

	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);
	ss_log_mask = 0;

	relax_tar_msl();

	sw = transact_hex_apdu(ctx,
			       "80c200002b" /* ENVELOPE, Lc=43 */
			       "d129" /* SMS-PP download CAT template */
			       "82028381"
			       "860510426587f9"
			       "8b1c" /* SMS-TPDU IE, 28 bytes */
			       "60"
			       "03912143"
			       "7ff6"
			       "62408011934280"
			       "0d" /* TP-UDL = 13 */
			       "07" /* TP-UD: UDHL = 7 */
			       "0003"
			       "0a02"
			       "01" /* concat SM IE: ref=0a, parts=2, part=1 -- Table 7 order: before CPI */
			       "7000" /* CPI IE, part 1 only -- after the concat IE this time */
			       "00090d0001", /* part 1 payload */
			       resp, sizeof(resp), &resp_len);
	printf("ENVELOPE concatenated SM, part 1 with CPI after concat IE (Table 7 order): %04x\n", sw);
	assert(sw == 0x9000);

	sw = transact_hex_apdu(ctx,
			       "80c200002a" /* ENVELOPE, Lc=42 */
			       "d128"
			       "82028381"
			       "860510426587f9"
			       "8b1b" /* SMS-TPDU IE, 27 bytes */
			       "60"
			       "03912143"
			       "7ff6"
			       "62408011934280"
			       "0c" /* TP-UDL = 12 */
			       "05" /* TP-UD: UDHL = 5 */
			       "0003"
			       "0a02"
			       "02" /* concat SM IE: ref=0a, parts=2, part=2 */
			       "0000b00011aa", /* part 2 payload, completes the message */
			       resp, sizeof(resp), &resp_len);
	printf("ENVELOPE concatenated SM, part 2 completes: %04x\n", sw);
	assert(sw == 0x6700);

	ss_free_ctx(ctx);
}

int main(void)
{
	command_packet_test();
	por_mode_test();
	triple_des_refused_test();
	short_header_msl_test();
	padding_only_template_test();
	empty_user_data_header_test();
	concat_sm_missing_cpi_test();
	concat_sm_reassembly_test();
	concat_sm_table7_ie_order_test();

	return 0;
}
