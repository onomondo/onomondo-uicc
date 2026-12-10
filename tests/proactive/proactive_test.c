/*
 * Copyright (c) 2026 Onomondo ApS. All rights reserved.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <onomondo/softsim/softsim.h>
#include <onomondo/softsim/utils.h>
#include "src/softsim/uicc/context.h"
#include "src/softsim/uicc/proactive.h"
extern uint32_t ss_log_mask;

/* '91 XX' caps a proactive command at 255 bytes (ETSI TS 102 221, 10.2.1.1); a longer one must be refused without
 * taking the slot, or later ones (SEND SHORT MESSAGE, REFRESH) wait for a TERMINAL RESPONSE that never comes. */
static void put(struct ss_context *ctx, size_t len, int expected_rc)
{
	uint8_t data[300];
	int rc;

	memset(data, 0x55, sizeof(data));
	rc = ss_proactive_put(ctx, NULL, data, len);
	printf("put %zu bytes: rc=%d data_len=%u ready=%d\n", len, rc, ctx->proactive.data_len, ss_proactive_rts(ctx));
	assert(rc == expected_rc);
	/* The buffer exists exactly while a command is queued, and holds all of it */
	assert(!ctx->proactive.data == !ctx->proactive.data_len);
	assert(!ctx->proactive.data || ctx->proactive.data->len == ctx->proactive.data_len);
}

int main(void)
{
	static const size_t bodies[] = { 1, 127, 128 };
	struct ss_context *ctx;
	size_t i;

	ss_log_mask = 0;
	ctx = ss_new_ctx();
	ss_reset(ctx);

	/* 253 bytes of body encode to exactly 256 bytes: one too many */
	put(ctx, 253, -EINVAL);
	assert(ss_proactive_rts(ctx));
	put(ctx, 300, -EINVAL);
	assert(ss_proactive_rts(ctx));

	/* Up to 127 bytes of body take a one-byte BER-TLV length, 128 and more '81 XX' */
	for (i = 0; i < SS_ARRAY_SIZE(bodies); i++) {
		const uint8_t *cmd;

		put(ctx, bodies[i], 0);
		cmd = ctx->proactive.data->data;
		if (bodies[i] < 128)
			assert(ctx->proactive.data_len == bodies[i] + 2 && cmd[0] == 0xd0 && cmd[1] == bodies[i]);
		else
			assert(ctx->proactive.data_len == bodies[i] + 3 && cmd[0] == 0xd0 && cmd[1] == 0x81 &&
			       cmd[2] == bodies[i]);
		ss_proactive_reset(ctx);
		assert(!ctx->proactive.data && ss_proactive_rts(ctx));
	}

	/* 252 bytes of body are the largest command that fits */
	put(ctx, 252, 0);
	assert(ctx->proactive.data_len == 255);
	assert(!ss_proactive_rts(ctx));
	put(ctx, 10, -EBUSY);

	ss_free_ctx(ctx);
	return 0;
}
