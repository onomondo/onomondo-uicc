/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * Helpers for the SCP81 vector tests.
 */

#pragma once

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static inline size_t h2b(const char *hex, uint8_t *out, size_t max)
{
	size_t n = 0;
	unsigned int v;
	assert(hex);
	while (hex[0] && hex[1]) {
		assert(n < max);
		assert(sscanf(hex, "%2x", &v) == 1);
		out[n++] = (uint8_t)v;
		hex += 2;
	}
	assert(hex[0] == 0);
	return n;
}

static inline void print_hex(const char *label, const uint8_t *b, size_t n)
{
	size_t i;
	printf("%s ", label);
	for (i = 0; i < n; i++)
		printf("%02X", b[i]);
	printf("\n");
}

/* compare, printing both sides before the assert fires */
static inline void expect_bytes(const char *what, const uint8_t *got, size_t got_len, const uint8_t *exp,
				size_t exp_len)
{
	if (got_len != exp_len || memcmp(got, exp, exp_len) != 0) {
		printf("MISMATCH %s\n", what);
		print_hex("  got", got, got_len);
		print_hex("  exp", exp, exp_len);
		fflush(stdout);
	}
	assert(got_len == exp_len && memcmp(got, exp, exp_len) == 0);
}
