/*
 * Copyright (c) 2026 Onomondo ApS. All rights reserved.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * Hex text file functions, so that the compact storage runs on files/.
 */

#include <stdio.h>
#include <stdint.h>
#include <onomondo/softsim/fs.h>

size_t ss_fread(void *ptr, size_t size, size_t nmemb, ss_FILE f)
{
	uint8_t *data = ptr;
	size_t n = 0;

	while (n < size * nmemb && fscanf((FILE *)f, "%2hhx", &data[n]) == 1)
		n++;
	return size ? n / size : 0;
}

size_t ss_fwrite(const void *ptr, size_t size, size_t count, ss_FILE f)
{
	const uint8_t *data = ptr;
	size_t n = 0;

	while (n < size * count && fprintf((FILE *)f, "%02x", data[n]) == 2)
		n++;
	return size ? n / size : 0;
}

int ss_fseek(ss_FILE f, long offset, int whence)
{
	return fseek((FILE *)f, 2 * offset, whence);
}

int ss_file_size(const char *path)
{
	FILE *f = fopen(path, "r");
	long len;

	if (!f)
		return -1;
	len = fseek(f, 0, SEEK_END) == 0 ? ftell(f) / 2 : -1;
	fclose(f);
	return len;
}
