/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * Minimal GlobalPlatform ISD: key store, SD admin session parameters, PUT KEY
 * and GET DATA (Key Information Template).
 *
 * References: GP Card Specification 2.3 11.3 (GET DATA), 11.8 (PUT KEY);
 * GP Amendment B v1.1.1 3.7.1 (SD admin session parameters), 3.8 (PSK TLS keys);
 * GP Amendment D (AES key data and KCV).
 *
 * Key values are never logged.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <onomondo/softsim/log.h>
#include <onomondo/softsim/utils.h>
#include <onomondo/softsim/mem.h>
#include <onomondo/softsim/crypto.h>
#include <onomondo/softsim/list.h>
#include <mbedtls/sha1.h>
#include "sw.h"
#include "fs.h"
#include <onomondo/softsim/file.h>
#include "fcp.h"
#include "utils.h"
#include "uicc_expanded.h"
#include "uicc_gp.h"

#if !defined(MBEDTLS_SHA1_C)
#error "the PSK key check value needs an Mbed TLS with MBEDTLS_SHA1_C"
#endif

#define GP_INS_PUT_KEY 0xD8
#define GP_INS_GET_DATA 0xCA
#define GP_MAX_KEYS_PER_PUT 4

/* ---------------------------------------------------------------- file helpers */

struct rec_file {
	struct ss_list path;
	size_t n_recs;
	size_t rec_len;
};

static int rec_file_open(struct rec_file *f, uint32_t fid)
{
	struct ss_file *file;

	ss_fs_init(&f->path);
	if (ss_fs_select(&f->path, fid) < 0)
		goto fail;
	file = ss_get_file_from_path(&f->path);
	if (!file || !file->fcp_file_descr)
		goto fail;
	f->n_recs = file->fcp_file_descr->number_of_records;
	f->rec_len = file->fcp_file_descr->record_len;
	return 0;
fail:
	ss_path_reset(&f->path);
	return -ENOENT;
}

static void rec_file_close(struct rec_file *f)
{
	ss_path_reset(&f->path);
}

/* ---------------------------------------------------------------- key store */

static bool rec_is_free(const uint8_t *rec)
{
	return rec[0] == 0x00 || rec[0] == 0xff;
}

int ss_gp_key_load(uint8_t kvn, uint8_t kid, struct ss_gp_key *key)
{
	struct rec_file f;
	struct ss_buf *b;
	size_t i;
	int rc = -ENOENT;

	if (rec_file_open(&f, SS_GP_KEYSTORE_FID) < 0)
		return -ENOENT;
	for (i = 1; i <= f.n_recs && rc == -ENOENT; i++) {
		b = ss_fs_read_file_record(&f.path, i);
		if (!b)
			break;
		if (b->len == SS_GP_KEYSTORE_REC_LEN && !rec_is_free(b->data) && b->data[0] == kvn &&
		    b->data[1] == kid && b->data[3] >= 1 && b->data[3] <= SS_GP_KEY_MAX) {
			key->kvn = kvn;
			key->kid = kid;
			key->type = b->data[2];
			key->len = b->data[3];
			memcpy(key->val, &b->data[4], key->len);
			rc = 0;
		}
		ss_memzero(b->data, b->len);
		ss_buf_free(b);
	}
	rec_file_close(&f);
	return rc;
}

bool ss_gp_kvn_exists(uint8_t kvn)
{
	struct rec_file f;
	struct ss_buf *b;
	size_t i;
	bool found = false;

	if (rec_file_open(&f, SS_GP_KEYSTORE_FID) < 0)
		return false;
	for (i = 1; i <= f.n_recs && !found; i++) {
		b = ss_fs_read_file_record(&f.path, i);
		if (!b)
			break;
		if (b->len == SS_GP_KEYSTORE_REC_LEN && !rec_is_free(b->data) && b->data[0] == kvn)
			found = true;
		ss_memzero(b->data, b->len);
		ss_buf_free(b);
	}
	rec_file_close(&f);
	return found;
}

int ss_gp_keyset_store(const struct ss_gp_key *keys, size_t n, uint8_t replace_kvn)
{
	struct rec_file f;
	struct ss_buf *b;
	uint8_t rec[SS_GP_KEYSTORE_REC_LEN];
	/* per record: 0 free, 1 kept, 2 new key written here, 3 old key superseded,
	 * 4 key of the replaced set that moves to the new KVN */
	uint8_t state[256];
	size_t slot[GP_MAX_KEYS_PER_PUT];
	uint8_t new_kvn;
	size_t i, j;
	int rc = 0;

	if (n == 0 || n > GP_MAX_KEYS_PER_PUT)
		return -EINVAL;
	new_kvn = keys[0].kvn;
	if (rec_file_open(&f, SS_GP_KEYSTORE_FID) < 0)
		return -EIO;
	if (f.rec_len != SS_GP_KEYSTORE_REC_LEN || f.n_recs > sizeof(state)) {
		rc = -EIO;
		goto out;
	}

	/* Pass 1: classify. A key with the KVN/KID of a new key (under the replaced or
	 * the new KVN) is superseded; the other keys of a replaced set keep their value
	 * and follow the set to its new KVN (TS 102 226 8.2.1.5.0: keys are replaced or
	 * added within the set, the rest of the set stays). */
	for (i = 1; i <= f.n_recs; i++) {
		b = ss_fs_read_file_record(&f.path, i);
		if (!b) {
			rc = -EIO;
			goto out;
		}
		state[i - 1] = rec_is_free(b->data) ? 0 : 1;
		if (state[i - 1] && replace_kvn && replace_kvn != new_kvn && b->data[0] == new_kvn) {
			/* the target KVN exists: moving the set there would duplicate keys */
			ss_memzero(b->data, b->len);
			ss_buf_free(b);
			rc = -EEXIST;
			goto out;
		}
		if (state[i - 1]) {
			bool in_set = b->data[0] == new_kvn || (replace_kvn && b->data[0] == replace_kvn);
			for (j = 0; j < n && in_set; j++) {
				if (b->data[1] == keys[j].kid)
					state[i - 1] = 3;
			}
			if (state[i - 1] == 1 && replace_kvn && b->data[0] == replace_kvn && replace_kvn != new_kvn)
				state[i - 1] = 4;
		}
		ss_memzero(b->data, b->len);
		ss_buf_free(b);
	}
	/* Pass 2: the new keys go to free records, so the old ones stay usable until
	 * every new key is written */
	for (j = 0; j < n; j++) {
		slot[j] = 0;
		for (i = 1; i <= f.n_recs; i++) {
			if (state[i - 1] == 0) {
				slot[j] = i;
				state[i - 1] = 2;
				break;
			}
		}
		if (!slot[j]) {
			rc = -ENOSPC;
			goto out;
		}
	}
	/* Pass 3: write the new keys; on failure take them out again */
	for (j = 0; j < n; j++) {
		memset(rec, 0xff, sizeof(rec));
		rec[0] = keys[j].kvn;
		rec[1] = keys[j].kid;
		rec[2] = keys[j].type;
		rec[3] = keys[j].len;
		memcpy(&rec[4], keys[j].val, keys[j].len);
		rc = ss_fs_write_file_record(&f.path, slot[j], rec, sizeof(rec));
		if (rc < 0) {
			/* best effort: clear the new records, the failed one included */
			memset(rec, 0xff, sizeof(rec));
			do
				ss_fs_write_file_record(&f.path, slot[j], rec, sizeof(rec));
			while (j-- > 0);
			goto out;
		}
	}
	/* Pass 4: retire the superseded keys, move the rest of a replaced set. A write
	 * error or power loss inside this pass can leave both generations of a key or a
	 * set split across both KVNs (the file system has no transactions). */
	for (i = 1; i <= f.n_recs; i++) {
		if (state[i - 1] != 3 && state[i - 1] != 4)
			continue;
		if (state[i - 1] == 3) {
			memset(rec, 0xff, sizeof(rec));
		} else {
			b = ss_fs_read_file_record(&f.path, i);
			if (!b) {
				rc = -EIO;
				goto out;
			}
			memcpy(rec, b->data, sizeof(rec));
			ss_memzero(b->data, b->len);
			ss_buf_free(b);
			rec[0] = new_kvn;
		}
		rc = ss_fs_write_file_record(&f.path, i, rec, sizeof(rec));
		if (rc < 0)
			goto out;
	}
	rc = 0;
out:
	ss_memzero(rec, sizeof(rec));
	rec_file_close(&f);
	return rc;
}

/* ---------------------------------------------------------------- SD parameters */

size_t ss_gp_sd_params(const uint8_t *aid, size_t aid_len, uint8_t *out, size_t out_max)
{
	struct rec_file f;
	struct ss_buf *b;
	size_t i, n = 0;

	if (rec_file_open(&f, SS_GP_SDPARAM_FID) < 0)
		return 0;
	for (i = 1; i <= f.n_recs && n == 0; i++) {
		const uint8_t *p, *end;
		size_t l, lb;

		b = ss_fs_read_file_record(&f.path, i);
		if (!b)
			break;
		p = b->data;
		end = b->data + b->len;
		/* '4F' L AID */
		if (end - p >= 2 && p[0] == 0x4f && p[1] == aid_len && (size_t)(end - p) >= 2 + aid_len &&
		    memcmp(p + 2, aid, aid_len) == 0) {
			p += 2 + aid_len;
			/* '85' L value */
			if (end - p >= 2 && p[0] == 0x85) {
				lb = ss_expanded_ber_len(p + 1, end - p - 1, &l);
				if (lb && l <= (size_t)(end - p) - 1 - lb && l <= out_max) {
					memcpy(out, p + 1 + lb, l);
					n = l;
				}
			}
		}
		ss_buf_free(b);
	}
	rec_file_close(&f);
	return n;
}

/* ---------------------------------------------------------------- crypto helpers */

int ss_gp_kcv(uint8_t type, const uint8_t *key, size_t key_len, uint8_t kcv[3])
{
	uint8_t buf[20];

	switch (type) {
	case SS_GP_KEY_TYPE_PSK_TLS:
		if (mbedtls_sha1(key, key_len, buf) != 0)
			return -EINVAL;
		break;
	case SS_GP_KEY_TYPE_AES:
		if (key_len != 16 && key_len != 24 && key_len != 32)
			return -EINVAL;
		memset(buf, 0x01, AES_BLOCKSIZE);
		ss_utils_aes_encrypt(buf, AES_BLOCKSIZE, key, key_len);
		break;
	default:
		return -EINVAL;
	}
	memcpy(kcv, buf, 3);
	ss_memzero(buf, sizeof(buf));
	return 0;
}

size_t ss_gp_putkey_len(const uint8_t *p, size_t avail, size_t *len)
{
	if (avail < 1)
		return 0;
	if (p[0] >= 0x01 && p[0] <= 0x80) {
		*len = p[0];
		return 1;
	}
	if (p[0] == 0x81 && avail >= 2 && p[1] >= 0x80) {
		*len = p[1];
		return 2;
	}
	if (p[0] == 0x82 && avail >= 3 && ((p[1] << 8) | p[2]) >= 0x100) {
		*len = (p[1] << 8) | p[2];
		return 3;
	}
	return 0;
}

/* ---------------------------------------------------------------- ISD commands */

static size_t put_sw(uint8_t *rapdu, size_t off, uint16_t sw)
{
	rapdu[off] = sw >> 8;
	rapdu[off + 1] = sw & 0xff;
	return off + 2;
}

/* Copy response data, truncating with '62 F1' if it does not fit (TS 102 226 5.2.1.1) */
static size_t put_data_sw(uint8_t *rapdu, size_t rapdu_max, const uint8_t *data, size_t len, uint16_t sw)
{
	if (len + 2 > rapdu_max) {
		memcpy(rapdu, data, rapdu_max - 2);
		return put_sw(rapdu, rapdu_max - 2, SS_SW_WARN_MORE_DATA_AVAIL);
	}
	memcpy(rapdu, data, len);
	return put_sw(rapdu, len, sw);
}

static uint16_t put_key(struct ss_gp_isd *isd, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, uint8_t *rsp,
			size_t *rsp_len)
{
	struct ss_gp_key keys[GP_MAX_KEYS_PER_PUT];
	uint8_t ciph[SS_GP_KEY_MAX];
	size_t n = 0, off;
	uint8_t new_kvn, replace_kvn = p1 & 0x7f, kid = p2 & 0x7f;
	bool multiple = p2 & 0x80;
	uint16_t sw = SS_SW_NORMAL_ENDING;
	int rc;

	struct ss_gp_key set_dek;
	const struct ss_gp_key *dek = &isd->dek;
	bool have_dek = isd->have_dek;

	memset(keys, 0, sizeof(keys));
	memset(&set_dek, 0, sizeof(set_dek));
	*rsp_len = 0;
	if (kid == 0)
		return SS_SW_ERR_WRONG_PARAM_INCORRECT_P1_TO_P2;
	/* SCP80: keys replaced or added within an existing key set are ciphered with
	 * that set's DEK; a new set or keys outside a set use the DEK of the key set
	 * protecting the message (TS 102 226 8.2.1.5.0). SCP81 always uses the DEK of
	 * the PSK key set (Amendment B 3.3.2). */
	if (isd->scp80 && replace_kvn) {
		/* the set's DEK: KID 2 of an SCP81 key set (PSK in KID 1, Amendment B
		 * 3.3.2), KID 3 of an SCP80 key set (GP 2.3 E.1.1) */
		bool scp81_set = ss_gp_key_load(replace_kvn, 0x01, &set_dek) == 0 &&
				 set_dek.type == SS_GP_KEY_TYPE_PSK_TLS;
		have_dek = ss_gp_key_load(replace_kvn, scp81_set ? 0x02 : 0x03, &set_dek) == 0;
		dek = &set_dek;
	}
	if (!have_dek || dek->type != SS_GP_KEY_TYPE_AES) {
		SS_LOGP(SREMOTECMD, LERROR, "PUT KEY: no DEK for this secure channel\n");
		sw = SS_SW_ERR_CMD_NOT_ALLOWED_CONDITONS_NOT_SATISFIED;
		goto out;
	}
	if (len < 1) {
		sw = SS_SW_ERR_CHECKING_WRONG_LENGTH;
		goto out;
	}
	new_kvn = data[0];
	if (new_kvn == 0x00 || new_kvn > 0x7f) {
		sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
		goto out;
	}
	if (replace_kvn == 0 && ss_gp_kvn_exists(new_kvn)) {
		sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
		goto out;
	}
	if (replace_kvn != 0 && replace_kvn != new_kvn && ss_gp_kvn_exists(new_kvn)) {
		sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
		goto out;
	}
	if (replace_kvn != 0 && !ss_gp_kvn_exists(replace_kvn)) {
		sw = SS_SW_ERR_WRONG_PARAM_REFERENCED_DATA_NOT_FOUND;
		goto out;
	}

	off = 1;
	while (off < len) {
		size_t kd_len, kd_lb, key_len, key_lb, c_len, kcv_len;
		const uint8_t *kd;
		uint8_t type, kcv[3];

		if (n == GP_MAX_KEYS_PER_PUT || (n == 1 && !multiple)) {
			sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
			goto out;
		}
		type = data[off++];
		kd_lb = ss_gp_putkey_len(&data[off], len - off, &kd_len);
		if (!kd_lb || kd_len > len - off - kd_lb) {
			sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
			goto out;
		}
		kd = &data[off + kd_lb];
		off += kd_lb + kd_len;

		/* key data: length of the key, then the ciphered (padded) key */
		key_lb = ss_gp_putkey_len(kd, kd_len, &key_len);
		if (!key_lb) {
			sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
			goto out;
		}
		c_len = kd_len - key_lb;
		if (key_len == 0 || key_len > SS_GP_KEY_MAX || c_len < key_len || c_len > SS_GP_KEY_MAX ||
		    c_len % AES_BLOCKSIZE) {
			sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
			goto out;
		}
		if (type != SS_GP_KEY_TYPE_PSK_TLS && type != SS_GP_KEY_TYPE_AES) {
			sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
			goto out;
		}
		if (type == SS_GP_KEY_TYPE_PSK_TLS && key_len < SS_GP_PSK_MIN) {
			SS_LOGP(SREMOTECMD, LERROR, "PUT KEY: PSK shorter than %u bytes refused\n", SS_GP_PSK_MIN);
			sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
			goto out;
		}
		if (type == SS_GP_KEY_TYPE_AES && key_len != 16 && key_len != 24 && key_len != 32) {
			sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
			goto out;
		}
		memcpy(ciph, kd + key_lb, c_len);
		ss_utils_aes_decrypt(ciph, c_len, dek->val, dek->len);

		/* KCV length and value */
		if (off >= len) {
			sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
			goto out;
		}
		kcv_len = data[off++];
		if (kcv_len > len - off || (kcv_len != 0 && kcv_len != 3) ||
		    (type == SS_GP_KEY_TYPE_PSK_TLS && kcv_len != 3)) {
			sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
			goto out;
		}
		rc = ss_gp_kcv(type, ciph, key_len, kcv);
		if (rc < 0 || (kcv_len == 3 && memcmp(kcv, &data[off], 3) != 0)) {
			SS_LOGP(SREMOTECMD, LERROR, "PUT KEY: key check value mismatch for KID %02x\n",
				(unsigned int)(kid + n));
			sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
			goto out;
		}
		off += kcv_len;

		keys[n].kvn = new_kvn;
		keys[n].kid = kid + n;
		keys[n].type = type;
		keys[n].len = key_len;
		memcpy(keys[n].val, ciph, key_len);
		ss_memzero(ciph, sizeof(ciph));
		memcpy(&rsp[1 + 3 * n], kcv, 3);
		n++;
	}
	if (n == 0) {
		sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
		goto out;
	}

	rc = ss_gp_keyset_store(keys, n, replace_kvn);
	if (rc == -EEXIST) {
		sw = SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
		goto out;
	} else if (rc < 0) {
		sw = SS_SW_ERR_EXEC_MEMORY_PROBLEM;
		goto out;
	}
	SS_LOGP(SREMOTECMD, LINFO, "PUT KEY: stored %zu key(s) as KVN %02x (replacing KVN %02x)\n", n, new_kvn,
		replace_kvn);
	/* Response data: KVN followed by the KCV of each key (GP 2.3 11.8.3.1) */
	rsp[0] = new_kvn;
	*rsp_len = 1 + 3 * n;
out:
	ss_memzero(ciph, sizeof(ciph));
	ss_memzero(keys, sizeof(keys));
	ss_memzero(&set_dek, sizeof(set_dek));
	return sw;
}

/* Key Information Template (GP 2.3 11.3.3.1): 'E0' { 'C0' 04 KID KVN type length }*.
 * *truncated is set when not all keys fit into out_max (at most 255 bytes of
 * contents, a short GET DATA response). */
static size_t key_info(uint8_t *out, size_t out_max, bool *truncated)
{
	struct rec_file f;
	struct ss_buf *b;
	size_t i, o = 3; /* room for 'E0 81 L' */

	*truncated = false;
	if (out_max < 3)
		return 0;
	if (rec_file_open(&f, SS_GP_KEYSTORE_FID) == 0) {
		for (i = 1; i <= f.n_recs; i++) {
			b = ss_fs_read_file_record(&f.path, i);
			if (!b)
				break;
			if (b->len == SS_GP_KEYSTORE_REC_LEN && !rec_is_free(b->data)) {
				if (o + 6 > out_max || o + 6 > 3 + 0xff) {
					*truncated = true;
				} else {
					out[o++] = 0xc0;
					out[o++] = 0x04;
					out[o++] = b->data[1];
					out[o++] = b->data[0];
					out[o++] = b->data[2];
					out[o++] = b->data[3];
				}
			}
			ss_memzero(b->data, b->len);
			ss_buf_free(b);
		}
		rec_file_close(&f);
	}
	out[0] = 0xe0;
	if (o - 3 > 0x7f) {
		out[1] = 0x81;
		out[2] = o - 3;
		return o;
	}
	out[1] = o - 3;
	memmove(&out[2], &out[3], o - 3);
	return o - 1;
}

/* GET STATUS (GP CS 2.3.1 11.4), minimal: the ISD only (P1 '80'), search criteria
 * '4F' with an AID or an AID prefix ('4F 00': all), response format legacy (P2 '00':
 * AID length, AID, life cycle state, privileges byte) or tagged (P2 '02': 'E3' {
 * '4F' AID, '9F70' life cycle state, 'C5' privileges }). The ISD is the only entry,
 * so '63 10' (more data) never applies. */
#define GP_INS_GET_STATUS 0xF2
#define GP_LCS_SECURED 0x0F
/* Security Domain, card lock, card terminate, card reset, CVM management (11.1.2) */
#define GP_ISD_PRIVILEGES 0x9E

static uint16_t get_status(uint8_t p1, uint8_t p2, const uint8_t *data, size_t len, uint8_t *rsp, size_t *rsp_len)
{
	static const uint8_t isd_aid[] = SS_GP_ISD_AID_DEFAULT;
	size_t o = 0;

	*rsp_len = 0;
	if (p1 != 0x80 || (p2 != 0x00 && p2 != 0x02))
		return SS_SW_ERR_WRONG_PARAM_INCORRECT_P1_TO_P2;
	/* search criteria: exactly one '4F' TLV */
	if (!data || len < 2 || data[0] != 0x4F || data[1] != len - 2)
		return SS_SW_ERR_WRONG_PARAM_INCORRECT_DATA;
	if (data[1] > sizeof(isd_aid) || memcmp(&data[2], isd_aid, data[1]) != 0)
		return SS_SW_ERR_WRONG_PARAM_REFERENCED_DATA_NOT_FOUND;

	if (p2 == 0x00) {
		rsp[o++] = sizeof(isd_aid);
		memcpy(&rsp[o], isd_aid, sizeof(isd_aid));
		o += sizeof(isd_aid);
		rsp[o++] = GP_LCS_SECURED;
		rsp[o++] = GP_ISD_PRIVILEGES;
	} else {
		rsp[o++] = 0xE3;
		rsp[o++] = 2 + sizeof(isd_aid) + 4 + 5;
		rsp[o++] = 0x4F;
		rsp[o++] = sizeof(isd_aid);
		memcpy(&rsp[o], isd_aid, sizeof(isd_aid));
		o += sizeof(isd_aid);
		rsp[o++] = 0x9F;
		rsp[o++] = 0x70;
		rsp[o++] = 0x01;
		rsp[o++] = GP_LCS_SECURED;
		rsp[o++] = 0xC5;
		rsp[o++] = 0x03;
		rsp[o++] = GP_ISD_PRIVILEGES;
		rsp[o++] = 0x00;
		rsp[o++] = 0x00;
	}
	*rsp_len = o;
	return SS_SW_NORMAL_ENDING;
}

size_t ss_gp_isd_apdu(void *priv, const uint8_t *capdu, size_t capdu_len, uint8_t *rapdu, size_t rapdu_max)
{
	struct ss_gp_isd *isd = priv;
	uint8_t cla, ins, p1, p2;
	const uint8_t *data = NULL;
	size_t lc = 0;
	bool has_le = ss_expanded_capdu_has_le(capdu, capdu_len);
	uint8_t rsp[256];
	size_t rsp_len = 0;
	uint16_t sw;

	if (rapdu_max < 2 || capdu_len < 4)
		return 0;
	cla = capdu[0];
	ins = capdu[1];
	p1 = capdu[2];
	p2 = capdu[3];
	if (capdu_len > 5) {
		lc = capdu[4];
		if (lc == 0 || capdu_len < 5 + lc || capdu_len > 6 + lc)
			return put_sw(rapdu, 0, SS_SW_ERR_CHECKING_WRONG_LENGTH);
		data = &capdu[5];
	}

	/* GlobalPlatform commands use a proprietary class (b8 set), GP 2.3 11.1.4 */
	if (!(cla & 0x80))
		return put_sw(rapdu, 0, SS_SW_ERR_CHECKING_CLA_INVALID);

	switch (ins) {
	case GP_INS_PUT_KEY:
		if (!data)
			return put_sw(rapdu, 0, SS_SW_ERR_CHECKING_WRONG_LENGTH);
		sw = put_key(isd, p1, p2, data, lc, rsp, &rsp_len);
		break;
	case GP_INS_GET_DATA:
		if (data)
			return put_sw(rapdu, 0, SS_SW_ERR_CHECKING_WRONG_LENGTH);
		if (p1 == 0x00 && p2 == 0xe0) {
			bool truncated;
			rsp_len = key_info(rsp, sizeof(rsp), &truncated);
			/* more keys than one response holds: '62F1' more data available */
			sw = truncated ? SS_SW_WARN_MORE_DATA_AVAIL : SS_SW_NORMAL_ENDING;
		} else {
			sw = SS_SW_ERR_WRONG_PARAM_REFERENCED_DATA_NOT_FOUND;
		}
		break;
	case GP_INS_GET_STATUS:
		sw = get_status(p1, p2, data, lc, rsp, &rsp_len);
		break;
	default:
		return put_sw(rapdu, 0, SS_SW_ERR_CHECKING_INS_INVALID);
	}

	/* Case 3 commands carry no response data */
	if (!has_le || (sw != SS_SW_NORMAL_ENDING && sw != SS_SW_WARN_MORE_DATA_AVAIL))
		rsp_len = 0;
	rsp_len = put_data_sw(rapdu, rapdu_max, rsp, rsp_len, sw);
	ss_memzero(rsp, sizeof(rsp));
	return rsp_len;
}
