/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * Minimal GlobalPlatform Issuer Security Domain for the SCP81 admin agent:
 * a key store file, the Security Domain administration session parameters
 * (GP Amendment B 3.7.1) and the ISD commands PUT KEY / GET DATA.
 */

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* Key store, linear fixed under MF. One key per record:
 *   KVN (1) | KID (1) | key type (1) | key length (1) | key value (32, padded 'FF')
 * A record with KVN '00' or 'FF' is free. Key types (GP 2.3 Table 11-16):
 *   '85' PSK TLS key (Amendment B), '88' AES key (Amendment D). */
#define SS_GP_KEYSTORE_FID 0xA006
#define SS_GP_KEYSTORE_REC_LEN 36
#define SS_GP_KEY_MAX 32
/* shortest PSK accepted: 128 bits (SGP.02 2.4.4.1) */
#define SS_GP_PSK_MIN 16

/* Security Domain administration session parameters, linear fixed under MF.
 * One SD per record: '4F' L <SD AID> '85' L <Table 3-4 contents>, padded 'FF'. */
#define SS_GP_SDPARAM_FID 0xA007

#define SS_GP_KEY_TYPE_PSK_TLS 0x85
#define SS_GP_KEY_TYPE_AES 0x88

/* The ISD AID used when nothing else is configured (GP 2.3 6.1, SGP.02 ISD-R uses its own) */
#define SS_GP_ISD_AID_DEFAULT { 0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00 }

struct ss_gp_key {
	uint8_t kvn;
	uint8_t kid;
	uint8_t type;
	uint8_t len;
	uint8_t val[SS_GP_KEY_MAX];
};

/*! Load a key from the key store. \returns 0 on success, -ENOENT if absent. */
int ss_gp_key_load(uint8_t kvn, uint8_t kid, struct ss_gp_key *key);

/*! Store a set of keys under one KVN. The new keys are written to free records
 *  first; only then are keys with the same KID in the set (under replace_kvn or
 *  the new KVN) erased. The other keys of a replaced set stay and move to the new
 *  KVN, which must not exist yet (-EEXIST). On a write error while the new keys
 *  are written they are cleared again (best effort, errors of that cleanup are not
 *  reported). An error or power loss in the final pass (retiring superseded keys,
 *  moving the rest of a replaced set) can leave two generations of a key or a set
 *  split across both KVNs; the file system offers no transactions.
 *  \returns 0 on success, -ENOSPC if the key store is full, -EIO on file errors. */
int ss_gp_keyset_store(const struct ss_gp_key *keys, size_t n, uint8_t replace_kvn);

/*! Check whether any key with this KVN exists. */
bool ss_gp_kvn_exists(uint8_t kvn);

/*! Read the administration session parameters (Table 3-4 TLV contents, without
 *  the outer '85') of the SD with the given AID.
 *  \returns length copied to out, 0 if none is configured. */
size_t ss_gp_sd_params(const uint8_t *aid, size_t aid_len, uint8_t *out, size_t out_max);

/*! Key check value of a key: SHA-1 for PSK TLS (Amendment B 3.8), AES-ECB of
 *  sixteen '01' bytes for AES (GP Amendment D). \returns 0 or -EINVAL. */
int ss_gp_kcv(uint8_t type, const uint8_t *key, size_t key_len, uint8_t kcv[3]);

/*! Context of one command session addressed to the ISD. */
struct ss_gp_isd {
	/* Data Encryption Key of the secure channel protecting the commands:
	 * SCP80 key set KID 3, or the SCP81 PSK key set's KID + 1 (Amendment B 3.3.2). */
	struct ss_gp_key dek;
	bool have_dek;
	/* SCP80 (SMS): PUT KEY into an existing key set uses that set's DEK (KID 3) */
	bool scp80;
};

/*! Execute one command addressed to the ISD (expanded format executor,
 *  see ss_exp_apdu_fn). Supported: PUT KEY (INS 'D8'), GET DATA (INS 'CA') and GET STATUS of the ISD (INS 'F2')
 *  for the Key Information Template ('00E0'). */
size_t ss_gp_isd_apdu(void *priv, const uint8_t *capdu, size_t capdu_len, uint8_t *rapdu, size_t rapdu_max);

/*! Decode a length as used inside PUT KEY key data (Amendment B Table 3-11):
 *  '01'-'80', '81 80'-'81 FF', '82 01 00'-'82 FF FF'. \returns bytes used, 0 on error. */
size_t ss_gp_putkey_len(const uint8_t *p, size_t avail, size_t *len);
