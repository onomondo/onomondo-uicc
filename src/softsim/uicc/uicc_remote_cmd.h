/*
 * Copyright (c) 2024 Onomondo ApS. All rights reserved.
 * 
 * SPDX-License-Identifier: GPL-3.0-only 
 */

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <onomondo/softsim/utils.h>

struct ss_context;

int ss_uicc_remote_cmd_receive(size_t cmd_packet_len, uint8_t *cmd_packet, size_t *response_len, uint8_t *response,
			       struct ss_buf **sms_response, struct ss_context *main_ctx);

#ifdef CONFIG_SCP81
/*! TAR of a Remote File Management application this card implements (TS 101 220 Annex D). */
bool ss_uicc_remote_tar_is_rfm(const uint8_t *tar);

/*! New context for one RFM command session: records file changes into the main
 *  context's list, with the TAR's ADF (or the MF) selected. Free with ss_free_ctx(). */
struct ss_context *ss_uicc_remote_rfm_ctx(uint8_t *main_ctx_filelist, const uint8_t *tar);

/*! Execute one C-APDU (CLA INS P1 P2 [Lc data] [Le]) on an RFM context; priv is the
 *  context. Signature of ss_exp_apdu_fn (uicc_expanded.h). */
size_t ss_uicc_remote_rfm_apdu(void *priv, const uint8_t *capdu, size_t capdu_len, uint8_t *rapdu, size_t rapdu_max);
/*! RFM executor for a TAR: the UICC shared file system one keeps out of ADFs (TS 102 226 7.1) */
size_t (*ss_uicc_remote_rfm_apdu_fn(const uint8_t *tar))(void *priv, const uint8_t *capdu, size_t capdu_len,
							 uint8_t *rapdu, size_t rapdu_max);
#endif
