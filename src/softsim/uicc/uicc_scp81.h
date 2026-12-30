/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * SCP81 administration agent (GP Amendment B v1.1.1, SGP.02 2.4.4): trigger
 * handling, BIP channel (TS 102 223), TLS 1.2 PSK client (Mbed TLS), HTTP
 * admin protocol and script execution through the expanded remote format.
 */

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

struct ss_context;

/*! Accept an administration session trigger (TLV '81') received by the SD with
 *  the given AID. Missing parameters are completed from that SD, then the ISD.
 *  A trigger that arrives during a session is queued.
 *  \returns 0 if accepted, -EINVAL if malformed, -ENOENT if parameters are
 *           incomplete or the key set is missing, -EBUSY if the queue is full. */
int ss_scp81_trigger(struct ss_context *ctx, const uint8_t *trig, size_t len, const uint8_t *sd_aid, size_t sd_aid_len);

/*! Make progress (issue the next proactive command if the slot is free). */
void ss_scp81_kick(struct ss_context *ctx);

/*! Proactive task: timers, retries, then kick. */
void ss_scp81_poll(struct ss_context *ctx);

/*! EVENT DOWNLOAD ('D6') with Data available / Channel status. \returns SW (0 = 9000). */
int ss_scp81_event(struct ss_context *ctx, const uint8_t *val, size_t len);

/*! The card was reset: the channel is gone, drop the session and the queue. */
void ss_scp81_reset(struct ss_context *ctx);

/*! Free all agent state. */
void ss_scp81_free(struct ss_context *ctx);

/*! True while a session is active or queued. */
bool ss_scp81_busy(const struct ss_context *ctx);
