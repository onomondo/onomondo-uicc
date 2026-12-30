/*
 * Copyright (c) 2026 Adriaan de Haan
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * A minimal Mbed TLS 3.6 configuration for the SCP81 admin agent (CONFIG_SCP81).
 * Build Mbed TLS with -DMBEDTLS_CONFIG_FILE=<path to this file>, or use any other
 * configuration that enables at least the same options.
 *
 * Client only, TLS 1.2 only, PSK key exchange only (GP Amendment B v1.1.1 3.3.2,
 * GSMA SGP.02 2.4.4.1):
 *   TLS_PSK_WITH_AES_128_CBC_SHA256 (RFC 5487), offered first
 *   TLS_PSK_WITH_AES_128_GCM_SHA256 (RFC 5487, SGP.02)
 * Max fragment length negotiation (RFC 6066) so the card can ask for 512-byte records.
 * No X.509, no session tickets, no renegotiation, no TLS 1.3, no debug output (the
 * Mbed TLS debug module can print key material).
 */
#ifndef SCP81_MBEDTLS_CONFIG_H
#define SCP81_MBEDTLS_CONFIG_H

/* Platform */
#define MBEDTLS_HAVE_ASM
#define MBEDTLS_DEPRECATED_REMOVED

/* TLS */
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_KEY_EXCHANGE_PSK_ENABLED
#define MBEDTLS_SSL_MAX_FRAGMENT_LENGTH
#define MBEDTLS_SSL_EXTENDED_MASTER_SECRET
#define MBEDTLS_SSL_ENCRYPT_THEN_MAC
#define MBEDTLS_SSL_ALL_ALERT_MESSAGES
/* Records: the server may ignore max_fragment_length, so accept full records in;
 * outgoing records are capped by the negotiated MFL (512) or this size. */
#define MBEDTLS_SSL_IN_CONTENT_LEN 16384
#define MBEDTLS_SSL_OUT_CONTENT_LEN 2048

/* Ciphers and hashes */
#define MBEDTLS_CIPHER_C
#define MBEDTLS_AES_C
#define MBEDTLS_CIPHER_MODE_CBC
#define MBEDTLS_GCM_C
#define MBEDTLS_MD_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA224_C
/* SHA-1 is used only for the PUT KEY key check value of a PSK (Amendment B 3.8). */
#define MBEDTLS_SHA1_C

/* Randomness for the client random */
#define MBEDTLS_ENTROPY_C
#define MBEDTLS_ENTROPY_FORCE_SHA256
#define MBEDTLS_CTR_DRBG_C

#define MBEDTLS_ERROR_C

#endif /* SCP81_MBEDTLS_CONFIG_H */
