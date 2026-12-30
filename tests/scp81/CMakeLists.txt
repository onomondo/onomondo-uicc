# Copyright (c) 2026 Adriaan de Haan
# SPDX-License-Identifier: GPL-3.0-only

# SCP81 (GP Amendment B) unit tests against the vectors in scp81_vectors.h.
ss_add_test(scp81_trigger_test LIBS uicc)
ss_add_test(scp81_expanded_test LIBS uicc)
ss_add_test(scp81_bip_test LIBS uicc)
ss_add_test(scp81_http_test LIBS uicc)
ss_add_test(scp81_putkey_test FILES LIBS uicc)
