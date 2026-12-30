#!/usr/bin/env python3
# Copyright (c) 2026 Adriaan de Haan
# SPDX-License-Identifier: GPL-3.0-only
"""Write the SCP81 seed corpora (<out>/scp81_<corpus>/<sha1>) from tests/scp81/seeds.txt."""
import hashlib
import os
import sys

seeds, out = sys.argv[1], sys.argv[2]
with open(seeds, encoding="ascii") as f:
    for line in f:
        corpus, hexdata = line.split()
        d = os.path.join(out, "scp81_" + corpus)
        os.makedirs(d, exist_ok=True)
        b = bytes.fromhex(hexdata)
        with open(os.path.join(d, hashlib.sha1(b).hexdigest()), "wb") as o:
            o.write(b)
