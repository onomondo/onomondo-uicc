# SCP81 remote administration over HTTPS

With `CONFIG_SCP81` the card has an SCP81 admin agent (GlobalPlatform Card Specification
Amendment B v1.1.1, as profiled by GSMA SGP.02 2.4.4). A remote administration server (RAS)
can then manage the file system over HTTPS instead of SMS:

1. The RAS sends an SCP80 command packet (SMS-PP) to the ISD with an administration session
   trigger, TLV `81` (Amendment B 3.7).
2. The card opens a TCP channel to the RAS through the terminal (BIP, TS 102 223).
3. Over that channel it runs a TLS 1.2 handshake with a pre-shared key.
4. It POSTs to the RAS's admin URI. The RAS answers with command scripts in the expanded remote
   format (TS 102 226 5.2). The card runs them and POSTs the results, until the RAS answers
   `204 No Content`.

## Building

The agent uses Mbed TLS 3.6 for TLS. Build Mbed TLS with a configuration that has a TLS 1.2 PSK
client; [`config/scp81_mbedtls_config.h`](../config/scp81_mbedtls_config.h) is a minimal one:

```
$ git clone --branch v3.6.8 https://github.com/Mbed-TLS/mbedtls.git
$ git -C mbedtls submodule update --init
$ cmake -S mbedtls -B mbedtls/build -DENABLE_PROGRAMS=OFF -DENABLE_TESTING=OFF \
    -DMBEDTLS_CONFIG_FILE=$PWD/config/scp81_mbedtls_config.h -DCMAKE_INSTALL_PREFIX=$PWD/mbedtls-install
$ cmake --build mbedtls/build --target install
$ cmake -S . -B build -DCONFIG_USE_SYSTEM_HEAP=y -DCONFIG_USE_LOGS=y -DBUILD_TESTING=y \
    -DCONFIG_SCP81=y -DCMAKE_PREFIX_PATH=$PWD/mbedtls-install
```

A project that builds Mbed TLS itself can define the `MbedTLS::mbedtls` target before
onomondo-uicc instead. `CONFIG_SCP81` cannot be combined with `CONFIG_DISABLE_SMS` or
`CONFIG_EXTERNAL_KEY_LOAD` (its key store holds the keys themselves).

The agent reads the time with `clock_gettime(CLOCK_MONOTONIC)` and takes its randomness from
Mbed TLS's entropy sources, so a port to a target without those has to provide them. A session
allocates about 30 kB, plus the Mbed TLS record buffers (16 kB in and 2 kB out with the
configuration above).

## Files

Both files are linear fixed EFs under the MF. They do not exist by default; without them the
card refuses triggers.

**`a006`, key store.** One key per record of 36 bytes:
`KVN(1) KID(1) type(1) length(1) value(32, padded FF)`. A record whose KVN is `00` or `FF` is
free. Types: `85` PSK TLS key (Amendment B), `88` AES key. The SCP81 key set has the PSK as KID 1
and its DEK, which protects PUT KEY, as KID 2. Example definition, eight records:

```
a006.def: 6219820542210024088302a0068a01058b032f0606800201208800
```

**`a007`, Security Domain administration session parameters.** One Security Domain per
record: `4F L <SD AID> 85 L <contents of Table 3-4>`, padded with `FF`. The contents are the
`84` (connection parameters for OPEN CHANNEL), `85` (PSK identity, KVN and KID), `86` (retry
policy) and `89` (HTTP POST parameters) TLVs. They fill in whatever a trigger leaves out. The
ISD's AID is `A0 00 00 01 51 00 00 00`. Example definition, two records of 512 bytes:

```
a007.def: 6219820542210200028302a0078a01058b032f0606800204008800
```

## What the card does

- **Trigger:** an SCP80 command packet to the ISD (TAR `00 00 00` or `B2 01 00`) whose data
  starts with `81`. The parameters in the trigger win over the SD's, then the ISD's. If the
  trigger cannot be accepted, the PoR's additional data is a status word: `6A 80` malformed,
  `6A 88` parameters or keys missing, `69 85` queue full. A trigger that arrives during a
  session is queued (up to four).
- **BIP:** SET UP EVENT LIST (Data available, Channel status) if the terminal profile has
  it, otherwise the agent polls with RECEIVE DATA; OPEN CHANNEL from the `84` parameters;
  SEND DATA, RECEIVE DATA and CLOSE CHANNEL. Busy terminals are retried on the next poll cycle.
- **TLS:** TLS 1.2, `TLS_PSK_WITH_AES_128_CBC_SHA256` and `TLS_PSK_WITH_AES_128_GCM_SHA256`,
  max fragment length 512, no resumption. A TLS failure ends the session without a retry
  (Amendment B 3.5).
- **HTTP:** requests with `X-Admin-Protocol`, `X-Admin-From`, `X-Admin-Script-Status` and
  `X-Admin-Resume`; responses with `X-Admin-Next-URI` (or `SCWS-Next-URI`) and
  `X-Admin-Targeted-Application`, chunked or with `Content-Length`. After a
  transport failure the retry policy from `86` applies, and the next session resumes with
  `X-Admin-Resume: true` and the result that was not delivered, so no script runs twice.
- **Targets:** the ISD (PUT KEY with key types `85` and `88` and key check values, GET DATA
  `00 E0`, GET STATUS of the ISD), and RFM through the expanded format: TAR `B0 01 2x` for the
  UICC shared file system and `B0 01 40` to `B0 01 FF` for the ADF. The expanded format also
  works over SMS for these TARs.
- **REFRESH:** file changes made in a session are announced when the session is over, not
  during it, because a REFRESH with a UICC reset would end the session.

## Limitations

- TLS 1.3 and server names instead of IP addresses (Amendment B v1.2) are not supported.
- PSKs are stored, not derived.
- Script chaining (TS 102 226 5.2.1.4) works within an HTTPS session, not across SMS.
- One session at a time.

## Tests

`tests/scp81` checks the trigger parser, the BIP commands and events, PUT KEY and GET DATA,
the expanded format runner and the HTTP requests and responses byte for byte against recorded
vectors. With `CONFIG_BUILD_FUZZERS`, `tests/fuzz` adds fuzz targets for the trigger, the
expanded format and the HTTP parser.
