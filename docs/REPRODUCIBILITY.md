# Reproducibility manifest

This document lets a reviewer reproduce every result in the paper *"From Zigbee 3.0
to Zigbee 4 (R23.2): A Comparative Packet-Level Study of Security and Commissioning"*
from the released captures.

> **Testbed credentials.** All values below belong to an **isolated, single-use
> laboratory testbed** built for this study on dedicated development boards
> (Nordic nRF54L15, Espressif ESP32). They are **not** reused on any production or
> home network. They are published only so the sealed-session results and the
> offline-dictionary resistance proof can be independently reproduced. Supplying
> the install code or passcode for a capture lets anyone derive that session's
> negotiated link key and network key, i.e. the "PROTECTED" captures become fully
> decryptable — which is the intended behaviour for a reproducibility dataset.

Fields marked **`<FILL>`** are provisioning or console-read secrets that are **not**
in the repository; complete them from your device records before release, and
first confirm none of them is reused on a network you still operate.

---

## Table A — Capture identity and result (public; read from the captures)

| #   | PAN      | Ch | Frames | Span (s) | Coordinator / TC EUI-64   | Joiner EUI-64(s)                                   | Selector        | Method   | Verdict      |
|-----|----------|----|--------|----------|---------------------------|----------------------------------------------------|-----------------|----------|--------------|
| C01 | 0x097a   | 13 | 71     | 113.6    | 98:a3:16:ff:fe:8f:55:1c   | 98:a3:16:ff:fe:8f:55:10 (legacy)                   | — (global ZBA09)| —        | RECOVERED    |
| C02 | 0xb565   | 16 | 131    | 297.7    | f4:ce:36:11:84:20:e0:86   | f4:ce:36:be:b3:74:a3:71 (R23, 2 joins)             | 0xFF well-known | SHA-256  | PROTECTED    |
| C03 | 0x95d5   | 16 | 187    | 169.4    | f4:ce:36:11:84:20:e0:86   | f4:ce:36:be:b3:74:a3:71 (R23)                      | 0x01 install    | SHA-256  | PROTECTED    |
| C04 | 0x8836   | 16 | 218    | 298.8    | f4:ce:36:11:84:20:e0:86   | f4:ce:36:be:b3:74:a3:71 (R23)                      | 0x01 install    | AES-MMO  | PROTECTED    |
| C05 | 0x387e   | 16 | 209    | 289.9    | f4:ce:36:11:84:20:e0:86   | f4:ce:36:be:b3:74:a3:71 (R23)                      | 0x02 passcode   | SHA-256  | PROTECTED    |
| C06 | 0x43b8   | 16 | 391    | 181.4    | f4:ce:36:11:84:20:e0:86   | f4:ce:36:be:b3:74:a3:71 (R23, retries)             | 0x01 (wrong)    | SHA-256  | NEG-CONTROL  |
| C07 | 0x387e   | 16 | 93     | 345.5    | f4:ce:36:11:84:20:e0:86   | f4:ce:36:be:b3:74:a3:71 (R23, retries)             | 0x01 (absent)   | SHA-256  | NEG-CONTROL  |
| C08 | 0x1c72   | 16 | 441    | 338.0    | f4:ce:36:11:84:20:e0:86   | f4:ce:36:be:b3:74:a3:71 (R23, retries)             | 0x02 (wrong)    | SHA-256  | NEG-CONTROL  |
| C09 | 0x5064   | 16 | 6222   | 623.6    | f4:ce:36:11:84:20:e0:86   | f4:ce:36:be:b3:74:a3:71 (R23)                      | 0x01 install    | SHA-256  | PROTECTED    |
| C10 | 0x5064   | 16 | 162    | 259.2    | f4:ce:36:11:84:20:e0:86   | f4:ce:36:be:b3:74:a3:71 (R23)                      | 0x01 install    | SHA-256  | PROTECTED    |
| C11 | 0x2a91   | 16 | 459    | 779.7    | f4:ce:36:11:84:20:e0:86   | f4:ce:36:be:b3:74:a3:71 + f4:ce:36:af:7e:a0:0f:2f  | 0x01 install    | SHA-256  | PROTECTED    |
| C12 | 0x6469   | 16 | 275    | 287.7    | f4:ce:36:11:84:20:e0:86   | f4:ce:36:af:7e:a0:0f:2f (legacy) + …:be:b3:74:a3:71 (R23) | mixed    | —        | MIXED-EXPOSED|
| C13 | 0xb358   | 16 | 345    | 272.3    | f4:ce:36:11:84:20:e0:86   | f4:ce:36:be:b3:74:a3:71 (R23, admitted) + …:af:7e:a0:0f:2f (legacy, refused) | mixed | — | PROTECTED |

Device short addresses vary per join and, in the negative controls (C06–C08) and the
refused-join mitigation (C13), the same EUI-64 reappears under several short addresses
as it retries; the analyzer prints the full per-capture device list with `--detail`.

---

## Table B — Secrets for reproduction (complete `<FILL>` before release)

| #   | Install code (hex, +CRC)     | Passcode (PIN → hex) | Negotiated link key (console) | Network key (seq-0)                   | How the key is obtained                        |
|-----|------------------------------|----------------------|-------------------------------|---------------------------------------|------------------------------------------------|
| C01 | — (global join)              | —                    | — (ZBA09 transport)           | `6b66303f2158495f37c03d7e98632b86`    | **recovered from the capture** under ZBA09     |
| C02 | — (well-known 0xFF)          | —                    | `<FILL>`                      | `<FILL>` (console)                    | TC/joiner console                              |
| C03 | `<FILL>`                     | —                    | `<FILL>`                      | `<FILL>` (console)                    | TC/joiner console; resistance proof uses code  |
| C04 | `<FILL>`                     | —                    | `<FILL>`                      | `<FILL>` (console)                    | TC/joiner console                              |
| C05 | —                            | 123456 → `0001E240`  | `<FILL>`                      | `<FILL>` (console)                    | TC/joiner console                              |
| C06 | `<FILL>` (wrong code)        | —                    | none (join fails)             | not transported                       | n/a — negative control                         |
| C07 | — (none presented)           | —                    | none (join fails)             | not transported                       | n/a — negative control                         |
| C08 | —                            | 999999 → `000F423F`  | none (join fails)             | not transported                       | n/a — negative control                         |
| C09 | `<FILL>`                     | —                    | `<FILL>`                      | `<FILL>` (console)                    | TC/joiner console                              |
| C10 | `<FILL>`                     | —                    | `<FILL>` (pre- and post-rotation) | `<FILL>` / `<FILL>` (console)     | TC console, both network keys                  |
| C11 | `<FILL>` (joiner 1) / `<FILL>` (joiner 2) | —       | `<FILL>` / `<FILL>`           | `<FILL>` (console)                    | TC console                                     |
| C12 | `<FILL>` (R23 side)          | —                    | `<FILL>` (R23 side)           | `658b4f30a7bf8af139ec5e0f2cc02567`    | **recovered from the capture** (legacy leak)   |
| C13 | `<FILL>` (R23 side)          | —                    | `<FILL>` (R23 side)           | `<FILL>` (R23 side, console)          | TC console; legacy joiner never admitted       |

Notes:
- C05 and C08 PINs are already stated in the paper; the others are `<FILL>`.
- C09 and C10 share PAN `0x5064` (same network, two sessions); C05 and C07 share `0x387e`.
- For C10 (key rotation) record both the pre- and post-rotation network keys.

---

## Reproducing each result

The tool auto-matches each key to the right network by MIC, so a single credentials
file can hold all keys. Create `creds.txt` (git-ignored) from the two example files:

```
# creds.txt  — real testbed values (never commit this file)
install_code  <FILL>                                   f4ce36beb374a371   # C03/C04/C09/C10/C11 …
passcode      0001E240                                                     # C05, PIN 123456
nwk_key       0x097a  6b66303f2158495f37c03d7e98632b86                     # C01 (also recoverable)
nwk_key       0x6469  658b4f30a7bf8af139ec5e0f2cc02567                     # C12 (also recoverable)
nwk_key       0x95d5  <FILL>                                               # C03 console key
# … one nwk_key line per PROTECTED PAN …
```

Then, per capture:

```bash
# Verdict only (no secrets needed):
python3 apps/offline/zigbee_trace_runner.py captures/C03_*.pcapng

# Full reproduction with decryption + crypto detail ([1]-[4] blocks, resistance proof):
python3 apps/offline/zigbee_trace_runner.py captures/C03_*.pcapng --creds creds.txt --detail

# All captures at once (summary matrix of Appendix A):
python3 apps/offline/zigbee_trace_runner.py -a captures/

# Online monitor over the captures in replay mode (no hardware):
python3 apps/online/zigbee_live_runner.py --demo ./captures --watch 16
```

Expected per-capture verdicts are pinned in `tests/test_live_runner.py`; run
`pytest -q tests/test_live_runner.py` to check the whole set reproduces.

---

## Before you publish this filled-in table

1. Confirm **no** value here is reused on a network you still operate (home, office,
   future deployment). If one is, rotate it on the real side first, or redact that row.
2. Confirm no install code belongs to a **real commercial device** (off its label/QR);
   all should be lab-generated test values.
3. Keep `creds.txt` / `install_codes.txt` / `network_keys.txt` git-ignored; only this
   manifest, with values you intend to publish, goes in the repo.
