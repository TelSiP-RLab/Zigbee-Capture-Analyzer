# Testbed and Study Outcomes

This document records the testbed used to produce the twelve classification captures (C01–C12) and the
mitigation capture (C13)
and the outcomes obtained from them with `zigbee_trace_runner.py`. It is the
reproducibility companion to the paper: every verdict below is what the tool reports
from the capture, not an assumption.

> **Scope.** PHY and network (NWK) layer only. Application-layer APS encryption under
> an application link key is an additional, independent layer and is **out of scope**
> of this study.

---

## 1. Testbed

| Role | Device | EUI-64 (OUI) | Stack |
|---|---|---|---|
| Trust Center / coordinator (R23) | Nordic nRF | `f4:ce:36:11:84:20:e0:86` (Nordic) | Zigbee R23, DLK |
| Joiner 1 ("lamp") | Nordic nRF54L15 | `f4:ce:36:be:b3:74:a3:71` (Nordic) | Zigbee R23, DLK |
| Joiner 2 ("client 2") | Nordic nRF54L15 | `f4:ce:36:af:7e:a0:0f:2f` (Nordic) | Zigbee R23, DLK / legacy |
| Coordinator (legacy) | Espressif ESP32 | `98:a3:16:ff:fe:8f:55:1c` (Espressif) | Zigbee 3.0, global key |
| Joiner (legacy) | Espressif ESP32 | `98:a3:16:ff:fe:8f:55:10` (Espressif) | Zigbee 3.0, global key |

- **Sniffer:** IEEE 802.15.4 sniffer (nRF52840 + nRF Sniffer for 802.15.4). See
  `docs/hardware_setup.md`.
- **Channels:** the legacy join was captured on channel 13; all R23 runs on channel 16.
- **Public constants used by the analysis:** `ZigBeeAlliance09`
  (`5A6967426565416C6C69616E63653039`, legacy global TCLK) and `ZigBeeAlliance18`
  (`5A6967426565416C6C69616E63653138`, R23 anonymous well-known PSK).

> **Note on PAN IDs.** PAN IDs were reused across network re-formations, so the
> headline PAN printed for a capture is not a reliable network identifier. The
> **network key that actually decrypts the capture** (recovered or supplied) is the
> authoritative identifier, which is why the tool auto-matches keys by MIC.

---

## 2. Experimental matrix

Controlled variables per capture: the pre-shared-secret **selector**
(0xFF well-known · 0x01 install code · 0x02 passcode) and the DLK **negotiation
method** (0x01 AES-MMO-128 · 0x02 SHA-256). Verdict column is the tool's output.

| # | Capture (scenario) | Ch | Selector | Method | Verdict | Network key |
|---|---|---|---|---|---|---|
| C01 | Legacy Zigbee 3.0 join | 13 | — (global ZBA09) | — | **RECOVERED** | `6b66303f2158495f37c03d7e98632b86` (from capture) |
| C02 | R23 DLK, well-known PSK | 16 | 0xFF | 0x02 SHA-256 | **PROTECTED** | SEALED |
| C03 | R23 DLK, install code | 16 | 0x01 | 0x02 SHA-256 | **PROTECTED** | SEALED |
| C04 | R23 DLK, install code | 16 | 0x01 | 0x01 AES-MMO | **PROTECTED** | SEALED |
| C05 | R23 DLK, passcode | 16 | 0x02 | 0x02 SHA-256 | **PROTECTED** | SEALED |
| C06 | Wrong install code | 16 | 0x01 | 0x02 | **NEG-CONTROL** | not transported |
| C07 | No install code registered | 16 | 0x01 | 0x02 | **NEG-CONTROL** | not transported |
| C08 | Wrong passcode | 16 | 0x02 | 0x02 | **NEG-CONTROL** | not transported |
| C09 | Frame-counter reset | 16 | 0x01 | 0x02 | **PROTECTED** | SEALED |
| C10 | Network-key rotation | 16 | 0x01 | 0x02 | **PROTECTED** | SEALED |
| C11 | Multi-client (two joiners) | 16 | 0x01 | 0x02 | **PROTECTED** | SEALED |
| C12 | Mixed 3.0 + R23 (legacy admission) | 16 | mixed | — | **MIXED-EXPOSED** | `658b4f30a7bf8af139ec5e0f2cc02567` (from capture) |
| C13 | Mixed 3.0 + R23, TC refuses legacy (mitigation) | 16 | mixed | — | **PROTECTED** | SEALED; not transported to the legacy joiner |

"SEALED" = the network key is delivered but under a negotiated link key, and is not
recoverable from the passive capture. The DLK link keys and the sealed network keys
are **not** published here; they are lab-console values with no bearing on the public
finding (that they cannot be obtained passively).

---

## 3. Outcomes

**O1 — Legacy commissioning exposes the network key.**
In the Zigbee 3.0 join (C01) the Transport-Key command is protected only by the public
`ZigBeeAlliance09` key, so the network key is recoverable by any passive listener. The
tool recovers `6b66…2b86` from the capture alone and decrypts all subsequent traffic.

**O2 — R23 DLK commissioning seals the network key.**
Across all three pre-shared-secret selectors (well-known 0xFF, install code 0x01,
passcode 0x02) and both negotiation methods (AES-MMO 0x01, SHA-256 0x02), the network
key is delivered under a per-join link key negotiated by SPEKE over Curve25519
(C02–C05). Neither the link key nor the network key is passively recoverable: deriving
the shared secret from the observed public points A and B is the Computational
Diffie–Hellman problem. Verdict **PROTECTED** in every case.

**O3 — Negative controls confirm the mechanism.**
A wrong install code (C06), an unregistered install code (C07), and a wrong passcode
(C08) each prevent the joiner from completing commissioning: no usable key is
transported to it (**NEG-CONTROL**). This rules out the alternative explanation that
the key is merely "not seen" for incidental reasons — it is the credential check that
gates key delivery.

**O4 — Operational mechanics under R23.**
- *Frame-counter reset (C09):* both devices' counters start from 0, consistent with the
  reset having been triggered before recording began, and then rise monotonically; because
  the drop precedes the capture, neither tool reports a reset event within it, and the
  capture remains PROTECTED. Both tools apply the same rule (per network, device and key
  sequence: a drop to 0 is a reset, any other drop of more than 4 is a rollback).
- *Key rotation (C10):* the network key is rotated via an APS Switch-Key performed
  **under the current key**. An observer who already holds the key follows the rotation
  — i.e., rotation gives **no forward secrecy** against such an observer.
- *Multi-client (C11):* two joiners commission into the same network; both remain
  sealed.

**O5 — Legacy admission undermines R23's hardened establishment.**
In a mixed network (C12) a single legacy 3.0 joiner causes the shared network key to be
distributed under the public global key. That key (`658b…2567`, recovered from the
capture) then decrypts the R23 devices on the same network as well. R23's strengthened
key establishment is only as strong as the weakest participant admitted to the network.

**O6 — The exposure is prevented by Trust Center admission policy.**
In C13 the Trust Center requires a link-key update of every joiner (the stack default,
legacy-device support not enabled). The legacy joiner (R22 behavior, global key
`ZigBeeAlliance09`, no install code) made six rejoin attempts, captured under three short addresses,
over 272 s but is never admitted: it sends no encrypted network frames and no key is
recoverable from the capture, while the R23 device joins via DLK and operates normally.
The coordinator log confirms the cause (legacy joiner: authorization status 1, network
key not sent; R23 device: status 0) — see `docs/C13_authorization_log_excerpt.txt`. A passive
capture alone cannot tell a policy refusal from another failed join; the logs do.

**O7 — Layer boundary.**
All of the above is at the PHY/NWK layer. Application-layer APS encryption (out of
scope) is an independent layer that the network key alone does not open; its presence
or absence does not change the commissioning-layer findings above.

---

## 4. Reproducing these outcomes

Run the offline analyzer (`zigbee_trace_runner.py`) over the capture files:

```
# from the capture alone (legacy + mixed-exposed recover; DLK stays sealed)
python3 apps/offline/zigbee_trace_runner.py captures/*.pcapng

# with lab credentials, to also decrypt the sealed R23 traffic (keys you hold)
python3 apps/offline/zigbee_trace_runner.py captures/*.pcapng --creds network_keys.txt
```

The full reference run is saved as the sample output file
`samples/sample_output_zigbee_trace_runner.txt`.
