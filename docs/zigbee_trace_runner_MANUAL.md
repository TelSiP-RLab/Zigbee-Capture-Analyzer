# Zigbee Trace Runner — User Manual

`zigbee_trace_runner.py` is a small command-line tool that reads Zigbee radio
captures and tells you, for each one, **whether the network key is exposed to a
passive eavesdropper or protected** — and a lot of useful detail besides. It
never touches the network: it only reads capture files you already have.

---

## 1. What it does, in plain terms

You give it a `.pcap`/`.pcapng` capture of a Zigbee network joining or running.
For every capture it answers one headline question and fills in the context:

> *If someone just listened to the air, could they read this network's traffic?*

- **Legacy "global key" joins** (Zigbee 3.0 under the public `ZigBeeAlliance09`
  key) → the tool **recovers the network key straight from the capture**.
- **Modern R23 "DLK" joins** (Dynamic Link Key over SPEKE/Curve25519) → the key
  is **sealed** and the tool shows it cannot be recovered, even with the correct
  install code.
- **Mixed networks** where one legacy device is present → it flags the
  **mixed exposure** (MIXED-EXPOSED): the legacy device leaks the shared key that also unlocks the
  modern devices.

It also pulls out the channel, PAN ID, the list of devices, whether the key was
rotated, whether frame counters look safe, and — if you give it the key or it
recovers one — it decrypts the traffic and tells you what the devices were doing.

---

## 2. What you need

- **Python 3** (3.8 or newer).
- One Python package: **`cryptography`**.
  ```
  pip install cryptography
  ```
- Your capture files (`.pcap` or `.pcapng`). Captures from the Nordic/TI 802.15.4
  sniffers (IEEE 802.15.4 TAP format) work out of the box; plain 802.15.4 and
  NOFCS formats are auto-detected too.

No Wireshark, tshark, or Scapy required.

---

## 3. Quick start

From the repository root (https://github.com/TelSiP-RLab/Zigbee-Capture-Analyzer), run it on a folder of captures:

```
python3 apps/offline/zigbee_trace_runner.py captures/
```

It lists the capture files it found and asks which to analyse — type a few
numbers (`1,3`) or just `a` to do them all.

Prefer to skip the menu?

```
python3 apps/offline/zigbee_trace_runner.py -a               # analyse every capture in this folder
python3 apps/offline/zigbee_trace_runner.py my_capture.pcapng # just one file
python3 apps/offline/zigbee_trace_runner.py /path/to/folder   # a different folder
python3 apps/offline/zigbee_trace_runner.py *.pcapng          # a list you choose
```

---

## 4. Command-line options

| Option | What it does |
|---|---|
| *(no option)* | Scan the current folder and let you pick files, or `a` for all. |
| `-a`, `--all` | Analyse every capture found, no prompt. |
| `--detail` | Add the per-capture crypto block (points, PSK, MIC test — see §6). |
| `--tlv` | Decode and tabulate the R23 key-negotiation TLVs (method/selector Node TLV, Curve25519 public-point TLVs, Fragmentation Parameters). |
| `--creds FILE` | Use a credentials file (install codes, passcodes, keys). Turns on `--detail`. |
| `--nwk-key HEX` | Decrypt with a network key you already know (full traffic report). |
| `--tclk HEX` | Try an extra Trust Center link key (for non-default networks). |
| `--verbose` | Extra per-frame detail. |

---

## 5. Reading the main output

For each capture you get a short block. The important line is the **VERDICT**:

| Verdict | Meaning |
|---|---|
| **RECOVERED** | The network key was lifted from the capture using only public keys — the network is exposed (a legacy/global-key join). |
| **PROTECTED** | A key was delivered but it is sealed under a negotiated link key — a passive listener cannot get it (a healthy R23 DLK join). |
| **MIXED-EXPOSED** | Both happen in one network: a legacy device leaks the shared key that also unlocks the modern devices. |
| **NEG-CONTROL** | The join never completed, so no key was ever sent (e.g. a wrong or missing credential). |
| **UNKNOWN** | A sealed Transport-Key with no DLK negotiation seen (e.g. a Zigbee 3.0 install-code join), so the tool does not claim DLK protection. |

The other lines tell you: the **channel** and **PAN**, the **devices** seen
(short address ↔ long EUI-64), whether **key rotation** happened, and the
**frame-counter posture**: counters are tracked per network, device and key
sequence (the same rule as the live tool); a drop to 0 is reported as a **reset**
(usually a reboot) and any other drop of more than 4 as a **rollback** (a possible
replay), and — when a key
is available — the **application traffic** (which clusters, how many On/Off
toggles, and whether the app frames added their own APS encryption).

At the end of a multi-file run you get a one-line-per-file **summary table**.

---

## 6. The detail block (`--detail` / `--creds`)

With `--detail` the tool prints a four-step crypto walkthrough per capture:

- **[1] Base secret** — which secret type the join used (well-known / install
  code / passcode), read from the air. If you supply the install code or
  passcode, it shows the derived pre-shared key (and checks the install-code CRC).
- **[2] Curve25519 points** — the public key-exchange points A and B taken from
  the capture, and a note that the shared secret **Z cannot be recovered**
  (that's the security property, not a tool limitation).
- **[3] Dynamic link key** — not recoverable from a passive capture, unless you
  supply it from the device console (then it's shown and verified).
- **[4] MIC test** — the actual check: for a legacy join it recovers and prints
  the network key; for a DLK join it reports **SEALED**, and if you supplied the
  correct install code/passcode it adds a **PSK-alone check**: the right secret,
  and keys derived from it, still can't open the key, because the protecting key
  also depends on the ephemeral exchange. This is a consistency check on the
  sealing, not a test of resistance to offline password guessing (which concerns
  active attackers).

Nothing here is invented: every value is read from the file, derived from a
credential you supplied, or honestly marked "not recoverable."

---

## 7. The credentials file

A plain text file, one entry per line (`#` starts a comment). Give it with
`--creds yourfile.txt`. All fields are optional — add only what you have.

```
# install code (16-byte body, or the full 18-byte code with its CRC)
install_code  11111111111111111111111111111111   f4ce36beb374a371

# passcode (the PIN as hex bytes)
passcode      0001E240

# a network key you already know, for full decryption
nwk_key       0x2A91  00112233445566778899AABBCCDDEEFF

# a negotiated link key from the device console, to verify a DLK key
link_key      f4ce36beb374a371  <16-byte hex>
```

Tips:
- **Install codes** unlock the derived-PSK display and the PSK-alone check.
- **Network keys** unlock full traffic decryption. The tool **auto-matches** each
  key to the right capture by trying it, so the PAN label doesn't have to be exact.
- A **link key** (if you can read it from the console) lets the tool verify a DLK
  key directly — the one thing a passive capture alone can't do.

---

## 8. Worked examples

Analyse everything in a folder and get the summary:
```
python3 apps/offline/zigbee_trace_runner.py -a
```

Full crypto detail using your real credentials:
```
python3 apps/offline/zigbee_trace_runner.py -a --creds credentials_lab.txt
```

Decrypt one capture whose key you know:
```
python3 apps/offline/zigbee_trace_runner.py captures/C11_R23_MultiClient_TwoJoiners_InstallCode.pcapng --nwk-key 00112233445566778899AABBCCDDEEFF
```

Audit a third-party capture that uses a custom Trust Center key:
```
python3 apps/offline/zigbee_trace_runner.py foreign.pcapng --tclk <16-byte hex>
```

---

## 9. What it can and can't do

**It can**
- Recover the network key from legacy / global-key joins, from the capture alone.
- Prove a DLK join is sealed, and that the secret-holder still can't open it.
- Decrypt full traffic when you supply or it recovers the key.
- Read channel, PAN, devices, rotation, counters, and app-layer security.
- Run on captures from other networks and other sniffer formats.

**It can't** (by design, not by limitation)
- Recover a DLK session's link key or the SPEKE shared secret from a passive
  capture — that needs a private value never sent over the air.
- Decrypt DLK application traffic without the network key (supply it via `--creds`
  or `--nwk-key` if you have it).
- Attack anything — it is strictly a read-only analyzer.

---

## 10. Troubleshooting

- **"needs the 'cryptography' package"** → `pip install cryptography`.
- **"No .pcap/.pcapng files found"** → run it in the folder with your captures, or
  pass the folder/file path.
- **A DLK capture shows SEALED and no traffic** → that's correct; add the network
  key with `--creds` (`nwk_key …`) or `--nwk-key` to decrypt the traffic.
- **PAN looks wrong** → the headline PAN is read from the first frame and can be a
  stray value; the network key that actually decrypts the capture is the reliable
  identifier.
