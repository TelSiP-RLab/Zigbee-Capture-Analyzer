#!/usr/bin/env python3
"""Reproduce Table A2 of the paper: curve/twist side of the Annex J.1.4 generator
predicted from the published lab secrets (docs/lab_install_codes.txt) under two
processings of the configured secret, against the side observed in the captures.

The observed side is computed here from the Curve25519 public points decoded from
each capture, so the check needs only the released files.

Usage: python3 tools/reproduce_table_a2.py
"""
import glob, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "tools"))
from zbsec import engine as E                     # noqa: E402
import generator_side as G                        # noqa: E402

A  = "7275A2AEAD7D1C96B80E6DC87EEDC4FF"   # install code A (joiner 1)
B  = "AD08B1566625C8A78E65E7046936F45A"   # install code B (joiner 2)
W  = "8D75A2AEAD7D1C96B80E6DC87EEDC4FF"   # wrong code at the TC in C06
EUI_J1, EUI_J2, EUI_TC = "f4ce36beb374a371", "f4ce36af7ea00f2f", "f4ce36118420e086"

def psk(kind, value, processing):
    import struct
    if kind == "wk":
        return b"ZigBeeAlliance18"
    raw = bytes.fromhex(value)
    if kind == "pc":
        raw = raw + bytes(16 - len(raw))
    if processing == "raw":
        return raw
    return G.aes_mmo(raw + struct.pack("<H", G.crc16_x25(raw)))

def observed(cap, eui):
    p = glob.glob(os.path.join(ROOT, "captures", cap + "_*.pcapng"))[0]
    frames, _ = E.read_capture(p)
    sides = {G.side_of_x(bytes.fromhex(pt)) for e, pt in E.decode_tlvs(frames)["points"] if e == eui}
    return "/".join(sorted(sides)) or "?"

ROWS = [  # label, capture, device EUI, secret kind, value, method
    ("C02 both",          "C02", EUI_J1, "wk", None,       2),
    ("C03 both",          "C03", EUI_J1, "ic", A,          2),
    ("C04 both (0x01)",   "C04", EUI_J1, "ic", A,          1),
    ("C05 both",          "C05", EUI_J1, "pc", "0001E240", 2),
    ("C06 joiner",        "C06", EUI_J1, "ic", A,          2),
    ("C06 Trust Center",  "C06", EUI_TC, "ic", W,          2),
    ("C08 joiner",        "C08", EUI_J1, "pc", "0001E240", 2),
    ("C08 Trust Center",  "C08", EUI_TC, "pc", "000F423F", 2),
    ("C11 second joiner", "C11", EUI_J2, "ic", B,          2),
]

def main():
    ok = {"raw": 0, "mmo": 0}; n = {"raw": 0, "mmo": 0}
    print("%-19s %-9s %-9s %-14s" % ("capture/device", "observed", "raw PSK", "AES-MMO PSK"))
    for label, cap, eui, kind, val, method in ROWS:
        obs = observed(cap, eui)
        pr = {}
        for proc in ("raw", "mmo"):
            if kind == "wk" and proc == "mmo":
                pr[proc] = "-"; continue
            pr[proc] = G.generator_side(psk(kind, val, proc), method)
            n[proc] += 1; ok[proc] += (pr[proc] == obs)
        mark = lambda s: s + ("" if s in ("-", obs) else " x")
        print("%-19s %-9s %-9s %-14s" % (label, obs, mark(pr["raw"]), mark(pr["mmo"])))
    print("agreement: raw %d of %d, AES-MMO %d of %d" % (ok["raw"], n["raw"], ok["mmo"], n["mmo"]))

if __name__ == "__main__":
    main()
