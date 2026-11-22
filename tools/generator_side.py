#!/usr/bin/env python3
"""generator_side.py — curve/twist side of the R23.2 Annex J.1.4 SPEKE generator.

Computes G = H*(PSK) for a configured secret and reports whether G (and hence every
public point derived from it) lies on Curve25519 or on its quadratic twist.

Convention (same as examples/passcode_census.py):
  method 0x02 (SHA-256):   x = SHA-256(PSK), octet 0 set to 0x09
  method 0x01 (AES-MMO):   x = AES-MMO(PSK) || AES-MMO(PSK)
  then bit 255 cleared, x read little-endian, reduced mod p = 2^255 - 19;
  side = curve if f(x) = x^3 + 486662 x^2 + x is a quadratic residue mod p, else twist.

PSK processing (--processing):
  raw  (default)  install code: the 16-octet code itself; passcode: zero-extended to 16 octets
  mmo             install code: AES-MMO(code || CRC-16/X-25); passcode: AES-MMO of the 16-octet form

Examples:
  python3 generator_side.py --install-code 11111111111111111111111111111111 --method 2
  python3 generator_side.py --passcode 0001E240 --method 2
  python3 generator_side.py --well-known --method 2
  python3 generator_side.py --point <32-byte hex public point>   # side of an observed point
"""
import argparse, hashlib, struct, sys
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:
    sys.exit("needs the 'cryptography' package: pip install cryptography")

P = 2**255 - 19

def side_of_x(xbytes):
    b = bytearray(xbytes); b[31] &= 0x7F
    x = int.from_bytes(b, "little") % P
    f = (x * x * x + 486662 * x * x + x) % P
    if f == 0:
        return "degenerate"
    return "curve" if pow(f, (P - 1) // 2, P) == 1 else "twist"

def aes_mmo(msg):
    h = b"\x00" * 16; n = len(msg); p = bytearray(msg) + b"\x80"
    while len(p) % 16: p += b"\x00"
    if (len(p) - n - 1) < 2: p += b"\x00" * 16
    p[-2] = (n * 8 >> 8) & 0xFF; p[-1] = (n * 8) & 0xFF
    for i in range(0, len(p), 16):
        m = bytes(p[i:i + 16])
        e = Cipher(algorithms.AES(h), modes.ECB()).encryptor()
        c = e.update(m) + e.finalize()
        h = bytes(a ^ b for a, b in zip(c, m))
    return h

def crc16_x25(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return (crc ^ 0xFFFF) & 0xFFFF

def generator_side(psk, method):
    if method == 2:
        x = bytearray(hashlib.sha256(psk).digest()); x[0] = 0x09
    elif method == 1:
        h = aes_mmo(psk); x = h + h
    else:
        raise ValueError("method must be 1 (AES-MMO-128) or 2 (SHA-256)")
    return side_of_x(bytes(x))

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--install-code", help="16-octet install code body (hex, without CRC)")
    g.add_argument("--passcode", help="passcode as configured (hex, e.g. 0001E240 for PIN 123456)")
    g.add_argument("--well-known", action="store_true", help="ZigBeeAlliance18 (selector 0xFF)")
    g.add_argument("--point", help="observed 32-byte Curve25519 public point (hex)")
    ap.add_argument("--method", type=int, default=2, help="1 = AES-MMO-128, 2 = SHA-256 (default)")
    ap.add_argument("--processing", choices=("raw", "mmo"), default="raw")
    ap.add_argument("--pad", choices=("right", "left"), default="right", help="passcode zero-extension side")
    a = ap.parse_args()
    if a.point:
        print(side_of_x(bytes.fromhex(a.point))); return
    if a.well_known:
        psk = b"ZigBeeAlliance18"
    elif a.install_code:
        code = bytes.fromhex(a.install_code)
        psk = code if a.processing == "raw" else aes_mmo(code + struct.pack("<H", crc16_x25(code)))
    else:
        pc = bytes.fromhex(a.passcode)
        ext = pc + b"\x00" * (16 - len(pc)) if a.pad == "right" else b"\x00" * (16 - len(pc)) + pc
        psk = ext if a.processing == "raw" else aes_mmo(ext + struct.pack("<H", crc16_x25(ext)))
    print(generator_side(psk, a.method))

if __name__ == "__main__":
    main()
