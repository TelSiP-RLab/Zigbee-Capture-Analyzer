#!/usr/bin/env python3
"""Curve/twist census of the R23.2 Annex J SPEKE generator over all six-digit passcodes.

Method (as stated in Section 6.1 of the paper):
  * each passcode 000000..999999 is serialized as its unsigned 32-bit big-endian integer
    (e.g. 123456 -> 00 01 E2 40);
  * H = SHA-256 over those four octets; H* fixes the first output octet (the least
    significant octet of the little-endian x-coordinate) to 0x09 (Annex J.1.4);
  * the 32 octets are read as a little-endian integer, bit 255 is cleared (X25519
    convention) and the result is reduced modulo p = 2^255 - 19;
  * x lies on Curve25519 when f(x) = x^3 + 486662 x^2 + x is a quadratic residue mod p
    (Legendre symbol +1) and on the quadratic twist when it is a non-residue (-1).
Degenerate cases (x = 0 or f(x) = 0) are counted separately.

Usage: python3 passcode_census.py [N]   (N defaults to 1,000,000)
"""
import hashlib, math, sys

P = 2**255 - 19
A = 486662
E = (P - 1) // 2

def generator_x(passcode: int) -> int:
    h = bytearray(hashlib.sha256(passcode.to_bytes(4, "big")).digest())
    h[0] = 0x09
    x = int.from_bytes(h, "little") & ((1 << 255) - 1)
    return x % P

def side(x: int) -> str:
    if x == 0:
        return "degenerate"
    f = (x * x % P * x + A * x % P * x + x) % P
    if f == 0:
        return "degenerate"
    return "curve" if pow(f, E, P) == 1 else "twist"

def main() -> None:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 1_000_000
    counts = {"curve": 0, "twist": 0, "degenerate": 0}
    for pc in range(n):
        counts[side(generator_x(pc))] += 1
    m = counts["curve"] + counts["twist"]
    z = (counts["curve"] - m / 2) / math.sqrt(m / 4)
    print("passcodes      : %d" % n)
    print("curve          : %d (%.3f%%)" % (counts["curve"], 100 * counts["curve"] / m))
    print("twist          : %d (%.3f%%)" % (counts["twist"], 100 * counts["twist"] / m))
    print("degenerate     : %d" % counts["degenerate"])
    print("z (curve share): %+.2f" % z)

if __name__ == "__main__":
    main()
