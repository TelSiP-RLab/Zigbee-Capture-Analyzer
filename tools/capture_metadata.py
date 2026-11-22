#!/usr/bin/env python3
"""capture_metadata.py — print the recording metadata stored in each pcapng capture.

pcapng Section Header Blocks record the capture host's hardware and operating system
and the recording application (e.g. "Dumpcap (Wireshark) 4.6.4"); Interface Description
Blocks record the interface name and link type. This lets anyone verify, from the
released captures alone, which capture software and host OS produced each file.

Usage: python3 tools/capture_metadata.py captures/*.pcapng
"""
import os, struct, sys

SHB_OPTS = {2: "shb_hardware", 3: "shb_os", 4: "shb_userappl"}
IDB_OPTS = {2: "if_name", 3: "if_description", 12: "if_os"}

def options(body, start, names):
    out, o = {}, start
    while o + 4 <= len(body):
        code, length = struct.unpack_from("<HH", body, o); o += 4
        if code == 0:
            break
        if code in names:
            out[names[code]] = body[o:o + length].decode("utf-8", "replace")
        o += (length + 3) & ~3
    return out

def metadata(path):
    data = open(path, "rb").read()
    if data[:4] != b"\x0a\x0d\x0d\x0a":
        return {"error": "not a pcapng file"}
    off, shb, idb = 0, {}, {}
    while off + 12 <= len(data):
        btype, blen = struct.unpack_from("<II", data, off)
        if blen < 12:
            break
        body = data[off + 8: off + blen - 4]
        if btype == 0x0A0D0D0A and not shb:
            shb = options(body, 16, SHB_OPTS)
        elif btype == 1 and not idb:
            idb = options(body, 8, IDB_OPTS)
            idb["linktype"] = struct.unpack_from("<H", body, 0)[0]
        if shb and idb:
            break
        off += blen
    return {**shb, **idb}

def main(paths):
    for p in paths:
        m = metadata(p)
        print(os.path.basename(p))
        for k in ("shb_userappl", "shb_os", "shb_hardware", "if_name", "linktype"):
            if k in m:
                print("    %-13s: %s" % (k, m[k]))

if __name__ == "__main__":
    main(sys.argv[1:] or sys.exit(__doc__))
