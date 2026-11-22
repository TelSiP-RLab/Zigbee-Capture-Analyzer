#!/usr/bin/env python3
"""
zigbee_trace_runner.py  —  Passive Zigbee commissioning-security trace analyzer
================================================================================
Opens IEEE 802.15.4 / Zigbee captures (.pcap/.pcapng) and, for each, performs a
GENUINE passive analysis — real decryptions, no fabricated or inferred results.

For every capture it reports:
  * Capture metadata : channel, PAN ID, duration, frame/packet counts
  * Device roster    : short-address <-> EUI-64 map (coordinator / routers / EDs)
  * Commissioning    : R23 DLK relay / key-negotiation vs legacy global-key join
  * Transport-Keys   : each network-key delivery, and whether it is
        RECOVERED  (decrypts under the PUBLIC ZigBeeAlliance09 key -> exposed), or
        PROTECTED  (sealed under a SPEKE-negotiated link key -> confidential)
  * Key lifecycle    : network-key sequence numbers, APS Switch-Key (rotation)
  * Frame counters   : per-device span + ROLLBACK detection (replay posture)
  * Application layer : when a network key is recovered or supplied (--nwk-key),
                        decrypts NWK traffic and summarises clusters / On-Off
                        toggles and whether application frames used APS security
                        (data-plane isolation posture)
  * Verdict          : RECOVERED / PROTECTED / MIXED-EXPOSED / NEG-CONTROL

With --detail (and optionally --creds FILE), a per-capture crypto block is printed:
  [1] base secret mode and, from supplied credentials, the derived PSK (install
      code via AES-MMO with CRC check, or passcode);
  [2] the Curve25519 public points A/B read from the capture and their uniqueness
      (SPEKE secret Z is reported as NOT RECOVERABLE — it needs a private scalar);
  [3] the Dynamic Link Key (NOT RECOVERABLE passively, or displayed+verified if a
      console link key is supplied via --creds);
  [4] MIC verification of the Transport-Key: recovered under a public key for a
      legacy join; SEALED for a DLK join, with a PSK-ALONE CHECK when the correct
      install code/passcode is supplied and still fails (the protecting key also
      depends on the ephemeral exchange; this is not an offline-guessing test).
Nothing in this block is fabricated: values are read, derived from supplied
credentials, or reported as not recoverable.

A final SUMMARY table is printed when more than one capture is analysed.

CREDENTIALS FILE (--creds FILE), one per line, '#' comments:
    install_code  11111111111111111111111111111111        # 16-byte code (CRC optional)
    passcode      4142434445464748494A4B4C4D4E4F50
    nwk_key       0x15C2  5dcaa927d63bb1f6cc78ec721bc82fb6 # per-PAN, for full decrypt
    link_key      f4ce36beb374a371  <16-byte hex>         # console negotiated key, to verify [3]/[4]

USAGE
    python3 zigbee_trace_runner.py                 # scan current dir, pick files or 'a'=all
    python3 zigbee_trace_runner.py -a              # scan current dir, batch-test ALL
    python3 zigbee_trace_runner.py file.pcapng     # one file
    python3 zigbee_trace_runner.py /path/to/dir    # scan a directory
    python3 zigbee_trace_runner.py *.pcapng        # explicit list
  Optional:
    --detail        print the per-capture [1]-[4] crypto block (points, PSK, MIC)
    --creds FILE    credentials file (install codes/passcodes/keys); implies --detail
    --tclk HEX      extra Trust Center Link Key to try (non-default networks)
    --nwk-key HEX   known network key: decrypt + report application traffic
    --verbose       per-frame detail
Needs only the 'cryptography' package. Auto-detects linktype (plain/TAP/NOFCS).
"""
import os, sys, struct, glob

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
except ImportError:
    sys.exit("This tool needs the 'cryptography' package:  pip install cryptography")

# ---------------------------------------------------------------- ZBA09 keys
def aes_enc(key, blk):
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor(); return e.update(blk) + e.finalize()
def aes_mmo(msg):
    H = b"\x00"*16; n = len(msg); p = bytearray(msg) + b"\x80"
    while len(p) % 16: p += b"\x00"
    if (len(p)-n-1) < 2: p += b"\x00"*16
    p[-2] = (n*8 >> 8) & 0xFF; p[-1] = (n*8) & 0xFF
    for i in range(0, len(p), 16):
        M = bytes(p[i:i+16]); H = bytes(a^b for a,b in zip(aes_enc(H,M),M))
    return H
def keyed_hash(key, inp):
    ip = bytes(16*[0x36]); op = bytes(16*[0x5c])
    inner = aes_mmo(bytes(a^b for a,b in zip(key,ip)) + bytes([inp]))
    return aes_mmo(bytes(a^b for a,b in zip(key,op)) + inner)
ZBA09 = bytes.fromhex("5a6967426565416c6c69616e63653039")
def _tag(k): return "ZBA09" if k == ZBA09 else "TCLK"
def transport_load_keys(tclk):
    return [("%s-transport"%_tag(tclk), keyed_hash(tclk,0x00)),
            ("%s-load"%_tag(tclk),      keyed_hash(tclk,0x02)),
            ("%s-raw"%_tag(tclk),       tclk)]
TK_KEYTYPE = {0:"TC_MASTER",1:"STANDARD_NWK",2:"APP_MASTER",3:"APP_LINK",4:"TC_LINK",5:"HIGH_SEC_NWK"}

# ---------------------------------------------------------------- capture reader
LT_TAP, LT_WITHFCS, LT_NOFCS = 283, 195, 230
def _tap_channel(pd):
    """extract channel from an IEEE 802.15.4 TAP header (TLV type 3), else None."""
    if len(pd) < 4: return None
    tlen = struct.unpack_from("<H", pd, 2)[0]
    o = 4
    while o + 4 <= tlen:
        ttype, tl = struct.unpack_from("<HH", pd, o); o += 4
        if ttype == 3 and tl >= 3:      # Channel Assignment: channel(u16)+page(u8)
            return struct.unpack_from("<H", pd, o)[0]
        o += (tl + 3) & ~3
    return None

def read_capture(path):
    """Return (frames, meta). frames: list of dict(ts, channel, f=MAC frame bytes)."""
    data = open(path, "rb").read(); out = []
    if data[:4] == b"\x0a\x0d\x0d\x0a":                         # PCAPNG
        off, lt_by_if, tsres = 0, {}, {}
        n = len(data)
        while off+12 <= n:
            bt, bl = struct.unpack_from("<II", data, off)
            if bl < 12 or off+bl > n: break
            body = data[off+8:off+bl-4]
            if bt == 1:
                lt_by_if[len(lt_by_if)] = struct.unpack_from("<H", body, 0)[0]
            elif bt == 6:
                iface = struct.unpack_from("<I", body, 0)[0]
                tsh, tsl, cl = struct.unpack_from("<III", body, 4)
                out.append((lt_by_if.get(iface, LT_TAP), (tsh<<32)|tsl, body[20:20+cl]))
            elif bt == 3:
                cl = struct.unpack_from("<I", body, 0)[0]
                out.append((lt_by_if.get(0, LT_TAP), 0, body[4:4+cl]))
            off += bl
    elif data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"): # PCAP
        endian = "<" if data[:4]==b"\xd4\xc3\xb2\xa1" else ">"
        lt = struct.unpack_from(endian+"I", data, 20)[0]
        off, n = 24, len(data)
        while off+16 <= n:
            ts_s, ts_u, incl, orig = struct.unpack_from(endian+"IIII", data, off); off += 16
            if off+incl > n: break
            out.append((lt, ts_s*1_000_000+ts_u, data[off:off+incl])); off += incl
    else:
        raise ValueError("unknown capture magic %s" % data[:4].hex())
    frames = []; channel = None
    for lt, ts, pd in out:
        ch = None
        if lt == LT_TAP:
            ch = _tap_channel(pd)
            if len(pd) >= 4:
                tlen = struct.unpack_from("<H", pd, 2)[0]
                pd = pd[tlen:] if 4 <= tlen <= len(pd) else pd
        elif lt == LT_WITHFCS and len(pd) >= 2:
            pd = pd[:-2]
        if ch is not None: channel = ch
        frames.append(dict(ts=ts, channel=ch, f=pd))
    span = 0
    tss = [fr["ts"] for fr in frames if fr["ts"]]
    if tss: span = (max(tss)-min(tss))/1e6
    return frames, dict(channel=channel, span=span)

# ---------------------------------------------------------------- 802.15.4/NWK/APS
def parse_mac(f):
    if len(f) < 3: return None
    fc = struct.unpack_from("<H", f, 0)[0]
    ftype = fc & 0x7; panc=(fc>>6)&1; dm=(fc>>10)&3; sm=(fc>>14)&3
    off = 3; dpan=None; euis=[]
    if dm:
        dpan = struct.unpack_from("<H", f, off)[0]; off += 2
        if dm==2: off += 2
        elif dm==3: euis.append(f[off:off+8]); off += 8
    if sm:
        if not panc: off += 2
        if sm==2: off += 2
        elif sm==3: euis.append(f[off:off+8]); off += 8
    return dict(ftype=ftype, dpan=dpan, hdrlen=off, payload=f[off:], euis=euis)

def parse_nwk(p):
    if len(p) < 8: return None
    fcf = struct.unpack_from("<H", p, 0)[0]
    ftype=fcf&3; mcast=(fcf>>8)&1; secure=(fcf>>9)&1; srcrt=(fcf>>10)&1
    dsti=(fcf>>11)&1; srci=(fcf>>12)&1
    ddst = struct.unpack_from("<H", p, 2)[0]; dsrc = struct.unpack_from("<H", p, 4)[0]
    off = 8; dieee=sieee=None
    if dsti: dieee=p[off:off+8]; off += 8
    if srci: sieee=p[off:off+8]; off += 8
    if mcast: off += 1
    if srcrt:
        if off >= len(p): return None
        rc = p[off]; off += 2 + 2*rc
    return dict(ftype=ftype, secure=secure, ddst=ddst, dsrc=dsrc,
                dieee=dieee, sieee=sieee, hdrlen=off, rest=p[off:])

def parse_nwk_aux(rest):
    if len(rest) < 5: return None
    sc = rest[0]; extn=(sc>>5)&1; keyid=(sc>>3)&3; off=1
    fc = struct.unpack_from("<I", rest, off)[0]; off += 4
    src=None; keyseq=None
    if extn: src=rest[off:off+8]; off += 8
    if keyid==1: keyseq=rest[off]; off += 1
    return dict(sc=sc, extn=extn, keyid=keyid, fc=fc, src=src, keyseq=keyseq, hdrlen=off)

def nwk_decrypt(p, nwk_hdrlen, aux, key):
    so = nwk_hdrlen; sc=p[so]; end = nwk_hdrlen+aux["hdrlen"]
    sc5 = (sc & 0xF8)|5
    aad = bytearray(p[:end]); aad[so]=sc5; aad=bytes(aad)
    if not aux["extn"]: return None
    o = so+1+4; src=p[o:o+8]; fctr=p[so+1:so+5]
    try: return AESCCM(key,4).decrypt(src+fctr+bytes([sc5]), p[end:], aad)
    except Exception: return None

def aps_sec_off(aps):
    if len(aps)<2: return None
    if (aps[0]&3)!=1 or not ((aps[0]>>5)&1): return None
    return 2

def try_recover(aps, so, keyrings, cand):
    sc=aps[so]; extn=(sc>>5)&1; keyid=(sc>>3)&3; p=so+1
    fctr=aps[p:p+4]; p+=4; aux_src=None
    if extn: aux_src=aps[p:p+8]; p+=8
    if keyid==1: p+=1
    ct=aps[p:]; sc5=bytes([(sc&0xF8)|5]); aad=aps[:so]+sc5+aps[so+1:p]
    for kn,key in keyrings:
        for se in ([aux_src] if aux_src else []) + cand:
            try: return kn, AESCCM(key,4).decrypt(se+fctr+sc5, ct, aad)
            except Exception: pass
    return None

def parse_aps_data(pt):
    """APS data frame -> (cluster, profile, dst_ep, src_ep, apssec, zcl)."""
    if not pt or (pt[0]&3)!=0: return None
    fcf=pt[0]; deliv=(fcf>>2)&3; apssec=(fcf>>5)&1; off=1
    try:
        if deliv==3: off+=2
        else: off+=1
        cluster=struct.unpack_from("<H",pt,off)[0]; off+=2
        profile=struct.unpack_from("<H",pt,off)[0]; off+=2
        off+=1  # src ep
        off+=1  # counter
        return dict(cluster=cluster, profile=profile, apssec=apssec, zcl=pt[off:])
    except Exception:
        return None

# ---------------------------------------------------------------- analysis
# Frame-counter policy (same as the live monitor): reset = drop to 0; rollback = any
# other drop larger than FC_ROLLBACK_TOL (absorbs sniffer reordering).
FC_RESET_EQ_ZERO = True
FC_ROLLBACK_TOL  = 4

def analyze(path, extra_tclks, nwk_key_cli=None, cand_nwk_keys=None):
    frames, meta = read_capture(path)
    keyrings = transport_load_keys(ZBA09)
    for t in extra_tclks: keyrings += transport_load_keys(t)

    roster={}; cand=[]; pan=None
    relay=keyneg=switchkey=0; nwk_keyseqs=set()
    counters={}; rollback=[]; resets=[]; fcnet={}
    transport=[]; parsed=[]
    for fr in frames:
        mac=parse_mac(fr["f"])
        if not mac: parsed.append((fr,None,None)); continue
        if mac["dpan"] is not None and mac["dpan"] != 0xffff and pan is None: pan=mac["dpan"]
        nwk = parse_nwk(mac["payload"]) if mac["ftype"]==1 else None
        parsed.append((fr,mac,nwk))
        if not nwk: continue
        if nwk["dieee"]: roster[nwk["ddst"]]=nwk["dieee"]
        if nwk["sieee"]: roster[nwk["dsrc"]]=nwk["sieee"]
        for e in mac["euis"]:
            if e not in cand: cand.append(e)
        if nwk["dieee"] and nwk["dieee"] not in cand: cand.append(nwk["dieee"])
        if nwk["sieee"] and nwk["sieee"] not in cand: cand.append(nwk["sieee"])
        if nwk["secure"]:
            aux=parse_nwk_aux(nwk["rest"])
            if aux:
                if aux["keyseq"] is not None: nwk_keyseqs.add(aux["keyseq"])
                src = aux["src"] or nwk["sieee"]
                if src:
                    # Robust reset detection: compare CONSECUTIVE frames of the same
                    # (device, key-sequence). A reset across a key rotation is a new
                    # epoch (different keyseq) and is not counted; a single stray frame
                    # causes at most one event, not dozens (avoids false "rollback").
                    ck = (src.hex(), aux["keyseq"])
                    last = counters.get(ck)
                    if last is None:
                        counters[ck]={"min":aux["fc"],"max":aux["fc"],"last":aux["fc"]}
                    else:
                        last["min"]=min(last["min"],aux["fc"]); last["max"]=max(last["max"],aux["fc"]); last["last"]=aux["fc"]
                    # Frame-counter policy shared with the live monitor: counters are tracked per
                    # (network, device, key sequence); a drop to 0 is a reset (reboot), any other
                    # drop of more than FC_ROLLBACK_TOL is a suspected replay (rollback).
                    nk = (mac["dpan"], src.hex(), aux["keyseq"]); prev = fcnet.get(nk)
                    if prev is not None:
                        if FC_RESET_EQ_ZERO and aux["fc"] == 0 and prev != 0:
                            resets.append((src.hex(), aux["keyseq"], prev, 0))
                        elif aux["fc"] + FC_ROLLBACK_TOL < prev:
                            rollback.append((src.hex(), aux["keyseq"], prev, aux["fc"]))
                    fcnet[nk] = aux["fc"]
            continue
        aps=nwk["rest"]
        if len(aps)<2: continue
        afcf=aps[0]; at=afcf&3; asec=(afcf>>5)&1
        if at==1 and not asec and len(aps)>=3:
            cid=aps[2]
            if cid in (0x11,0x12): relay+=1
            if cid==0x09: switchkey+=1
        if at==0 and len(aps)>=5:
            cl=struct.unpack_from("<H",aps,3)[0]
            if cl in (0x0040,0x8040,0x0041,0x8041): keyneg+=1
        so=aps_sec_off(aps)
        if so is None: continue
        res=try_recover(aps, so, keyrings, cand)
        if res and len(res[1])>=18 and res[1][0]==0x05:
            kn,pt=res
            # Transport-Key payload: cmd(1) keytype(1) key(16) keyseq(1) dstEUI(8) srcEUI(8)
            transport.append(dict(prot=False, kname=kn, keytype=TK_KEYTYPE.get(pt[1],pt[1]),
                                  key=pt[2:18].hex(),
                                  dst=pt[19:27][::-1].hex() if len(pt)>=27 else None))
        else:
            transport.append(dict(prot=True))

    # harvest aux EUIs then retry protected transports once (coverage)
    recovered=[t for t in transport if not t["prot"]]
    nwk_key = nwk_key_cli or (bytes.fromhex(recovered[0]["key"]) if recovered else None)
    key_src = "supplied" if nwk_key_cli else ("recovered" if recovered else None)
    # if still no key, try any candidate network keys (from --creds) and pick the MIC-best match
    if nwk_key is None and cand_nwk_keys:
        best=None
        for ck in cand_nwk_keys:
            ok=0
            for fr,mac,nwk in parsed:
                if not nwk or not nwk["secure"]: continue
                aux=parse_nwk_aux(nwk["rest"])
                if aux and nwk_decrypt(mac["payload"], nwk["hdrlen"], aux, ck) is not None: ok+=1
            if ok>0 and (best is None or ok>best[1]): best=(ck,ok)
        if best: nwk_key=best[0]; key_src="matched"

    # application-layer pass (needs a key)
    app=None
    if nwk_key:
        dec=0; tot=0; clusters={}; aps_secured=0; aps_total=0; toggles=0
        for fr,mac,nwk in parsed:
            if not nwk or not nwk["secure"]: continue
            aux=parse_nwk_aux(nwk["rest"])
            if not aux: continue
            tot+=1
            pt=nwk_decrypt(mac["payload"], nwk["hdrlen"], aux, nwk_key)
            if pt is None: continue
            dec+=1
            a=parse_aps_data(pt)
            if not a: continue
            # application data plane = app profiles (HA 0x0104, Light-Link 0xc05e, etc.);
            # ZDP (profile 0x0000) and inter-PAN management are excluded.
            if a["profile"] in (0x0104,0xc05e,0x0109,0x0101,0x0107,0x0108):
                aps_total+=1; aps_secured+=a["apssec"]
                clusters[a["cluster"]]=clusters.get(a["cluster"],0)+1
                z=a["zcl"]
                if a["cluster"]==0x0006 and len(z)>=3 and (z[0]&3)==1 and z[2]==0x02:
                    toggles+=1
        app=dict(dec=dec, tot=tot, clusters=clusters, aps_secured=aps_secured,
                 aps_total=aps_total, toggles=toggles, key=nwk_key.hex(),
                 key_from=key_src or "recovered")

    return dict(meta=meta, pan=pan, roster=roster, relay=relay, keyneg=keyneg,
                switchkey=switchkey, nwk_keyseqs=sorted(nwk_keyseqs),
                counters=counters, rollback=rollback, resets=resets,
                transport=transport, recovered=recovered,
                protected=sum(1 for t in transport if t["prot"]),
                frames=len(frames), app=app)

def verdict_of(r):
    dlk = r["relay"] or r["keyneg"]; rec=bool(r["recovered"])
    if dlk and rec: return "MIXED-EXPOSED","mixed (DLK + legacy)"
    if rec:         return "RECOVERED","legacy"
    if sum(1 for t in r["transport"]) == 0: return "NEG-CONTROL","join aborted / no key"
    if dlk:         return "PROTECTED","DLK"
    return "UNKNOWN","?"

def report(path, r, verbose=False):
    v,jt = verdict_of(r)
    m=r["meta"]
    print("\n### %s" % os.path.basename(path))
    print("    Capture      : %d frames | channel %s | PAN %s | span %.1f s"
          % (r["frames"], m["channel"] if m["channel"] is not None else "?",
             ("0x%04x"%r["pan"]) if r["pan"] is not None else "?", m["span"]))
    if r["roster"]:
        items=sorted(r["roster"].items())
        shown=", ".join("0x%04x=%s"%(s, e[::-1].hex()) for s,e in items[:6])
        tag=" (0x0000=coordinator)" if 0 in r["roster"] else ""
        print("    Devices      : %d%s  %s" % (len(items), tag, shown))
    print("    Commissioning: DLK relay=%d, key-neg=%d; APS Switch-Key(rotation)=%d"
          % (r["relay"], r["keyneg"], r["switchkey"]))
    print("    Transport-Key: %d (protected=%d, recovered=%d)"
          % (len(r["transport"]), r["protected"], len(r["recovered"])))
    for t in r["recovered"]:
        print("       [RECOVERED] %s -> keytype=%s  NETWORK-KEY=%s%s"
              % (t["kname"], t["keytype"], t["key"],
                 ("  (dst %s)"%t["dst"]) if t.get("dst") else ""))
    if r["protected"]:
        print("       [PROTECTED] %d sealed (opened by no public key; DLK-negotiated where a DLK join is present)" % r["protected"])
    print("    Key lifecycle: NWK key-seq seen=%s%s"
          % (r["nwk_keyseqs"] or "-",
             "  -> rotation present" if (r["switchkey"] or len(r["nwk_keyseqs"])>1) else ""))
    if r["counters"]:
        ndev=len({c[0] for c in r["counters"]})
        if not r["rollback"]:
            rb="NONE"
        else:
            e0=r["rollback"][0]
            rb="DETECTED ×%d (e.g. %s: %d -> %d under key-seq %d)"%(
                len(r["rollback"]), e0[0][:16], e0[2], e0[3], e0[1])
        if not r["resets"]:
            rs="none"
        else:
            e0=r["resets"][0]
            rs="×%d (e.g. %s: %d -> 0, reboot?)"%(len(r["resets"]), e0[0][:16], e0[2])
        print("    Frame counts : %d device(s) across %d key-epoch(s); reset=%s; rollback=%s"
              % (ndev, len({c[1] for c in r["counters"]}), rs, rb))
    if r["app"]:
        a=r["app"]
        cl=", ".join("0x%04x×%d"%(c,n) for c,n in sorted(a["clusters"].items())) or "-"
        print("    App traffic  : %s key decrypts %d/%d NWK frames"
              % (a["key_from"], a["dec"], a["tot"]))
        print("                   app frames=%d (APS-secured=%d, NWK-only=%d); On/Off Toggles=%d"
              % (a["aps_total"], a["aps_secured"], a["aps_total"]-a["aps_secured"], a["toggles"]))
        print("                   clusters: %s" % cl)
        if a["aps_total"] and a["aps_secured"]==0:
            print("                   -> no APS application-layer isolation: recovered/known key reads all app traffic")
    print("    VERDICT      : %s" % v)

# ---------------------------------------------------------------- credentials & crypto detail
def crc16_x25(data):
    crc=0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc>>1)^0x8408 if crc&1 else crc>>1
    return (crc ^ 0xFFFF) & 0xFFFF

def install_code_psk(hexstr):
    """Return (psk16, crc_ok, full_bytes). Accepts code with or without the 2-byte CRC.
    A bare 6/8/12/16-byte code gets its CRC-16/X-25 computed and appended (crc_ok is
    then None); a code supplied with its CRC is checked (crc_ok True/False)."""
    raw = bytes.fromhex(hexstr.replace(" ",""))
    if len(raw) in (8,10,14,18):            # code+CRC (6/8/12/16 byte codes)
        body, crc = raw[:-2], raw[-2:]
        crc_ok = (crc == struct.pack("<H", crc16_x25(body)))
        full = raw
    elif len(raw) in (6,8,12,16):           # bare code -> append computed CRC
        body = raw; full = body + struct.pack("<H", crc16_x25(body)); crc_ok = None
    else:
        body = raw; full = raw; crc_ok = None
    return aes_mmo(full), crc_ok, full

def _is_hex(s):
    s = s.replace(":", "")
    return bool(s) and len(s) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in s)

def _value_and_scope(tokens):
    """Tokens after the keyword -> (clean-hex-value, optional-EUI-scope). Tolerates a
       hex secret written as space-separated byte groups (e.g. '11 22 33 ...'); a
       trailing 16-hex-char token is taken as the owner EUI-64 scope when >1 token."""
    toks = list(tokens)
    scope = None
    if len(toks) >= 2 and len(toks[-1].replace(":", "")) == 16 and _is_hex(toks[-1]):
        scope = toks[-1].replace(":", ""); toks = toks[:-1]
    val = "".join(toks).replace(":", "")
    if not _is_hex(val):
        return None, None
    return val, scope

def parse_creds(path):
    """Lines: 'type value [scope]'. type in {install_code,passcode,nwk_key,link_key}.
       link_key lines are 'link_key <owner EUI-64> <32-hex key>'; the EUI-64 is 16 hex
       digits with no 0x prefix (colons allowed), as in examples/network_keys.example.txt.
       Invalid or malformed lines are skipped (with a note on stderr), never fatal."""
    creds = {"install_code":[], "passcode":[], "nwk_key":{}, "link_key":{}}
    for lineno, ln in enumerate(open(path, encoding="utf-8", errors="ignore"), 1):
        ln = ln.split("#",1)[0].strip()
        if not ln: continue
        p = ln.split()
        typ = p[0].lower()
        try:
            if typ in ("install_code","installcode","ic") and len(p)>=2:
                val, scope = _value_and_scope(p[1:])
                if val is None:
                    sys.stderr.write("  [creds] skipped invalid install_code at %s:%d\n" % (os.path.basename(path), lineno)); continue
                creds["install_code"].append((val, scope))
            elif typ in ("passcode","passphrase","psk") and len(p)>=2:
                val, scope = _value_and_scope(p[1:])
                if val is None:
                    sys.stderr.write("  [creds] skipped invalid passcode at %s:%d\n" % (os.path.basename(path), lineno)); continue
                creds["passcode"].append((val, scope))
            elif typ in ("nwk_key","networkkey","nwk") and len(p)>=3 and _is_hex(p[2]) and len(p[2].replace(":",""))==32:
                creds["nwk_key"][int(p[1],16)] = bytes.fromhex(p[2].replace(":",""))
            elif typ in ("link_key","linkkey","lk") and len(p)>=3 and _is_hex(p[1]) and _is_hex(p[2]):
                creds["link_key"][bytes.fromhex(p[1].replace(":",""))] = bytes.fromhex(p[2].replace(":",""))
            else:
                sys.stderr.write("  [creds] skipped unrecognized line at %s:%d\n" % (os.path.basename(path), lineno))
        except Exception as e:
            sys.stderr.write("  [creds] skipped line %s:%d (%s)\n" % (os.path.basename(path), lineno, e))
    return creds

METHOD_NAME={0x00:"reserved (3.0)",0x01:"SPEKE/Curve25519 + AES-MMO-128",0x02:"SPEKE/Curve25519 + SHA-256"}
SEL_NAME={0x00:"Symmetric Auth Token",0x01:"Install Code",0x02:"Passcode",0x03:"Basic Access Key",0x04:"Admin Access Key",0xFF:"Anonymous Well-Known"}

# R23 key-negotiation carriers (NWK-plaintext): the Key-Negotiation APS cluster, and the
# APS relay/tunnel commands that carry the negotiation between Trust Center and joiner.
_KN_DATA_CLUSTERS = (0x0040, 0x8040)
_KN_RELAY_CMDS    = (0x11, 0x12)

def _keyneg_payload(mac, nwk):
    """Return the APS payload of an NWK-plaintext frame that carries the R23 key
       negotiation, or None. Confining the TLV walk to this region is the hardening:
       a stray 0x00 0x09 / 0x00 0x27 / 0x47 pattern in a MAC/NWK header, inside an EUI,
       or anywhere in an encrypted payload can no longer be mistaken for a TLV."""
    if mac is None or mac["ftype"] != 1 or nwk is None or nwk["secure"]:
        return None
    aps = nwk["rest"]
    if len(aps) < 3 or ((aps[0] >> 5) & 1):      # must be APS-unsecured
        return None
    at = aps[0] & 3
    if at == 0 and len(aps) >= 5 and struct.unpack_from("<H", aps, 3)[0] in _KN_DATA_CLUSTERS:
        return aps
    if at == 1 and aps[2] in _KN_RELAY_CMDS:
        return aps
    return None

def _scan_tlv_region(buf, acc):
    """Shape-validated TLV detection within a key-negotiation payload (see decode_tlvs)."""
    for i in range(len(buf) - 3):
        # Key-Negotiation Node TLV (local tag 0x00, 10-byte value): method | selector | EUI-64
        if buf[i]==0x00 and buf[i+1]==0x09 and i+12<=len(buf) and buf[i+2]<=0x02 and buf[i+3] in (0x00,0x01,0x02,0xFF):
            if acc["node"] is None:
                acc["node"]=(buf[i+2], buf[i+3], buf[i+4:i+12][::-1].hex())
        # Curve25519 Public Point TLV (local tag 0x00, 40-byte value): EUI-64 | 32-byte point
        if buf[i]==0x00 and buf[i+1]==0x27 and i+42<=len(buf):
            eui=buf[i+2:i+10][::-1].hex(); pt=buf[i+10:i+42].hex()
            if (eui,pt) not in acc["seen"]:
                acc["seen"].add((eui,pt)); acc["points"].append((eui,pt))
        # Fragmentation Parameters global TLV (tag 0x47, 5-byte value)
        if buf[i]==0x47 and buf[i+1]==0x04 and i+7<=len(buf) and acc["frag"] is None:
            acc["frag"]=buf[i+2:i+7].hex()

def decode_tlvs(frames):
    """Decode the TLVs carried in the R23 key-negotiation command.
       Zigbee R23 TLV encoding: Tag(1) | Length(1, = value_len - 1) | Value(Length+1).
       The walk is confined to the NWK-plaintext key-negotiation command payload
       (see _keyneg_payload) and each candidate TLV is validated against its expected
       shape, so a stray byte pattern elsewhere in a frame can never be reported as a
       spurious TLV. Returns a dict:
         node  : (method, selector, responder_EUI64_hex) from the Key-Negotiation Node TLV
         points: list of (owner_EUI64_hex, 32-byte Curve25519 public point hex)
         frag  : raw Fragmentation Parameters value (hex) or None"""
    acc={"node":None, "points":[], "frag":None, "seen":set()}
    for fr in frames:
        mac = parse_mac(fr["f"])
        nwk = parse_nwk(mac["payload"]) if (mac and mac["ftype"]==1) else None
        region = _keyneg_payload(mac, nwk)
        if region is not None:
            _scan_tlv_region(region, acc)
    return {"node":acc["node"], "points":acc["points"], "frag":acc["frag"]}

def tlv_detail(path):
    """Print the decoded key-negotiation TLV table for one capture."""
    frames,_=read_capture(path); t=decode_tlvs(frames)
    print("\n  R23 key-negotiation TLV decode  [%s]" % os.path.basename(path))
    print("  (TLV = Tag | Length[=len-1] | Value)")
    if not t["node"] and not t["points"]:
        print("    no key-negotiation TLVs present (legacy or non-DLK capture)"); return
    if t["node"]:
        m,s,eui=t["node"]
        print("    Key-Negotiation Node TLV   tag=0x00 len=10B")
        print("        method   = 0x%02X  %s" % (m, METHOD_NAME.get(m,"?")))
        print("        selector = 0x%02X  %s" % (s, SEL_NAME.get(s,"?")))
        print("        EUI-64   = %s" % ":".join(eui[k:k+2] for k in range(0,16,2)))
    for eui,pt in t["points"]:
        print("    Curve25519 Public Point TLV  tag=0x00 len=40B")
        print("        owner EUI-64 = %s" % ":".join(eui[k:k+2] for k in range(0,16,2)))
        print("        point (32B)  = %s" % pt)
    if t["frag"]:
        v=bytes.fromhex(t["frag"])
        nwk=v[0]|(v[1]<<8); opt=v[2]; mx=v[3]|(v[4]<<8)
        print("    Fragmentation Parameters TLV  tag=0x47 len=5B")
        print("        NWK addr=0x%04X  options=0x%02X  max incoming transfer=%d B" % (nwk,opt,mx))

def scan_detail(path):
    """Collect method/selector, Curve25519 public points, key-negotiation clusters,
       and the NWK-unsecured APS-secured Transport-Key candidate frames."""
    frames, _meta = read_capture(path)
    method=sel=None; points=[]; keyneg=False; authtok=False; verifyk=False; relay=0
    tkframes=[]; cand=[]
    for fr in frames:
        f = fr["f"]; mac = parse_mac(f)
        if not mac: continue
        for e in mac["euis"]:
            if e not in cand: cand.append(e)
        if mac["ftype"]!=1: continue
        nwk = parse_nwk(mac["payload"])
        if not nwk: continue
        if nwk["sieee"] and nwk["sieee"] not in cand: cand.append(nwk["sieee"])
        if nwk["secure"]: continue
        aps = nwk["rest"]
        if len(aps)<2: continue
        afcf=aps[0]; at=afcf&3
        if at==1 and not ((afcf>>5)&1) and len(aps)>=3 and aps[2] in (0x11,0x12): relay+=1
        if at==1 and not ((afcf>>5)&1) and len(aps)>=3 and aps[2] in (0x0f,0x10): verifyk=True
        if at==0 and len(aps)>=5:
            cl=struct.unpack_from("<H",aps,3)[0]
            if cl in (0x0040,0x8040): keyneg=True
            if cl in (0x0041,0x8041): authtok=True
        so = aps_sec_off(aps)
        if so is not None:
            tkframes.append((aps, so))
    # method/selector/points come from the SAME scoped, shape-validated decoder as the
    # --tlv mode (decode_tlvs), so --detail and Appendix B cannot diverge.
    _t = decode_tlvs(frames)
    if _t["node"] is not None:
        method, sel = _t["node"][0], _t["node"][1]
    points = [pt for _eui, pt in _t["points"]]
    return dict(frames=len(frames), method=method, sel=sel, points=points,
                keyneg=keyneg, authtok=authtok, verifyk=verifyk, relay=relay,
                tkframes=tkframes, cand=cand)

def tk_open(tkframes, cand, keyrings):
    """Try to open any Transport-Key frame with the given key-transport keyrings -> (name,nwkkey) or None."""
    for aps, so in tkframes:
        r = try_recover(aps, so, keyrings, cand)
        if r and len(r[1])>=18 and r[1][0]==0x05 and r[1][1]==0x01:
            return r[0], r[1][2:18]
    return None

def crypto_detail(path, creds):
    d = scan_detail(path)
    name = os.path.basename(path)
    dlk = d["relay"]>0 or d["keyneg"]
    legacy = (not dlk) and len(d["tkframes"])>0
    print("\n" + "="*78)
    print("  CREDENTIAL / CRYPTO DETAIL — %s" % name)
    print("="*78)
    # ---- [1] base secret ----
    if dlk and d["sel"] is not None:
        print("  [1] Base secret mode   : %s (selector 0x%02X)" % (SEL_NAME.get(d["sel"],"?"), d["sel"]))
        print("      Negotiation method : 0x%02X — %s" % (d["method"], METHOD_NAME.get(d["method"],"?")))
        # derive PSK from a supplied credential of the matching kind
        shown=False
        if d["sel"]==0x01 and creds["install_code"]:
            for hexs,_ in creds["install_code"]:
                try:
                    psk,crc_ok,full = install_code_psk(hexs)
                except Exception:
                    continue
                tag = {True:"CRC OK", False:"CRC MISMATCH", None:"CRC computed"}[crc_ok]
                print("      Install code       : %s  (%s)" % (full.hex(), tag))
                print("      AES-MMO hash (legacy TCLK derivation): %s" % psk.hex()); shown=True; break
        elif d["sel"]==0x02 and creds["passcode"]:
            try:
                pc = bytes.fromhex(creds["passcode"][0][0].replace(" ",""))
                print("      Passcode / PSK     : %s" % pc.hex()); shown=True
            except Exception:
                pass
        elif d["sel"]==0xFF:
            print("      PSK (well-known)   : 5a6967426565416c6c69616e63653138  ('ZigBeeAlliance18', never transmitted)"); shown=True
        if not shown and d["sel"] in (0x01,0x02):
            print("      Derived PSK        : (supply the install code / passcode via --creds to display)")
    elif legacy:
        print("  [1] Base secret mode   : Legacy global/pre-shared TCLK")
        print("      ZBA09 key-transport: %s" % keyed_hash(ZBA09,0).hex())
    else:
        print("  [1] Base secret mode   : none — negotiation did not complete (no key transported)")
    # ---- [2] SPEKE exchange ----
    if dlk:
        if len(d["points"])>=2:
            print("  [2] Curve25519 points  : A = %s" % d["points"][0])
            print("                           B = %s" % d["points"][1])
        elif d["points"]:
            print("  [2] Curve25519 points  : %s" % d["points"][0])
        uniq = len(set(d["points"]))
        print("      Points observed    : %d (%d unique — %s)" % (len(d["points"]), uniq,
              "no repetition" if uniq==len(d["points"]) else "REPEAT DETECTED"))
        print("      SPEKE secret Z     : NOT RECOVERABLE from a passive capture (needs an ephemeral")
        print("                           private scalar; deriving Z from A,B is the CDH problem)")
    # ---- [3] link key ----
    supplied_lk=None
    for eui in d["cand"]:
        if eui in creds["link_key"]: supplied_lk = creds["link_key"][eui]; break
    if dlk:
        if supplied_lk:
            print("  [3] Dynamic link key   : %s  (from device console via --creds)" % supplied_lk.hex())
        else:
            print("  [3] Dynamic link key   : NOT RECOVERABLE passively (supply via --creds link_key to verify)")
    # ---- [4] MIC verification of the Transport-Key ----
    # public keys
    pub = tk_open(d["tkframes"], d["cand"], transport_load_keys(ZBA09))
    if legacy and pub:
        print("  [4] Transport-Key MIC  : SUCCESS under public %s" % pub[0])
        print("      Network key        : %s   <-- RECOVERED" % pub[1].hex())
    elif dlk:
        # PSK-alone check: try PSK-derived keys (install code / passcode) — expected to FAIL
        psk_keys=[]
        for hexs,_ in creds["install_code"]:
            try:
                psk,_,_ = install_code_psk(hexs); psk_keys += [("install-code-derived", keyed_hash(psk,0)),("install-code-load", keyed_hash(psk,2))]
                raw = bytes.fromhex(hexs.replace(" ",""))[:16]
                if len(raw) == 16: psk_keys += [("install-code-raw", raw), ("install-code-raw-derived", keyed_hash(raw,0))]
            except Exception:
                pass
        for hexs,_ in creds["passcode"]:
            try:
                pc=bytes.fromhex(hexs.replace(" ","")); pc16=(pc+bytes(16))[:16]; psk_keys += [("passcode-raw16", pc16),("passcode-derived", keyed_hash(pc16,0)),("passcode-load", keyed_hash(pc16,2))]
            except Exception:
                pass
        tried = "ZBA09" + (" + supplied PSK" if psk_keys else "")
        opened = pub or tk_open(d["tkframes"], d["cand"], psk_keys)
        if supplied_lk:
            lk = tk_open(d["tkframes"], d["cand"], [("link-key-transport", keyed_hash(supplied_lk,0))])
            if lk:
                print("  [4] Transport-Key MIC  : SUCCESS under the supplied negotiated link key")
                print("      Network key        : %s   <-- verified (closes the inferred step)" % lk[1].hex())
            else:
                print("  [4] Transport-Key MIC  : supplied link key did NOT open the Transport-Key (check the value)")
        elif opened:
            print("  [4] Transport-Key MIC  : SUCCESS under %s — this session is NOT DLK-sealed" % opened[0])
            print("      Network key        : %s" % opened[1].hex())
        else:
            print("  [4] Transport-Key MIC  : SEALED — no public key%s opens it" % (" or supplied PSK" if psk_keys else ""))
            if psk_keys:
                print("      PSK-alone check    : the CORRECT pre-shared secret also fails (tried %s)," % tried)
                print("                           protecting key also depends on the ephemeral exchange")
            else:
                print("      (supply the install code/passcode via --creds for the PSK-alone check)")
    elif not d["tkframes"]:
        print("  [4] Transport-Key MIC  : n/a — no Transport-Key present (negative control)")
    seq = []
    if dlk: seq.append("key negotiation")
    if d["verifyk"]: seq.append("Verify/Confirm-Key")
    if d["authtok"]: seq.append("auth-token retrieval (0x0041/0x8041)")
    if seq: print("      Observed sequence  : %s" % " -> ".join(seq))

# ---------------------------------------------------------------- CLI / discovery
def discover(argv):
    extra_tclks=[]; nwk_key=None; run_all=False; verbose=False; targets=[]; creds=None; detail=False
    i=0
    while i<len(argv):
        a=argv[i]
        if a in ("-a","--all"): run_all=True
        elif a=="--verbose": verbose=True
        elif a=="--detail": detail=True
        elif a=="--tlv": discover._tlv=True
        elif a=="--creds": i+=1; creds=parse_creds(argv[i]); detail=True
        elif a=="--tclk": i+=1; extra_tclks.append(bytes.fromhex(argv[i]))
        elif a=="--nwk-key": i+=1; nwk_key=bytes.fromhex(argv[i])
        else: targets.append(a)
        i+=1
    discover._creds=creds; discover._detail=detail
    files, explicit = [], False
    if targets:
        for t in targets:
            if os.path.isdir(t):
                files += sorted(glob.glob(os.path.join(t,"**","*.pcap*"), recursive=True))
            elif os.path.isfile(t):
                files.append(t); explicit=True
            else:
                g=sorted(glob.glob(t)); files+=g; explicit=explicit or bool(g)
    else:
        files=sorted(glob.glob("*.pcap")+glob.glob("*.pcapng"))
    files=[f for f in files if f.lower().endswith((".pcap",".pcapng"))]
    if not files:
        print("No .pcap/.pcapng files found in", (targets or os.getcwd())); return [],extra_tclks,nwk_key,verbose
    if explicit or run_all or len(files)==1:
        return files, extra_tclks, nwk_key, verbose
    print("\nCapture files in", (targets[0] if targets else os.getcwd())+":")
    for n,f in enumerate(files,1): print("  [%2d] %s" % (n, os.path.basename(f)))
    print("  [ a] BATCH-TEST ALL")
    try: sel=input("Select (e.g. 1,3  or 'a' for all): ").strip().lower()
    except EOFError: sel="a"
    if sel in ("a","all",""): return files, extra_tclks, nwk_key, verbose
    chosen=[files[int(t)-1] for t in sel.replace(" ","").split(",")
            if t.isdigit() and 1<=int(t)<=len(files)]
    return (chosen or files), extra_tclks, nwk_key, verbose

def main():
    print("="*86)
    print("  Zigbee passive commissioning-security trace runner")
    print("  public key tried: ZigBeeAlliance09  (key-transport %s)" % keyed_hash(ZBA09,0).hex())
    print("="*86)
    files, extra_tclks, nwk_key, verbose = discover(sys.argv[1:])
    creds = getattr(discover,"_creds",None); detail = getattr(discover,"_detail",False)
    EMPTY_CREDS = {"install_code":[], "passcode":[], "nwk_key":{}, "link_key":{}}
    cand_nwk = list((creds or {}).get("nwk_key",{}).values())
    summary=[]
    for path in files:
        try:
            r=analyze(path, extra_tclks, nwk_key, cand_nwk); report(path, r, verbose)
            if detail:
                crypto_detail(path, creds or EMPTY_CREDS)
            if getattr(discover,"_tlv",False):
                tlv_detail(path)
            v,_=verdict_of(r)
            rk = r["recovered"][0]["key"][:12]+"…" if r["recovered"] else "-"
            summary.append((os.path.basename(path), v, r["meta"]["channel"], r["pan"], rk))
        except Exception as e:
            print("\n### %s\n    ERROR: %s" % (os.path.basename(path), e))
            summary.append((os.path.basename(path), "ERROR", None, None, "-"))
    if len(summary) > 1:
        print("\n" + "="*86)
        print("  SUMMARY  (%d captures)" % len(summary))
        print("  %-44s %-13s %-4s %-8s %s" % ("file","verdict","ch","pan","recovered-key"))
        print("  "+"-"*82)
        for name,v,ch,pan,rk in summary:
            print("  %-44s %-13s %-4s %-8s %s"
                  % (name[:44], v, ch if ch is not None else "?",
                     ("0x%04x"%pan) if pan is not None else "?", rk))
    print("\n[+] Analysis complete.")

if __name__ == "__main__":
    main()
