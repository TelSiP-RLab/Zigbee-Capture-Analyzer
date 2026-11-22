#!/usr/bin/env python3
"""
zigbee_live_runner.py  —  Online (real-time) Zigbee commissioning-security monitor
==================================================================================
A live companion to zigbee_trace_runner.py. It drives an 802.15.4 sniffer dongle
through Wireshark/tshark and performs the SAME passive analysis in real time,
with no new crypto: every parsing and decryption routine is imported, unchanged,
from zigbee_trace_runner.py.

Workflow
--------
  1. CHANNEL SCAN   : ~10 s sweep of the Zigbee channels (11-26 by default). For
                      each channel it reports activity — beacons, PAN IDs, devices,
                      joins in progress, legacy Transport-Keys, R23 DLK negotiation,
                      key rotation — using the trace-runner's own parsers.
  2. PROPOSE        : from what the scan heard, it lists concrete traffic-analysis
                      opportunities per channel (which map 1:1 to the paper's C1-C12
                      experiment types) and recommends the best channel to watch.
  3. LIVE WATCH     : (optional) park on one channel and print a rolling, stateful
                      verdict — new devices, joins, Transport-Key recovery, rotation,
                      frame-counter anomalies, and live decryption when the key is
                      known (recovered for legacy, or supplied via --creds for DLK).

Honesty / scope (identical to the offline tool)
  * Strictly PASSIVE. DLK sessions stay SEALED in real time too; only legacy /
    global-key joins are recoverable. No link key or SPEKE secret is ever derived.
  * One dongle hears ONE channel at a time. The scan hops channels, so its per-
    channel dwell is short (total/number-of-channels); a quiet channel may simply
    not have transmitted during its slice. Re-scan or lengthen --scan-seconds.
  * USB sniffers drop frames under load; the saved .pcapng remains the authority
    for the paper. Live capture is for monitoring, triage and demonstration.

Capture backend
  The sniffer is reached through a tshark command *template* so any extcap sniffer
  works. Defaults target the Nordic nRF Sniffer for 802.15.4 (extcap). Override
  with --capture-cmd for TI (whsniff/CC2531), ApiMote, etc. Placeholders:
      {iface}      capture interface (``tshark -D`` lists them)      [--iface]
      {channel}    Zigbee channel 11-26
      {duration}   dwell in seconds
      {outfile}    pcapng path the tool then reads back
  Default: tshark -i {iface} --channel {channel} -a duration:{duration} -w {outfile} -q

No-hardware validation
  --demo DIR treats each .pcapng in DIR as if it were one channel's live slice
  (synthetic channel numbers), exercising the full scan -> propose -> (watch)
  pipeline against real captures with no dongle attached.

First run / configuration
  On the first real run (no config yet) a short wizard scans for the sniffer:
    * it lists extcap interfaces from `tshark -D` and keeps the ones matching the
      chosen sniffer family (nRF / TI / whsniff); if `pyserial` is installed it also
      prints raw COM/tty hints with VID:PID (Nordic dongles are flagged);
    * it copies network_keys.example.txt -> network_keys.txt and
      install_codes.example.txt -> install_codes.txt (your real, git-ignored files);
    * it writes zigbee_live.conf with the interface, capture command, channels and
      credential paths, so later runs need no arguments.
  Because a COM port can change when you replug, every run re-checks that the saved
  interface still exists and auto-switches if there is exactly one sniffer. Redo the
  wizard any time with --reconfigure; point elsewhere with --config PATH.

Credential files (two, split by role)
  network_keys.txt  : runtime decryption keys  (nwk_key 0xPAN <hex>; link_key EUI <hex>)
  install_codes.txt : provisioning secrets      (install_code <hex>; passcode <hex>)
  Load order: config paths by default; override with --keys / --secrets, or pass a
  single combined file with --creds (back-compatible).

USAGE
  python3 zigbee_live_runner.py                      # first run -> wizard; then scan+propose
  python3 zigbee_live_runner.py --reconfigure        # redo device/credential setup
  python3 zigbee_live_runner.py --scan-seconds 16    # longer sweep
  python3 zigbee_live_runner.py --channels 11-26     # restrict/extend the sweep
  python3 zigbee_live_runner.py --watch 15           # scan, propose, then watch ch 15
  python3 zigbee_live_runner.py --watch 15 --keys network_keys.txt --secrets install_codes.txt
  python3 zigbee_live_runner.py --iface <extcap-iface> --capture-cmd "..."   # manual override
  python3 zigbee_live_runner.py --demo ./baseline    # no-hardware pipeline test
Needs the 'cryptography' package (and 'pyserial' optionally); real capture needs tshark.
"""
import os, sys, time, glob, struct, shutil, tempfile, subprocess, importlib.util, configparser

try:
    import serial.tools.list_ports as _list_ports           # optional: nicer device detection
except Exception:
    _list_ports = None

# ----- import the shared engine module (single source of truth for crypto) -----
_HERE = os.path.dirname(os.path.abspath(__file__))
def _find_repo_root(start):
    """Walk up from `start` until a directory containing the zbsec/ package is found."""
    d = os.path.abspath(start)
    while True:
        if os.path.isdir(os.path.join(d, "zbsec")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent
_REPO_ROOT = _find_repo_root(_HERE)
if _REPO_ROOT and _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)
try:
    from zbsec import engine as ztr
except Exception as e:
    sys.exit("could not import the shared engine 'zbsec' (%s).\n"
             "Run this from a clone of the repository (so zbsec/ is reachable), "
             "or `pip install -e .` first." % e)

ZIGBEE_CHANNELS = list(range(11, 27))           # 2.4 GHz O-QPSK channels
DEFAULT_CAPTURE_CMD = "tshark -i {iface} --channel {channel} -a duration:{duration} -w {outfile} -q"

# ---------------------------------------------------------------- per-channel scan
def scan_frames(frames):
    """Reduce a list of MAC frames (ztr read_capture format) to an activity summary,
       using only the trace-runner's own parsers. No new crypto."""
    keyrings = ztr.transport_load_keys(ztr.ZBA09)
    st = dict(frames=len(frames), beacons=0, data=0, cmd=0, ack=0,
              pans=set(), shorts=set(), euis=set(),
              nwk_secure=0, nwk_plain=0,
              relay=0, keyneg=0, authtok=0, switchkey=0, verifyk=0,
              keyseqs=set(), legacy_keys=[], method=None, sel=None, points=set(),
              joincmd=0)
    cand = []
    for fr in frames:
        f = fr["f"]; mac = ztr.parse_mac(f)
        if not mac:
            continue
        ft = mac["ftype"]
        if   ft == 0: st["beacons"] += 1
        elif ft == 1: st["data"]    += 1
        elif ft == 2: st["ack"]     += 1
        elif ft == 3:
            st["cmd"] += 1
            # MAC command id sits right after the MAC header; 0x01 Assoc-Req, 0x06 Orphan,
            # 0x04 Data-Req are the join-handshake tells.
            if mac["payload"] and mac["payload"][0] in (0x01, 0x02, 0x04, 0x06):
                st["joincmd"] += 1
        if mac["dpan"] is not None and mac["dpan"] != 0xffff:
            st["pans"].add(mac["dpan"])
        for e in mac["euis"]:
            st["euis"].add(e.hex());
            if e not in cand: cand.append(e)
        if ft != 1:
            continue
        nwk = ztr.parse_nwk(mac["payload"])
        if not nwk:
            continue
        if nwk["ddst"] is not None: st["shorts"].add(nwk["ddst"])
        if nwk["dsrc"] is not None: st["shorts"].add(nwk["dsrc"])
        if nwk["sieee"] and nwk["sieee"] not in cand: cand.append(nwk["sieee"])
        if nwk["secure"]:
            st["nwk_secure"] += 1
            aux = ztr.parse_nwk_aux(nwk["rest"])
            if aux and aux["keyseq"] is not None:
                st["keyseqs"].add(aux["keyseq"])
            continue
        st["nwk_plain"] += 1
        aps = nwk["rest"]
        if len(aps) < 2:
            continue
        afcf = aps[0]; at = afcf & 3; asec = (afcf >> 5) & 1
        if at == 1 and not asec and len(aps) >= 3:
            cid = aps[2]
            if cid in (0x11, 0x12): st["relay"] += 1
            if cid == 0x09:         st["switchkey"] += 1
            if cid in (0x0f, 0x10): st["verifyk"] = True
        if at == 0 and len(aps) >= 5:
            cl = struct.unpack_from("<H", aps, 3)[0]
            if cl in (0x0040, 0x8040): st["keyneg"] += 1
            if cl in (0x0041, 0x8041): st["authtok"] += 1
        # legacy Transport-Key? try to open under the PUBLIC ZBA09 keyring
        so = ztr.aps_sec_off(aps)
        if so is not None:
            r = ztr.try_recover(aps, so, keyrings, cand)
            if r and len(r[1]) >= 18 and r[1][0] == 0x05 and r[1][1] == 0x01:
                st["legacy_keys"].append(r[1][2:18].hex())
    # R23 method/selector/points come from the SAME shape-validated decoder the offline
    # analyzer and Appendix B use (zbsec.engine.decode_tlvs) — one source of truth, so a
    # stray 0x00 0x09 byte pattern inside an EUI or payload can no longer set them.
    tlv = ztr.decode_tlvs(frames)
    if tlv["node"] is not None:
        st["method"], st["sel"] = tlv["node"][0], tlv["node"][1]
    for _eui, _pt in tlv["points"]:
        st["points"].add(_pt)
    return st

def classify(st):
    """Map a channel's activity to a verdict-ish state and a list of opportunities."""
    opps = []
    active = st["frames"] > 0 and (st["data"] or st["beacons"] or st["cmd"])
    if not active:
        return "idle", opps
    legacy = bool(st["legacy_keys"])
    dlk    = bool(st["relay"] or st["keyneg"])
    if legacy and dlk:
        state = "MIXED-EXPOSED"
        ch = st.get("_ch", 0) or 0
        thin = st.get("relay", 0) < 2 and not st.get("keyneg")
        opps.append("Mixed legacy+R23 evidence on one PAN within this scan window (paper C12): "
                    "the legacy joiner leaks the shared network key %s, which also decrypts the "
                    "R23 devices.%s Confirm by watching this channel (--watch %d) for the full join."
                    % (st["legacy_keys"][0],
                       " [thin DLK evidence in this dwell — treat as provisional]" if thin else "",
                       ch))
    elif legacy:
        state = "RECOVERED"
        opps.append("Legacy global-key join (paper C01): network key RECOVERABLE now = %s. "
                    "Park here with --watch to live-decrypt all traffic." % st["legacy_keys"][0])
    elif dlk:
        state = "PROTECTED(DLK)"
        selnm = ztr.SEL_NAME.get(st["sel"], "?") if st["sel"] is not None else "?"
        mthnm = ztr.METHOD_NAME.get(st["method"], "?") if st["method"] is not None else "?"
        opps.append("R23 DLK establishment in progress (paper C02–C05, C09–C13): key is SEALED (CDH). "
                    "You can characterise selector=0x%s/%s and method=%s, and watch the "
                    "relay/key-negotiation handshake — but not recover the link key passively."
                    % (("%02X" % st["sel"]) if st["sel"] is not None else "??", selnm, mthnm))
    elif st["nwk_secure"]:
        state = "ESTABLISHED"
        opps.append("Established network, steady-state encrypted traffic, no join captured. "
                    "Supply its network key via --creds (nwk_key ...) to live-decrypt; "
                    "otherwise metadata-only: frame-counter / replay posture (paper C09).")
    else:
        state = "BEACON/MAC"
        opps.append("Beaconing / association traffic only (no NWK data yet). Park here to "
                    "catch the join handshake as it happens.")
    if dlk and not legacy and st.get("relay", 0) > 30:
        opps.append("Repeated key negotiation (%d relay messages) in one window: a retry burst "
                    "typical of a credential mismatch (paper C06, C08); expect no key delivery."
                    % st["relay"])
    if st["switchkey"] or len(st["keyseqs"]) > 1:
        opps.append("APS Switch-Key / multiple key-sequence numbers seen (paper C10): a key "
                    "rotation is happening — capture both epochs and the Switch-Key command.")
    if st["authtok"]:
        opps.append("Symmetric auth-token exchange (0x0041/0x8041) present: the alternative "
                    "R23 bootstrap path is observable here.")
    return state, opps

# ---------------------------------------------------------------- capture backend
def have_tshark():
    return shutil.which("tshark") is not None

def capture_window(iface, channel, duration, capture_cmd, verbose=False):
    """Run the tshark template for `duration` s on `channel`; return parsed frames.
       Raises RuntimeError on capture failure so the caller can report cleanly."""
    tmp = tempfile.NamedTemporaryFile(prefix="zblive_ch%02d_" % channel, suffix=".pcapng", delete=False)
    tmp.close()
    cmd = capture_cmd.format(iface=iface, channel=channel, duration=duration, outfile=tmp.name)
    if verbose:
        print("      $ %s" % cmd)
    try:
        p = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=duration + 15)
        if p.returncode != 0 and not os.path.getsize(tmp.name):
            raise RuntimeError(p.stderr.decode("utf-8", "ignore").strip() or
                               "tshark exited %d with no output" % p.returncode)
        frames, _meta = ztr.read_capture(tmp.name)
        return frames
    except subprocess.TimeoutExpired:
        raise RuntimeError("capture timed out (is the dongle attached and the interface correct?)")
    finally:
        try: os.unlink(tmp.name)
        except OSError: pass

# ---------------------------------------------------------------- phase 1+2
def run_scan(channels, scan_seconds, iface, capture_cmd, demo_files=None, verbose=False):
    dwell = max(0.3, scan_seconds / len(channels))
    print("=" * 86)
    print("  PHASE 1 — CHANNEL SCAN   (%d channels, ~%.2f s each, %.0f s total%s)"
          % (len(channels), dwell, dwell * len(channels), ", DEMO/replay" if demo_files else ""))
    print("=" * 86)
    print("  %-4s %-7s %7s %7s %6s  %-14s %s"
          % ("ch", "state", "frames", "data", "PANs", "devices", "notes"))
    print("  " + "-" * 82)
    results = {}
    for idx, ch in enumerate(channels):
        if demo_files is not None:
            if idx >= len(demo_files):
                continue
            frames, _ = ztr.read_capture(demo_files[idx])
            src_note = os.path.basename(demo_files[idx])
        else:
            try:
                frames = capture_window(iface, ch, dwell, capture_cmd, verbose)
                src_note = ""
            except RuntimeError as e:
                print("  %-4d %-7s   capture error: %s" % (ch, "ERR", e))
                results[ch] = None
                continue
        st = scan_frames(frames)
        st["_ch"] = ch
        state, opps = classify(st)
        results[ch] = (st, state, opps)
        pans = ",".join("0x%04x" % p for p in sorted(st["pans"])) or "-"
        notes = []
        if st["legacy_keys"]: notes.append("legacy-key!")
        if st["relay"] or st["keyneg"]:
            notes.append("DLK-neg" + ("?" if (st["relay"] < 2 and not st["keyneg"]) else ""))
        if st["switchkey"] or len(st["keyseqs"]) > 1: notes.append("rotation")
        if st["joincmd"]: notes.append("join-cmd")
        if src_note: notes.append(src_note)
        print("  %-4d %-7s %7d %7d %6d  %-14s %s"
              % (ch, state, st["frames"], st["data"], len(st["pans"]),
                 (pans[:14]), " ".join(notes)))
    return results

def run_propose(results):
    print("\n" + "=" * 86)
    print("  PHASE 2 — TRAFFIC-ANALYSIS OPPORTUNITIES")
    print("=" * 86)
    active = [(ch, r) for ch, r in results.items() if r and r[1] != "idle"]
    if not active:
        print("  No activity heard on any scanned channel.")
        print("  - Confirm the dongle/firmware and interface (tshark -D).")
        print("  - Networks may be idle, or on a channel outside the sweep, or the per-channel")
        print("    dwell was too short — raise --scan-seconds and re-run.")
        return None
    # rank: MIXED-EXPOSED > RECOVERED > DLK > ESTABLISHED > BEACON
    rank = {"MIXED-EXPOSED": 0, "RECOVERED": 1, "PROTECTED(DLK)": 2, "ESTABLISHED": 3, "BEACON/MAC": 4}
    active.sort(key=lambda x: (rank.get(x[1][1], 9), -x[1][0]["frames"]))
    for ch, (st, state, opps) in active:
        print("\n  Channel %d  [%s]  — %d frames, %d device(s), PAN(s) %s"
              % (ch, state, st["frames"], len(st["euis"]),
                 ", ".join("0x%04x" % p for p in sorted(st["pans"])) or "-"))
        for o in opps:
            # wrap opportunity text to ~76 cols for readability
            words = o.split(); line = "       -> "
            for w in words:
                if len(line) + len(w) + 1 > 84:
                    print(line); line = "          " + w
                else:
                    line += (("" if line.endswith("-> ") else " ") + w)
            print(line)
    best = active[0][0]
    print("\n  RECOMMENDED: watch channel %d first  ->  "
          "python3 zigbee_live_runner.py --watch %d%s"
          % (best, best, " --creds <file>" if active[0][1][1] in ("PROTECTED(DLK)", "ESTABLISHED") else ""))
    return best

# ---------------------------------------------------------------- phase 3 (live watch)
# Frame-counter policy: a jump to 0 is a reboot/reset, not an attack; any other decrease
# larger than the tolerance is a suspected replay. The constants live in the shared
# engine so the offline analyzer and this monitor apply exactly the same rule.
FC_RESET_EQ_ZERO = getattr(ztr, "FC_RESET_EQ_ZERO", True)
FC_ROLLBACK_TOL  = getattr(ztr, "FC_ROLLBACK_TOL", 4)

class LiveState:
    """Rolling, stateful view of one channel. Reuses ztr primitives; prints deltas."""
    def __init__(self, creds=None):
        self.roster = {}; self.keyseqs = set(); self.counters = {}
        self.nwk_key = None; self.key_from = None
        self.seen_tk = set(); self.joins = 0
        self.cand_keys = list((creds or {}).get("nwk_key", {}).values())
        self.keyrings = ztr.transport_load_keys(ztr.ZBA09)

    def update(self, frames):
        ev = []
        cand = []
        for fr in frames:
            mac = ztr.parse_mac(fr["f"])
            if not mac or mac["ftype"] != 1:
                continue
            nwk = ztr.parse_nwk(mac["payload"])
            if not nwk:
                continue
            for s, e in ((nwk["ddst"], nwk["dieee"]), (nwk["dsrc"], nwk["sieee"])):
                if e and s not in self.roster:
                    self.roster[s] = e; ev.append("device 0x%04x = %s" % (s, e[::-1].hex()))
            if nwk["sieee"] and nwk["sieee"] not in cand: cand.append(nwk["sieee"])
            for e in mac["euis"]:
                if e not in cand: cand.append(e)
            if nwk["secure"]:
                aux = ztr.parse_nwk_aux(nwk["rest"])
                if not aux:
                    continue
                if aux["keyseq"] is not None and aux["keyseq"] not in self.keyseqs:
                    self.keyseqs.add(aux["keyseq"])
                    if len(self.keyseqs) > 1:
                        ev.append("KEY ROTATION: new network-key sequence %d" % aux["keyseq"])
                src = aux["src"] or nwk["sieee"]
                if src:
                    # key the counter per (network, device, key-sequence): frame counters are
                    # per-network, so a different PAN never looks like a rollback of this one.
                    ck = (mac["dpan"], src.hex(), aux["keyseq"]); last = self.counters.get(ck)
                    if last is not None:
                        if FC_RESET_EQ_ZERO and aux["fc"] == 0 and last != 0:
                            ev.append("FRAME-COUNTER RESET on %s: %d -> 0 (reboot?)"
                                      % (src.hex()[:16], last))
                        elif aux["fc"] + FC_ROLLBACK_TOL < last:
                            ev.append("FRAME-COUNTER ROLLBACK on %s: %d -> %d (suspected replay)"
                                      % (src.hex()[:16], last, aux["fc"]))
                    self.counters[ck] = aux["fc"]
                continue
            aps = nwk["rest"]
            if len(aps) >= 3 and (aps[0] & 3) == 1 and not ((aps[0] >> 5) & 1):
                if aps[2] in (0x11, 0x12): ev.append("DLK relay message (key negotiation)")
                if aps[2] == 0x09:         ev.append("APS Switch-Key (rotation trigger)")
            so = ztr.aps_sec_off(aps)
            if so is not None:
                r = ztr.try_recover(aps, so, self.keyrings, cand)
                if r and len(r[1]) >= 18 and r[1][0] == 0x05 and r[1][1] == 0x01:
                    k = r[1][2:18]
                    if k.hex() not in self.seen_tk:
                        self.seen_tk.add(k.hex())
                        ev.append("TRANSPORT-KEY RECOVERED under %s: NETWORK KEY = %s  <-- legacy/exposed"
                                  % (r[0], k.hex()))
                        if self.nwk_key is None:
                            self.nwk_key = k; self.key_from = "recovered"
                else:
                    if so is not None:
                        ev.append("Transport-Key present but SEALED (DLK) — not recoverable passively")
        # opportunistically adopt a supplied key that decrypts this channel
        if self.nwk_key is None and self.cand_keys:
            for ck in self.cand_keys:
                ok = 0
                for fr in frames:
                    mac = ztr.parse_mac(fr["f"])
                    if not mac or mac["ftype"] != 1: continue
                    nwk = ztr.parse_nwk(mac["payload"])
                    if not nwk or not nwk["secure"]: continue
                    aux = ztr.parse_nwk_aux(nwk["rest"])
                    if aux and ztr.nwk_decrypt(mac["payload"], nwk["hdrlen"], aux, ck) is not None:
                        ok += 1
                if ok:
                    self.nwk_key = ck; self.key_from = "supplied"
                    ev.append("supplied network key matches this channel (%d frames) — live decrypt on" % ok)
                    break
        # live decrypt tally for this window
        dec = tot = tog = 0
        if self.nwk_key:
            for fr in frames:
                mac = ztr.parse_mac(fr["f"])
                if not mac or mac["ftype"] != 1: continue
                nwk = ztr.parse_nwk(mac["payload"])
                if not nwk or not nwk["secure"]: continue
                aux = ztr.parse_nwk_aux(nwk["rest"])
                if not aux: continue
                tot += 1
                pt = ztr.nwk_decrypt(mac["payload"], nwk["hdrlen"], aux, self.nwk_key)
                if pt is None: continue
                dec += 1
                a = ztr.parse_aps_data(pt)
                if a and a["cluster"] == 0x0006 and len(a["zcl"]) >= 3 and (a["zcl"][0] & 3) == 1 and a["zcl"][2] == 0x02:
                    tog += 1
        # collapse repeated identical events within the window into "  (xN)"
        collapsed = []
        for e in ev:
            if collapsed and collapsed[-1][0] == e:
                collapsed[-1][1] += 1
            else:
                collapsed.append([e, 1])
        ev = [("%s  (x%d)" % (e, n)) if n > 1 else e for e, n in collapsed]
        return ev, (dec, tot, tog)

def run_watch(channel, iface, capture_cmd, creds, window, rounds, demo_files=None, verbose=False):
    print("\n" + "=" * 86)
    if demo_files is not None:
        print("  PHASE 3 — DEMO REPLAY  (supplied captures as sequential windows)")
        print("  (--watch %d is advisory in demo mode; a hardware run parks on that channel)" % channel)
    else:
        print("  PHASE 3 — LIVE WATCH on channel %d  (%.1fs windows)" % (channel, window))
        print("  Ctrl-C to stop.")
    print("=" * 86)
    state = LiveState(creds)
    i = 0
    try:
        while True:
            if demo_files is not None:
                if i >= len(demo_files): break
                frames, _ = ztr.read_capture(demo_files[i]); src = os.path.basename(demo_files[i])
            else:
                if rounds and i >= rounds: break
                try:
                    frames = capture_window(iface, channel, window, capture_cmd, verbose); src = ""
                except RuntimeError as e:
                    print("  [capture error] %s" % e); break
            ev, (dec, tot, tog) = state.update(frames)
            stamp = time.strftime("%H:%M:%S")
            head = "  [%s] win %d: %d frames" % (stamp, i + 1, len(frames))
            if state.nwk_key:
                head += " | decrypt %d/%d (%s key) | toggles %d" % (dec, tot, state.key_from, tog)
            if src: head += " | %s" % src
            print(head)
            for e in ev:
                print("        * " + e)
            i += 1
    except KeyboardInterrupt:
        print("\n  stopped by user.")
    # closing summary
    print("  " + "-" * 82)
    print("  Devices seen : %d   key-sequences: %s   rotation: %s"
          % (len(state.roster), sorted(state.keyseqs) or "-",
             "yes" if len(state.keyseqs) > 1 else "no"))
    if state.nwk_key:
        print("  Network key  : %s  (%s)" % (state.nwk_key.hex(), state.key_from))
    else:
        print("  Network key  : not available (DLK sealed, or supply one via --creds)")

# ---------------------------------------------------------------- CLI
def parse_channels(spec):
    out = []
    for part in str(spec).split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-"); out += list(range(int(a), int(b) + 1))
        elif part:
            out.append(int(part))
    return [c for c in out if 11 <= c <= 26] or ZIGBEE_CHANNELS

# ---------------------------------------------------------------- device / interface scan
SNIFFER_TAGS = {           # friendly name -> (extcap-interface substring, capture-cmd template)
    "nrf": ("nrf802154_sniffer",
            "tshark -i {iface} --channel {channel} -a duration:{duration} -w {outfile} -q"),
    "ti":  ("ti_cc",
            "tshark -i {iface} -o 'ti_wsn.channel:{channel}' -a duration:{duration} -w {outfile} -q"),
    "whsniff": ("whsniff",
            "tshark -i {iface} -a duration:{duration} -w {outfile} -q"),
}

def list_extcap_interfaces():
    """Return [(name, description)] from `tshark -D`. Empty if tshark absent/fails."""
    if not have_tshark():
        return []
    try:
        p = subprocess.run(["tshark", "-D"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
        out = []
        for ln in p.stdout.decode("utf-8", "ignore").splitlines():
            # format: "N. iface_name (Friendly description)"
            ln = ln.strip()
            if not ln or "." not in ln:
                continue
            body = ln.split(".", 1)[1].strip()
            if " (" in body and body.endswith(")"):
                name, desc = body[:body.rindex(" (")], body[body.rindex(" (")+2:-1]
            else:
                name, desc = body, ""
            out.append((name, desc))
        return out
    except Exception:
        return []

def list_serial_hint():
    """Optional pyserial scan -> list of 'PORT  VID:PID  product' strings (hints only)."""
    if _list_ports is None:
        return []
    hints = []
    for p in _list_ports.comports():
        vidpid = ("%04x:%04x" % (p.vid, p.pid)) if (p.vid and p.pid) else "----:----"
        nordic = (p.vid in (0x1915, 0x1366)) if p.vid else False   # Nordic / SEGGER J-Link
        hints.append("%s  %s  %s%s" % (p.device, vidpid, (p.product or p.description or "?"),
                                       "   <- likely Nordic sniffer" if nordic else ""))
    return hints

def find_sniffer_interfaces(sniffer_tag_substr):
    """extcap interfaces whose name matches the chosen sniffer family."""
    return [(n, d) for (n, d) in list_extcap_interfaces() if sniffer_tag_substr in n.lower()]

# ---------------------------------------------------------------- configuration
def default_config_path():
    return os.path.join(_HERE, "zigbee_live.conf")

def load_config(path):
    cp = configparser.ConfigParser()
    if os.path.isfile(path):
        cp.read(path)
    return cp

def save_config(cp, path):
    with open(path, "w") as f:
        cp.write(f)

def ensure_cred_file(real, example):
    """Copy an .example template to its real (git-ignored) name on first run.
       Templates may live next to the script or under an examples/ subfolder."""
    real_path = real if os.path.isabs(real) else os.path.join(_HERE, real)
    if os.path.isfile(real_path):
        return real_path, False
    candidates = [os.path.join(_HERE, example), os.path.join(_HERE, "examples", example)]
    if _REPO_ROOT:
        candidates.append(os.path.join(_REPO_ROOT, "examples", example))
    for cand in candidates:
        if os.path.isfile(cand):
            shutil.copyfile(cand, real_path)
            return real_path, True
    return (real_path if os.path.isfile(real_path) else None), False

def first_run_wizard(path):
    """Interactive first-run setup. Returns a populated ConfigParser (and writes it)."""
    print("\n" + "-" * 86)
    print("  FIRST-RUN SETUP — no config found, creating %s" % os.path.basename(path))
    print("-" * 86)
    # 1) sniffer family
    sniffer = "nrf"
    try:
        s = input("  Sniffer type [nrf]/ti/whsniff: ").strip().lower()
        if s in SNIFFER_TAGS: sniffer = s
    except EOFError:
        pass
    tag, cmd_tmpl = SNIFFER_TAGS[sniffer]

    # 2) interface — scan extcap, fall back to raw serial hints / manual entry
    ifaces = find_sniffer_interfaces(tag)
    if not ifaces:
        print("  No '%s' extcap interface found via `tshark -D`." % tag)
        for h in list_serial_hint():
            print("    serial hint: %s" % h)
    iface = ""
    if len(ifaces) == 1:
        iface = ifaces[0][0]
        print("  Using the only matching interface: %s" % iface)
    elif len(ifaces) > 1:
        print("  Multiple matching interfaces:")
        for i, (n, d) in enumerate(ifaces, 1):
            print("    [%d] %s  (%s)" % (i, n, d))
        try:
            sel = input("  Select interface [1]: ").strip()
            iface = ifaces[int(sel) - 1][0] if sel.isdigit() else ifaces[0][0]
        except (EOFError, IndexError, ValueError):
            iface = ifaces[0][0]
    if not iface:
        try:
            iface = input("  Enter capture interface name manually: ").strip()
        except EOFError:
            iface = tag  # best-effort placeholder; user can edit the conf later

    # 3) credential files from templates
    nk, made_nk = ensure_cred_file("network_keys.txt", "network_keys.example.txt")
    ic, made_ic = ensure_cred_file("install_codes.txt", "install_codes.example.txt")
    for made, name in ((made_nk, "network_keys.txt"), (made_ic, "install_codes.txt")):
        if made:
            print("  Created %s from template (DEMO values — edit it with your own)." % name)

    cp = configparser.ConfigParser()
    cp["capture"] = {"interface": iface, "sniffer": sniffer, "capture_cmd": cmd_tmpl}
    cp["scan"] = {"channels": "11-26", "scan_seconds": "10", "window": "2.0"}
    cp["credentials"] = {"network_keys": nk or "network_keys.txt",
                         "install_codes": ic or "install_codes.txt"}
    save_config(cp, path)
    print("  Saved %s. Re-run anytime; use --reconfigure to redo this setup." % os.path.basename(path))
    print("-" * 86)
    return cp

def verify_interface(cp):
    """Re-check the stored interface still exists (COM ports change on replug)."""
    want = cp["capture"].get("interface", "")
    tag, _ = SNIFFER_TAGS.get(cp["capture"].get("sniffer", "nrf"), SNIFFER_TAGS["nrf"])
    names = [n for (n, _d) in list_extcap_interfaces()]
    if want and want not in names:
        matches = find_sniffer_interfaces(tag)
        if len(matches) == 1:
            print("  ! stored interface '%s' not found; auto-switching to '%s' (replugged?)."
                  % (want, matches[0][0]))
            cp["capture"]["interface"] = matches[0][0]
        elif matches:
            print("  ! stored interface '%s' not found. Available: %s"
                  % (want, ", ".join(n for n, _ in matches)))
            print("    edit zigbee_live.conf or run --reconfigure.")
        else:
            print("  ! stored interface '%s' not found and no sniffer detected." % want)
    return cp["capture"].get("interface", "")

# ---------------------------------------------------------------- credential loading
def load_credentials(paths):
    """Merge several credential files (any mix of install codes / passcodes / keys /
       link keys) into one creds dict, using the engine's own parser."""
    merged = {"install_code": [], "passcode": [], "nwk_key": {}, "link_key": {}}
    loaded = []
    for p in paths:
        if not p or not os.path.isfile(p):
            continue
        c = ztr.parse_creds(p)
        merged["install_code"] += c["install_code"]
        merged["passcode"]     += c["passcode"]
        merged["nwk_key"].update(c["nwk_key"])
        merged["link_key"].update(c["link_key"])
        loaded.append(p)
    return merged, loaded

def summarize_credentials(creds):
    ic_ok = ic_bad = 0
    for hexs, _ in creds["install_code"]:
        _, crc_ok, _ = ztr.install_code_psk(hexs)
        if crc_ok is True: ic_ok += 1
        elif crc_ok is False: ic_bad += 1
    bits = ["%d network key(s)" % len(creds["nwk_key"]),
            "%d install code(s)%s" % (len(creds["install_code"]),
              (" [CRC ok %d, bad %d]" % (ic_ok, ic_bad)) if creds["install_code"] else ""),
            "%d passcode(s)" % len(creds["passcode"]),
            "%d link key(s)" % len(creds["link_key"])]
    return "  Credentials loaded: " + ", ".join(bits)

def main():
    a = sys.argv[1:]
    # CLI values start as None so config can fill them; CLI always wins when set.
    cfg_path = default_config_path()
    iface = capture_cmd = None
    channels = scan_seconds = window = None
    watch = None; cli_creds = []; rounds = 0; demo = None; verbose = False; reconfigure = False
    i = 0
    while i < len(a):
        x = a[i]
        if   x == "--iface":        i += 1; iface = a[i]
        elif x == "--capture-cmd":  i += 1; capture_cmd = a[i]
        elif x == "--channels":     i += 1; channels = parse_channels(a[i])
        elif x == "--scan-seconds": i += 1; scan_seconds = float(a[i])
        elif x == "--watch":        i += 1; watch = int(a[i])
        elif x == "--creds":        i += 1; cli_creds.append(a[i])      # combined file (back-compat)
        elif x == "--keys":         i += 1; cli_creds.append(a[i])      # network_keys file
        elif x == "--secrets":      i += 1; cli_creds.append(a[i])      # install_codes file
        elif x == "--config":       i += 1; cfg_path = a[i]
        elif x == "--reconfigure":  reconfigure = True
        elif x == "--window":       i += 1; window = float(a[i])
        elif x == "--rounds":       i += 1; rounds = int(a[i])
        elif x == "--demo":         i += 1; demo = a[i]
        elif x == "--verbose":      verbose = True
        elif x in ("-h", "--help"): print(__doc__); return
        else: print("unknown option:", x); print(__doc__); return
        i += 1

    demo_files = None
    if demo:
        demo_files = sorted(glob.glob(os.path.join(demo, "*.pcapng")) + glob.glob(os.path.join(demo, "*.pcap")))
        if not demo_files:
            sys.exit("--demo: no .pcap/.pcapng files in %s" % demo)

    # ---- configuration: load, or run the first-run wizard (skipped in demo) ----
    cp = load_config(cfg_path)
    cred_paths = list(cli_creds)
    if demo_files is None:
        if reconfigure or not os.path.isfile(cfg_path):
            if not have_tshark() and not reconfigure:
                print("! tshark not found on PATH — real capture needs Wireshark/tshark + an 802.15.4 sniffer.")
                print("  You can still validate the whole pipeline with:  --demo <dir-of-pcapng>\n")
                sys.exit(2)
            cp = first_run_wizard(cfg_path)
        # fill unset CLI values from config, then verify the interface is still present
        if iface is None:        iface = cp["capture"].get("interface", "nrf802154_sniffer")
        if capture_cmd is None:  capture_cmd = cp["capture"].get("capture_cmd", DEFAULT_CAPTURE_CMD)
        if channels is None:     channels = parse_channels(cp["scan"].get("channels", "11-26"))
        if scan_seconds is None: scan_seconds = float(cp["scan"].get("scan_seconds", "10"))
        if window is None:       window = float(cp["scan"].get("window", "2.0"))
        if have_tshark():
            iface = verify_interface(cp) or iface
            save_config(cp, cfg_path)
        # credential files from config, unless overridden on the CLI
        if not cred_paths and cp.has_section("credentials"):
            for key in ("network_keys", "install_codes"):
                p = cp["credentials"].get(key, "")
                if p: cred_paths.append(p if os.path.isabs(p) else os.path.join(_HERE, p))
        if not have_tshark():
            print("! tshark not found on PATH — configuration saved, but live capture needs tshark.")
            print("  Validate the pipeline meanwhile with:  --demo <dir-of-pcapng>\n")
            sys.exit(2)
    else:
        # demo mode: pure defaults, optional creds from CLI
        iface = iface or "nrf802154_sniffer"; capture_cmd = capture_cmd or DEFAULT_CAPTURE_CMD
        channels = channels or ZIGBEE_CHANNELS
        scan_seconds = scan_seconds or 10.0; window = window or 2.0

    creds, loaded = load_credentials(cred_paths)

    print("=" * 86)
    print("  Zigbee ONLINE commissioning-security monitor  (live companion to zigbee_trace_runner)")
    print("  engine: zbsec.engine   public key: ZigBeeAlliance09  key-transport %s"
          % ztr.keyed_hash(ztr.ZBA09, 0).hex())
    if demo_files is None:
        print("  interface: %s" % iface)
        print("  capture  : %s" % capture_cmd.format(iface=iface, channel="<ch>", duration="<dwell>", outfile="<tmp>"))
    if loaded:
        print(summarize_credentials(creds))
        print("  from: %s" % ", ".join(os.path.basename(p) for p in loaded))
    print("=" * 86)

    results = run_scan(channels, scan_seconds, iface, capture_cmd, demo_files, verbose)
    best = run_propose(results)

    if watch is None and demo_files is None and best is not None:
        try:
            ans = input("\nWatch a channel now? enter channel number (or Enter to skip): ").strip()
        except EOFError:
            ans = ""
        if ans.isdigit(): watch = int(ans)
    if watch is not None:
        wfiles = None
        if demo_files is not None:
            # in demo, "watch" replays the slices that belong to the chosen channel index set;
            # simplest: replay all demo files as sequential live windows.
            wfiles = demo_files
        run_watch(watch, iface, capture_cmd, creds, window, rounds, wfiles, verbose)
    elif demo_files is not None:
        # exercise the live loop too, so --demo covers all three phases
        run_watch(best or channels[0], iface, capture_cmd, creds, window, rounds, demo_files, verbose)

    print("\n[+] done.")

if __name__ == "__main__":
    main()
