"""Hardware-free unit + golden-verdict tests for the online tool and the shared engine.

These pin the invariants introduced by the scoped/shape-validated TLV decode and the scan
verdicts, so `--demo` goes from "it runs" to "it reproduces Table 2". Run with:

    pytest -q tests/test_live_runner.py

The region-shape tests need no captures. The capture-backed tests use the committed
dataset in captures/ and are skipped if a capture is absent.
"""
import os, sys, glob, importlib.util
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

# the live runner lives under apps/online/ and imports zbsec.engine at import time
_LIVE = os.path.join(ROOT, "apps", "online", "zigbee_live_runner.py")
_spec = importlib.util.spec_from_file_location("zigbee_live_runner", _LIVE)
zlr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(zlr)
from zbsec import engine as ztr


# ---- TLV encoding helpers (R23: Tag | Length[=value_len-1] | Value) -------------------
def node_tlv(method, selector, eui_hex):          # value = method|selector|EUI-64 (10 B)
    return bytes([0x00, 0x09, method, selector]) + bytes.fromhex(eui_hex)

def point_tlv(eui_hex, point):                    # value = EUI-64|32-byte point (40 B)
    return bytes([0x00, 0x27]) + bytes.fromhex(eui_hex) + point

def _acc():
    return {"node": None, "points": [], "frag": None, "seen": set()}

def _capture(prefix):
    g = sorted(glob.glob(os.path.join(ROOT, "captures", prefix + "_*.pcapng")))
    return g[0] if g else None


# ---- 1. shape validation of a key-negotiation payload region --------------------------
def test_region_reads_valid_node():
    acc = _acc()
    ztr._scan_tlv_region(node_tlv(0x02, 0x01, "f4ce36118420e086") + b"\x00" * 2, acc)
    assert acc["node"] is not None and acc["node"][0] == 0x02 and acc["node"][1] == 0x01

def test_region_reads_point():
    pt = bytes(range(32)); acc = _acc()
    ztr._scan_tlv_region(point_tlv("f4ce36beb374a371", pt) + b"\x00" * 2, acc)
    assert any(p == pt.hex() for _eui, p in acc["points"])

def test_region_rejects_truncated_node():
    acc = _acc()
    ztr._scan_tlv_region(b"\x00\x09\x02\x01\x11\x22", acc)   # no room for the EUI-64
    assert acc["node"] is None


# ---- 2. decode_tlvs is scoped to real key-negotiation carriers ------------------------
def test_decode_scopes_out_non_carriers():
    # a legacy capture has no R23 key-negotiation frames -> no TLVs at all (no stray frag)
    p = _capture("C01")
    if not p:
        pytest.skip("capture not present: C01")
    frames, _ = ztr.read_capture(p)
    t = ztr.decode_tlvs(frames)
    assert t["node"] is None and t["points"] == [] and t["frag"] is None

def test_decode_reads_c03_appendix_b():
    p = _capture("C03")
    if not p:
        pytest.skip("capture not present: C03")
    frames, _ = ztr.read_capture(p)
    t = ztr.decode_tlvs(frames)
    assert t["node"] == (0x02, 0x01, "f4ce36118420e086")   # SHA-256 / install code / TC EUI
    assert len(t["points"]) == 2 and t["frag"] is not None


# ---- 3. scan_frames takes method/selector only from the validated decoder -------------
def test_scan_sets_method_from_c03():
    p = _capture("C03")
    if not p:
        pytest.skip("capture not present: C03")
    frames, _ = ztr.read_capture(p)
    st = zlr.scan_frames(frames)
    assert st["method"] == 0x02 and st["sel"] == 0x01

def test_scan_no_method_on_legacy():
    p = _capture("C01")
    if not p:
        pytest.skip("capture not present: C01")
    frames, _ = ztr.read_capture(p)
    st = zlr.scan_frames(frames)
    assert st["method"] is None and st["sel"] is None


# ---- 4. golden verdicts over the committed dataset (reproduce Table 2) -----------------
@pytest.mark.parametrize("prefix,expect_state", [
    ("C01", "RECOVERED"),        # legacy global-key join
    ("C03", "PROTECTED(DLK)"),   # R23 DLK, install code / SHA-256
    ("C12", "MIXED-EXPOSED"),    # mixed 3.0 + R23
    ("C13", "PROTECTED(DLK)"),   # mitigation: legacy joiner refused, no key exposed
])
def test_scan_verdicts(prefix, expect_state):
    p = _capture(prefix)
    if not p:
        pytest.skip("capture not present: " + prefix)
    frames, _ = ztr.read_capture(p)
    st = zlr.scan_frames(frames)
    st["_ch"] = 0
    state, _opps = zlr.classify(st)
    assert state == expect_state, "%s -> %s (expected %s)" % (os.path.basename(p), state, expect_state)
