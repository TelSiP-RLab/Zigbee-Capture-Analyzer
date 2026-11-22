#!/usr/bin/env bash
# Hardware-free smoke test for both tools. Exercises the offline analyzer against
# the committed captures, then drives the online tool through a fake tshark that
# replays those captures as live channels. Exit non-zero on the first failure.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
chmod +x "$ROOT/tests/fake_tshark/tshark" 2>/dev/null || true   # executable bit can be lost outside git
export PATH="$ROOT/tests/fake_tshark:$PATH"     # fake tshark shadows the real one
OFFLINE="$ROOT/apps/offline/zigbee_trace_runner.py"
ONLINE="$ROOT/apps/online/zigbee_live_runner.py"
ONLINE_DIR="$ROOT/apps/online"

# clean any local config/creds the online tool may have written next to itself
clean_online() { rm -f "$ONLINE_DIR"/zigbee_live.conf "$ONLINE_DIR"/network_keys.txt "$ONLINE_DIR"/install_codes.txt; }
trap clean_online EXIT

pass() { printf '  \033[32mPASS\033[0m  %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; exit 1; }

python3 -c 'import cryptography' 2>/dev/null || { echo "need: pip install cryptography"; exit 2; }

echo "== Offline: apps/offline/zigbee_trace_runner.py =="
OUT="$(python3 "$OFFLINE" captures/*.pcapng 2>/dev/null)"
echo "$OUT" | grep -q "RECOVERED"   && pass "legacy join -> RECOVERED"   || fail "expected a RECOVERED verdict"
echo "$OUT" | grep -q "6b66303f2158495f37c03d7e98632b86" && pass "legacy network key recovered from capture" || fail "legacy key not recovered"
echo "$OUT" | grep -q "MIXED-EXPOSED"   && pass "mixed stack -> MIXED-EXPOSED"   || fail "expected a MIXED-EXPOSED verdict"
echo "$OUT" | grep -q "PROTECTED"   && pass "R23 DLK -> PROTECTED/SEALED" || fail "expected a PROTECTED verdict"
# per-capture verdicts must reproduce Table 2 of the paper (all thirteen captures)
for pair in C01:RECOVERED C02:PROTECTED C03:PROTECTED C04:PROTECTED C05:PROTECTED \
            C06:NEG-CONTROL C07:NEG-CONTROL C08:NEG-CONTROL C09:PROTECTED C10:PROTECTED \
            C11:PROTECTED C12:MIXED-EXPOSED C13:PROTECTED; do
  cap="${pair%%:*}"; want="${pair#*:}"
  got="$(echo "$OUT" | awk -v c="$cap" '$1 ~ "^"c"_" && NF>=2 {v=$2} END{print v}')"
  [ "$got" = "$want" ] && pass "$cap -> $want (Table 2)" || fail "$cap: expected $want, got '${got}'"
done

echo "== Online: apps/online/zigbee_live_runner.py (via fake tshark) =="
clean_online   # ensure a genuine first run
S="$(python3 "$ONLINE" --scan-seconds 3 </dev/null 2>/dev/null)"
echo "$S" | grep -q "PHASE 1 — CHANNEL SCAN" && pass "channel scan ran"        || fail "scan phase missing"
echo "$S" | grep -q "RECOVERED"              && pass "scan classified a legacy channel" || fail "no RECOVERED channel"
echo "$S" | grep -q "MIXED-EXPOSED"          && pass "scan classified the mixed-exposed channel" || fail "no MIXED-EXPOSED channel"
echo "$S" | grep -q "RECOMMENDED: watch"     && pass "proposals produced a recommendation"   || fail "no recommendation"
[ -f "$ONLINE_DIR/zigbee_live.conf" ] && pass "config written on first run"  || fail "config not created"
[ -f "$ONLINE_DIR/network_keys.txt" ] && pass "credential files created from templates (examples/)" || fail "cred files not created"
# live watch on the legacy channel: must recover the key and decrypt
W="$(python3 "$ONLINE" --watch 11 --rounds 1 --window 1 </dev/null 2>/dev/null)"
echo "$W" | grep -q "TRANSPORT-KEY RECOVERED" && pass "live watch recovered the legacy key" || fail "live key recovery missing"
echo "$W" | grep -q "decrypt 33/33"           && pass "live decryption of recovered traffic" || fail "live decrypt missing"

echo
echo "All checks passed."
