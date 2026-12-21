#!/usr/bin/env bash
# Record what Apple clients send, on a macOS machine (GitHub Actions runner): Safari in
# every iOS Simulator runtime, a URLSession client inside each simulator, Safari on
# macOS and a URLSession client on macOS. Uses scripts/device_capture.py (pages /auto
# and /urlsession) on 127.0.0.1; the captures go to $OUT (default ./captures).
#
#   bash scripts/apple_capture.sh [--no-sim] [--no-mac] [--runtimes REGEX] [--mac-rounds N]
#                                 [--download 18.0,17.0]
#
# --download fetches iOS Simulator runtimes the runner image lacks (xcodebuild
# -downloadPlatform iOS -buildVersion V, from Apple without an account) before the run.
#
# --mac-rounds N opens the macOS Safari pages N times, each in a new Safari process
# (more QUIC connections to tell the stable parts from the random ones).
#
# Needs Xcode with simulator runtimes, python3 with aioquic h2 hpack cryptography,
# and sudo (for /etc/hosts and the macOS trust settings).
set -uo pipefail
cd "$(dirname "$0")/.."
HOST=tamamo-capture.test
OUT=${OUT:-$PWD/captures}
STATE=${TMPDIR:-/tmp}/tamamo-capture-ca  # not in $OUT: it holds the CA key
SIM=1 MAC=1 RUNTIMES=. MAC_ROUNDS=1 DOWNLOAD=()
while [ $# -gt 0 ]; do
  case $1 in
    --no-sim) SIM=0 ;;
    --no-mac) MAC=0 ;;
    --runtimes) RUNTIMES=$2; shift ;;
    --mac-rounds) MAC_ROUNDS=$2; shift ;;
    --download) IFS=, read -ra DOWNLOAD <<< "$2"; shift ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
for V in ${DOWNLOAD[@]+"${DOWNLOAD[@]}"}; do  # bash 3.2 and set -u: an empty array is unset
  [[ $V =~ ^[0-9]+(\.[0-9]+)*$ ]] || { echo "--download: $V is not a version such as 18.0" >&2; exit 2; }
done
mkdir -p "$OUT"
(umask 077 && mkdir -p "$STATE")
BASE="https://$HOST:8443"

for V in ${DOWNLOAD[@]+"${DOWNLOAD[@]}"}; do
  echo "::group::download iOS $V runtime"
  xcodebuild -downloadPlatform iOS -buildVersion "$V" 2>&1 | tail -n 20 | tee "$OUT/download-$V.txt" || true
  echo "::endgroup::"
done
{ sw_vers; uname -m; xcodebuild -version; xcrun simctl list runtimes; } > "$OUT/env.txt" 2>&1
grep -q " $HOST\$" /etc/hosts || echo "127.0.0.1 $HOST" | sudo tee -a /etc/hosts >/dev/null

PYTHONPATH=scripts:tests:. python3 scripts/device_capture.py serve --ip 127.0.0.1 --no-mdns --name "$HOST" \
  --extra-ports --tcp-delay-after-quic 2 --out "$OUT" --state "$STATE" > "$OUT/server.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null' EXIT
for _ in $(seq 60); do
  [ -f "$STATE/ca.pem" ] && nc -z 127.0.0.1 8443 2>/dev/null && break
  sleep 1
done
nc -z 127.0.0.1 8443 || { cat "$OUT/server.log"; exit 1; }

done_count() { cat "$OUT"/capture-*.jsonl 2>/dev/null | grep -c '"path": "/auto/done"'; }
# a marker request in the log before every client, so the records can be told apart
mark() { curl -sk -o /dev/null "https://127.0.0.1:8443/api/marker?client=$1" || true; }
wait_done() {  # wait_done PREVIOUS_COUNT SECONDS
  local t=0
  while [ "$(done_count)" -le "$1" ] && [ $t -lt "$2" ]; do sleep 2; t=$((t + 2)); done
  [ "$(done_count)" -gt "$1" ]
}

cat > "$OUT/urlsession.swift" <<'SWIFT'
import Foundation
// GET twice on one connection, a POST, a GET after the idle close (may follow Alt-Svc
// to HTTP/3), and a GET that assumes HTTP/3.
let base = CommandLine.arguments[1]
func send(_ path: String, post: Bool = false, h3: Bool = false) {
    var req = URLRequest(url: URL(string: base + path)!)
    if post {
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = "{\"a\":1}".data(using: .utf8)
    }
    if h3, #available(iOS 14.5, macOS 11.3, *) { req.assumesHTTP3Capable = true }
    let done = DispatchSemaphore(value: 0)
    URLSession.shared.dataTask(with: req) { data, resp, err in
        let code = (resp as? HTTPURLResponse)?.statusCode ?? -1
        print(path, code, err.map { "\($0)" } ?? String(data: data ?? Data(), encoding: .utf8) ?? "")
        done.signal()
    }.resume()
    _ = done.wait(timeout: .now() + 20)
}
send("/urlsession?n=1")
send("/urlsession?n=2")
send("/api/post", post: true)
sleep(6)
send("/urlsession?n=3")
sleep(6)
send("/urlsession?n=4", h3: true)
SWIFT

ARCH=$(uname -m)
if [ "$SIM" = 1 ]; then
  xcrun --sdk iphonesimulator swiftc -target "$ARCH-apple-ios15.0-simulator" "$OUT/urlsession.swift" \
    -o "$OUT/urlsession-sim" || echo "simulator URLSession client: build failed"
  # newest runtime per iOS major.minor
  xcrun simctl list runtimes -j | python3 -c '
import json, re, sys
rts = [r for r in json.load(sys.stdin)["runtimes"] if r.get("isAvailable") and r.get("platform", r["name"]).startswith("iOS")]
best = {}
for r in rts:
    v = tuple(int(x) for x in r["version"].split("."))
    if re.search(sys.argv[1], r["version"]) and (v[:2] not in best or v > best[v[:2]][0]):
        best[v[:2]] = (v, r)
for v, r in sorted(best.values(), key=lambda x: x[0]):
    phones = [d["identifier"] for d in r.get("supportedDeviceTypes", []) if d.get("productFamily") == "iPhone"]
    print(r["identifier"], r["version"], phones[-1] if phones else "com.apple.CoreSimulator.SimDeviceType.iPhone-15")
' "$RUNTIMES" > "$OUT/runtimes.txt"
  cat "$OUT/runtimes.txt"
  while read -r RT VER DT; do
    echo "::group::iOS $VER ($DT)"
    UDID=$(xcrun simctl create "cap-$VER" "$DT" "$RT") || { echo "create failed"; echo "::endgroup::"; continue; }
    xcrun simctl boot "$UDID" && xcrun simctl bootstatus "$UDID" -b > /dev/null
    xcrun simctl keychain "$UDID" add-root-cert "$STATE/ca.pem"
    N=$(done_count)
    mark "ios-sim-safari-$VER"
    xcrun simctl openurl "$UDID" "$BASE/auto"
    if ! wait_done "$N" 180; then
      echo "iOS $VER: Safari did not finish"
      xcrun simctl io "$UDID" screenshot "$OUT/ios-$VER.png" || true
    fi
    if [ -x "$OUT/urlsession-sim" ]; then
      mark "ios-sim-urlsession-$VER"
      xcrun simctl spawn "$UDID" "$OUT/urlsession-sim" "$BASE" > "$OUT/urlsession-ios-$VER.txt" 2>&1 || true
    fi
    xcrun simctl shutdown "$UDID"; xcrun simctl delete "$UDID"
    echo "::endgroup::"
  done < "$OUT/runtimes.txt"
fi

if [ "$MAC" = 1 ]; then
  echo "::group::macOS"
  sudo security authorizationdb write com.apple.trust-settings.admin allow
  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$STATE/ca.pem"
  for ROUND in $(seq "$MAC_ROUNDS"); do
    N=$(done_count)
    mark "macos-safari-$(sw_vers -productVersion)-$ROUND"
    open -a Safari "$BASE/auto"
    wait_done "$N" 180 || { echo "macOS Safari did not finish"; screencapture -x "$OUT/macos-$ROUND.png" || true; }
    osascript -e 'quit app "Safari"' || true
    sleep 3
  done
  if swiftc "$OUT/urlsession.swift" -o "$OUT/urlsession-mac"; then
    mark "macos-urlsession-$(sw_vers -productVersion)"
    "$OUT/urlsession-mac" "$BASE" > "$OUT/urlsession-macos.txt" 2>&1 || true
  fi
  echo "::endgroup::"
fi
sleep 3
kill $SERVER 2>/dev/null
PYTHONPATH=scripts:tests:. python3 scripts/device_capture.py summary "$OUT"/capture-*.jsonl | cut -c1-220 > "$OUT/summary.txt" || true
grep -c . "$OUT/summary.txt" || true
