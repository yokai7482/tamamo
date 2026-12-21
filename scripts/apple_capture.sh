#!/usr/bin/env bash
# Record what Apple clients send, on a macOS machine (GitHub Actions runner): Safari in
# every iOS Simulator runtime, a URLSession client inside each simulator, Safari on
# macOS and a URLSession client on macOS. Uses scripts/device_capture.py (pages /auto
# and /urlsession) on 127.0.0.1; the captures go to $OUT (default: captures in the
# checkout; a relative OUT, like --state, is taken from the directory it was started in).
#
#   bash scripts/apple_capture.sh [--no-sim] [--no-mac] [--runtimes REGEX] [--mac-rounds N]
#                                 [--download 18.0,17.0] [--state DIR]
#
# --download fetches iOS Simulator runtimes the runner image lacks (xcodebuild
# -downloadPlatform iOS -buildVersion V, from Apple without an account) before the run;
# V is a version such as 18.0 or, with Xcode 16.1 or later, a build such as 22A3351. A
# runtime still missing afterwards gets a warning.
#
# --mac-rounds N opens the macOS Safari pages N times, each in a new Safari process
# (more QUIC connections to tell the stable parts from the random ones).
#
# --state DIR keeps the capture CA and its key in DIR, to use them again; without it they
# go to a new private directory that is removed on exit.
#
# Needs Xcode with simulator runtimes, python3 with aioquic h2 hpack cryptography,
# openssl, and sudo. It changes the Mac for the run and undoes the changes on exit, also
# after an error or Ctrl+C (during the undo a closed output pipe is ignored, and so is
# Ctrl+C until the System keychain, the rule and /etc/hosts are restored): it adds
# "127.0.0.1 tamamo-capture.test" to /etc/hosts and, for the macOS rounds, adds the CA
# to the System keychain as a trusted root (unless the keychain has it already, from an
# earlier run with --state: then it stays as it is). For that one command it reads the
# authorization rule com.apple.trust-settings.admin, sets it to allow and writes what it
# read back right after (meanwhile any process can change the admin trust settings without
# a password); on exit it does the same around removing the CA's trust setting. On exit
# it removes the CA's trust setting and then the CA from the System keychain (the CA
# stays if its trust setting could not be removed), removes the line it added from
# /etc/hosts (other changes to the file stay), and, last, deletes the simulator it was
# recording in. If a step cannot be undone, it says so, keeps its work directory with the
# saved rule, the CA and a copy of /etc/hosts from before, and exits with 3. If the saved
# rule cannot be written back before the Safari rounds, it stops there (exit 1), and the
# undo on exit tries again. At the start it reads the rule (no sudo needed): if it is allow
# already (for example, left so by tamamo 0.6.1's apple_capture.sh), it says so, whatever
# the options, and prints the command that restores the system default; the run does not
# restore it, and a rule restored while the run goes on stays restored. Run it on a Mac
# where that is acceptable, such as a CI runner. A Safari round on macOS that does not
# finish gets a screenshot only in CI ($CI set): on a Mac of your own it would hold the
# screen.
#
# Exits 1 on an error, 2 on a usage error, and 3 if something could not be undone (see
# the warnings).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
HOST=tamamo-capture.test
# a relative OUT, like --state, is taken from the directory it was started in
case ${OUT:-} in "") OUT=$PWD/captures ;; /*) ;; *) OUT=$OLDPWD/$OUT ;; esac
SIM=1 MAC=1 RUNTIMES=. MAC_ROUNDS=1 DOWNLOAD=() STATE=
usage() {
  echo "$1" >&2
  echo "usage: bash scripts/apple_capture.sh [--no-sim] [--no-mac] [--runtimes REGEX] [--mac-rounds N]" \
    "[--download 18.0,17.0] [--state DIR]" >&2
  exit 2
}
need() { [ $# -gt 1 ] || usage "$1 needs a value"; }
while [ $# -gt 0 ]; do
  case $1 in
    --no-sim) SIM=0 ;;
    --no-mac) MAC=0 ;;
    --runtimes) need "$@"; RUNTIMES=$2; shift ;;
    --mac-rounds) need "$@"; MAC_ROUNDS=$2; shift ;;
    --download) need "$@"; [ -n "${2//[ ,]/}" ] || usage "--download needs a version"
      IFS=, read -ra DOWNLOAD <<< "${2// /}"; shift ;;  # "18.0, 17.0" too
    --state) need "$@"; STATE=$2; shift ;;
    *) usage "unknown argument $1" ;;
  esac
  shift
done
[[ $MAC_ROUNDS =~ ^[1-9][0-9]*$ ]] || usage "--mac-rounds: $MAC_ROUNDS is not a number from 1"
RELEASE='^([0-9]+(\.[0-9]+)*|[0-9]+[A-Z][0-9]+[a-z]?)$'  # 18.0 or the build 22A3351
for V in ${DOWNLOAD[@]+"${DOWNLOAD[@]}"}; do  # bash 3.2 and set -u: an empty array is unset
  [[ $V =~ $RELEASE ]] || usage "--download: $V is not a version such as 18.0 or a build such as 22A3351"
done
case $STATE in ""|/*) ;; *) STATE=$OLDPWD/$STATE ;; esac  # relative to where it was started
BASE="https://$HOST:8443"
HOSTS_LINE="127.0.0.1 $HOST  # apple_capture.sh, removed on exit"
TMP_STATE= WORK= SERVER= UDID= SIM_NAME= HOSTS=0 RULE=0 CA_SHA1= KEEP=0 LEFT=0 SIG=

# KEEP=1 keeps $WORK, with what is needed to undo by hand; LEFT=1 ends the script with 3
undo_failed() { echo "::warning::could not undo: $1"; KEEP=1 LEFT=1; }
# The rule com.apple.trust-settings.admin as it is now, saved in $WORK/rule.plist (reading
# it needs no sudo) for rule_restore.
rule_save() {
  security authorizationdb read com.apple.trust-settings.admin > "$WORK/rule.plist" &&
    [ -s "$WORK/rule.plist" ] || {
      rm -f "$WORK/rule.plist"
      echo "could not read the rule com.apple.trust-settings.admin"
      return 1
    }
}
# At the start, for this warning only: a rule that is allow already is reported whatever
# the options. tamamo 0.6.1's apple_capture.sh set it to allow and never restored it, and a
# run ended by SIGKILL leaves it so too.
rule_check() {
  local rule
  rule=$(security authorizationdb read com.apple.trust-settings.admin) || rule=
  case $rule in
    "") echo "could not read the rule com.apple.trust-settings.admin" ;;
    *"<string>allow</string>"*)
      echo "::warning::the rule com.apple.trust-settings.admin is allow: any process can change the" \
        "admin trust settings without a password (tamamo 0.6.1's apple_capture.sh, for example, left" \
        "it so). This run does not restore it: after this run ends, it is still allow. To restore" \
        "the system default, run:"
      echo "/usr/libexec/PlistBuddy -x -c 'Print :rights:com.apple.trust-settings.admin'" \
        "/System/Library/Security/authorization.plist | sudo security authorizationdb write com.apple.trust-settings.admin"
      echo "For what else 0.6.1 left, see \"If you ran apple_capture.sh from tamamo 0.6.1\" in docs/development.md." ;;
  esac
}
# The rule is allow only around add-trusted-cert and remove-trusted-cert. Each time, the rule
# is read just before, not at the start: one restored meanwhile (as the warning above asks)
# is written back restored. RULE=1 from just before it is set to allow until the saved rule
# is written back, so cleanup knows whether it may still be open; while RULE is 1, the rule
# is not read again, since it may be this run's allow.
rule_allow() {
  [ "$RULE" = 1 ] || rule_save || return 1
  RULE=1
  sudo security authorizationdb write com.apple.trust-settings.admin allow
}
rule_restore() {  # 1 if the saved rule could not be written back: RULE stays 1
  [ "$RULE" = 1 ] || return 0
  sudo security authorizationdb write com.apple.trust-settings.admin < "$WORK/rule.plist" && RULE=0
}
# the simulator of this run, by its UDID, or by its name if simctl create was interrupted
# before the UDID was known (the name ends in this run's random suffix: no other device)
sim_delete() {
  local d ids=$UDID
  if [ -z "$ids" ] && [ -n "$SIM_NAME" ]; then
    # a list that failed or that Ctrl+C ended (xcrun too: pipefail) is not one without the
    # simulator: it may be left. LEFT only, not KEEP: $WORK holds nothing that deletes it,
    # and in cleanup it is already removed
    if ! ids=$(set -o pipefail; xcrun simctl list devices -j | python3 -c '
import json, sys
for devices in json.load(sys.stdin)["devices"].values():
    for d in devices:
        if d["name"] == sys.argv[1]:
            print(d["udid"])
' "$SIM_NAME"); then
      ids=
      echo "::warning::could not undo: the simulator $SIM_NAME, if simctl create made it: the simulators could not be listed to look for it; to delete it, run:
xcrun simctl delete $SIM_NAME"
      LEFT=1
    fi
  fi
  for d in $ids; do
    xcrun simctl shutdown "$d" 2>/dev/null  # fails if it is not booted
    xcrun simctl delete "$d" || { echo "::warning::could not delete the simulator $d ($SIM_NAME)"; LEFT=1; }
  done
  UDID= SIM_NAME=
}
cleanup() {  # undoes what the steps below did; each step sets its flag first
  # a second Ctrl+C must not end the shell halfway through the undo, nor a write to a
  # closed pipe (bash script 2>&1 | tee log: Ctrl+C ends tee too); children inherit the
  # ignored SIGPIPE and get EPIPE instead
  trap '' INT TERM HUP PIPE
  # once: after a signal trap ran it, the EXIT trap must not run it again
  trap - EXIT
  [ -n "$SERVER" ] && kill "$SERVER" 2>/dev/null
  if [ -n "$CA_SHA1" ]; then
    local certs
    if ! certs=$(security find-certificate -a -Z /Library/Keychains/System.keychain 2>/dev/null) ||
       [ -z "$certs" ]; then
      undo_failed "the CA (SHA-1 $CA_SHA1): could not list the System keychain to look for it"
    else
      case $certs in
        *"SHA-1 hash: $CA_SHA1"*)
          if ! rule_allow; then
            # not tried without allow: it would fail, or ask in a dialog
            undo_failed "the CA (SHA-1 $CA_SHA1) and its trust setting, which stay in the System keychain: the rule com.apple.trust-settings.admin could not be set to allow; to remove them, run in Terminal on the Mac, where a dialog asks for an administrator's password:
sudo security remove-trusted-cert -d \"$WORK/ca.pem\" && sudo security delete-certificate -Z $CA_SHA1 /Library/Keychains/System.keychain"
          elif sudo security remove-trusted-cert -d "$WORK/ca.pem"; then
            rule_restore
            sudo security delete-certificate -Z "$CA_SHA1" /Library/Keychains/System.keychain ||
              undo_failed "the CA in the System keychain (SHA-1 $CA_SHA1)"
          else
            rule_restore
            # without its trust setting removed, the CA stays: no orphaned admin trust setting
            undo_failed "the trust setting of $WORK/ca.pem; the CA (SHA-1 $CA_SHA1) stays in the System keychain"
          fi ;;
      esac  # not in the keychain: adding it failed
    fi
  fi
  # still allow after an interrupted add or a failed write-back: tried again
  rule_restore || undo_failed "the rule com.apple.trust-settings.admin, which may still be allow; to write the saved rule back, run:
sudo security authorizationdb write com.apple.trust-settings.admin < \"$WORK/rule.plist\""
  if [ "$HOSTS" = 1 ]; then
    # /etc/hosts as it is now, without the line added: other changes to it stay
    grep -vxF "$HOSTS_LINE" /etc/hosts > "$WORK/hosts"
    case $? in
      0|1) sudo tee /etc/hosts < "$WORK/hosts" > /dev/null || undo_failed "the line '$HOSTS_LINE' in /etc/hosts" ;;
      *) undo_failed "the line '$HOSTS_LINE' in /etc/hosts" ;;
    esac
  fi
  [ -n "$TMP_STATE" ] && rm -rf "$TMP_STATE"
  if [ "$KEEP" = 1 ]; then
    # what it holds: the saved rule (not if the rule could not be read), the CA, /etc/hosts
    local f kept=
    for f in "rule.plist:the saved rule" "ca.pem:the CA" "hosts.before:/etc/hosts from before the run"; do
      [ -s "$WORK/${f%%:*}" ] && kept="$kept, ${f#*:} (${f%%:*})"
    done
    echo "kept $WORK${kept:+: ${kept#, }}"
  elif [ -n "$WORK" ]; then
    rm -rf "$WORK"
  fi
  # the keychain, the rule and /etc/hosts are done with: Ctrl+C may end the slow step below
  # (the simctl command that runs), and is noted, so that the status below still counts
  trap 'SIG=INT' INT; trap 'SIG=TERM' TERM; trap 'SIG=HUP' HUP
  sim_delete  # last: the slowest step, after everything that touches the Mac's security
  # the script's status: 3 if something could not be undone; else a run that a signal ended
  # ends by that signal, as the shell that started it expects
  [ "$LEFT" = 0 ] || exit 3
  [ -z "$SIG" ] || { trap - "$SIG"; kill -s "$SIG" $$; }
}
trap cleanup EXIT
# a signal runs cleanup in its trap, not through exit and the EXIT trap: bash runs a trap
# that is pending when the EXIT trap starts before the EXIT trap's first command, and an
# exit there would end the shell before the undo. The exit after cleanup is for a signal
# that its kill does not end the shell with.
trap 'SIG=INT; cleanup; exit 130' INT; trap 'SIG=TERM; cleanup; exit 143' TERM
trap 'SIG=HUP; cleanup; exit 129' HUP; trap 'SIG=PIPE; cleanup; exit 141' PIPE
if [ -z "$STATE" ]; then
  # private to this run and removed on exit; not in $OUT: it holds the CA key
  STATE=$(mktemp -d "${TMPDIR:-/tmp}/tamamo-capture-ca.XXXXXX") || exit 1
  TMP_STATE=$STATE
fi
WORK=$(mktemp -d "${TMPDIR:-/tmp}/tamamo-apple.XXXXXX") || exit 1
rule_check  # says so if the rule is allow, whatever the options
mkdir -p "$OUT"

for V in ${DOWNLOAD[@]+"${DOWNLOAD[@]}"}; do
  echo "::group::download iOS $V runtime"
  xcodebuild -downloadPlatform iOS -buildVersion "$V" 2>&1 | tail -n 20 | tee "$OUT/download-$V.txt"
  echo "::endgroup::"
  # a failed download shows only in its log: look for the runtime
  case $(xcrun simctl list runtimes 2>&1 | grep -v unavailable) in
    *"iOS $V "*|*"iOS $V."*|*" - $V)"*) ;;
    *) echo "::warning::iOS $V: the Simulator runtime is still missing after the download (download-$V.txt)" ;;
  esac
done
# a subshell, not a group: cleanup, which a signal runs once it ends, writes to the
# script's output, not to env.txt
( sw_vers; uname -m; xcodebuild -version; xcrun simctl list runtimes ) > "$OUT/env.txt" 2>&1
# the host name, unless /etc/hosts has it already
if ! awk -v h="$HOST" '{ sub(/#.*/, ""); for (i = 2; i <= NF; i++) if ($i == h) found = 1 }
                      END { exit !found }' /etc/hosts; then
  cp /etc/hosts "$WORK/hosts.before"
  HOSTS=1
  { [ -z "$(tail -c 1 /etc/hosts)" ] || echo; echo "$HOSTS_LINE"; } | sudo tee -a /etc/hosts > /dev/null
fi

: > "$WORK/start"  # the log of this run is newer
PYTHONPATH=scripts:tests:. python3 scripts/device_capture.py serve --ip 127.0.0.1 --no-mdns --name "$HOST" \
  --extra-ports --tcp-delay-after-quic 2 --out "$OUT" --state "$STATE" > "$OUT/server.log" 2>&1 &
SERVER=$!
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
    SIM_NAME=cap-$VER-${WORK##*.}  # first: cleanup finds it by this name if create is interrupted
    UDID=$(xcrun simctl create "$SIM_NAME" "$DT" "$RT") ||
      { UDID=; echo "create failed"; sim_delete; echo "::endgroup::"; continue; }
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
    sim_delete
    echo "::endgroup::"
  done < "$OUT/runtimes.txt"
fi

if [ "$MAC" = 1 ]; then
  echo "::group::macOS"
  cp "$STATE/ca.pem" "$WORK/ca.pem"
  SHA1=$(openssl x509 -in "$WORK/ca.pem" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g' | tr a-f A-F)
  if [ -z "$SHA1" ]; then
    echo "could not read the SHA-1 of $STATE/ca.pem: the CA is not trusted"
  elif case $(security find-certificate -a -Z /Library/Keychains/System.keychain 2>/dev/null) in
         *"SHA-1 hash: $SHA1"*) true ;; *) false ;; esac; then
    echo "the CA is in the System keychain already: left as it is"
  else
    CA_SHA1=$SHA1  # first: cleanup removes it, also after Ctrl+C during the next lines
    # allow for the next command only: meanwhile any process may change the admin trust settings
    rule_allow || {
      CA_SHA1=  # not added: nothing for cleanup to look for
      echo "::error::could not set the rule com.apple.trust-settings.admin to allow: the CA is not added, stopping"
      echo "::endgroup::"
      exit 1
    }
    sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$WORK/ca.pem" ||
      echo "could not add the CA as a trusted root"
    rule_restore || {  # not with the rule open: cleanup tries again
      echo "::error::could not write the rule com.apple.trust-settings.admin back: stopping before the Safari rounds"
      echo "::endgroup::"
      exit 1
    }
  fi
  for ROUND in $(seq "$MAC_ROUNDS"); do
    N=$(done_count)
    mark "macos-safari-$(sw_vers -productVersion)-$ROUND"
    open -a Safari "$BASE/auto"
    if ! wait_done "$N" 180; then
      echo "macOS Safari did not finish"
      # only in CI: on a Mac of one's own the whole screen holds other windows and notifications
      if [ -n "${CI:-}" ]; then screencapture -x "$OUT/macos-$ROUND.png" || true; fi
    fi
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
kill "$SERVER" 2>/dev/null
# the log of this run only: a reused $OUT holds those of earlier runs too
find "$OUT" -maxdepth 1 -name 'capture-*.jsonl' -newer "$WORK/start" | sort | while read -r f; do
  PYTHONPATH=scripts:tests:. python3 scripts/device_capture.py summary "$f" | cut -c1-220
done > "$OUT/summary.txt"
grep -c . "$OUT/summary.txt" || true
