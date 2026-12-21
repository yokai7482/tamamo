#!/usr/bin/env bash
# Record what Android clients send, in a booted Android Emulator (GitHub Actions:
# .github/workflows/android-capture.yml): Chrome, okhttp 4.12 over the system TLS
# provider (Conscrypt), and HttpURLConnection (the platform's com.android.okhttp).
# Uses scripts/device_capture.py (page /auto) on the host's 127.0.0.1, which the
# emulator reaches as 10.0.2.2; the captures go to $OUT (default: captures in the
# checkout; a relative OUT is taken from the directory the script was started in).
#
#   bash scripts/android_capture.sh [--no-chrome] [--no-okhttp] [--chromium-snapshot]
#
# Chrome resolves tamamo-capture.test through --host-resolver-rules (TCP and QUIC)
# and trusts the capture CA as a user CA; if it does not reach /auto/done, the round
# is repeated with --ignore-certificate-errors-spki-list. Chrome drops the QUIC handshake
# with a certificate from a user CA (not a known root), so if no HTTP/3 request came,
# one more round with --origin-to-force-quic-on records HTTP/3 (marker "-forcequic").
# Every record comes from 127.0.0.1 (the emulator's NAT), so only the marker requests
# (android-<sdk>-chrome-<version>, -okhttp, -urlconnection) tell the clients apart.
#
# Chrome is the one the system image ships, as old as the image. Seen on the
# google_apis x86_64 images: Chrome 69 (API 24, 26, 28), 74 (29), 83 (30), 91 (31),
# 120 (32), 109 (33), 113 (34), 124 (35), 133 (36). Chrome 91 and older do not speak
# QUIC version 1, the only one the server has, so there is no HTTP/3 below API 32.
#
# --chromium-snapshot (experimental): also install and record the newest Chromium
# snapshot (Android_Arm64, ~400 MB, org.chromium.chrome), in a single process since its
# renderer crashes under the arm64 translation of the x86_64 images. Works on API 36
# only: the API 33 image has no arm64 translation, and on API 30, 32, 34 and 35
# Chromium crashes in the translation (SIGILL, SIGSEGV) or loads nothing. A snapshot
# that was installed before is replaced by the newest one (adb install -r, without -g:
# no permissions granted beyond the notification one, which is revoked on exit) and
# stays replaced: the earlier version is not put back.
#
# OkCapture (scripts/android/OkCapture.java) runs with app_process; $OKCAP is a
# prebuilt okcap.jar, otherwise scripts/android/build_okcap.sh builds it.
#
# Needs adb with a google_apis image (adb root), python3 with aioquic h2 hpack
# cryptography, openssl, curl, timeout (GNU coreutils; on macOS gtimeout, from
# Homebrew's coreutils) for OkCapture, and a JDK and $ANDROID_HOME to build OkCapture.
# Runs only on an emulator ($ANDROID_SERIAL, or the one device adb sees), and on exit
# undoes what it changed on the device (signals and a closed output pipe during the undo
# are ignored; with timeout, each adb command of the undo is given up after 30 s): it
# removes the user CA, Chrome's command line and its files in /data/local/tmp, clears
# the debug app, puts the stay-awake setting back, revokes the notification permission
# it granted, uninstalls the Chromium snapshot if it was not installed before, and ends
# adb root if adbd did not run as root before. A step of the undo that fails or is given
# up gets a warning that names what may be left and the command that undoes it.
# Exits 1 if Chrome did not reach /auto/done or a client request failed, and 3 if
# something could not be undone (see the warnings).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
HOST=tamamo-capture.test
HOST_IP=10.0.2.2  # the host's loopback, seen from the emulator
# a relative OUT is taken from the directory the script was started in
case ${OUT:-} in "") OUT=$PWD/captures ;; /*) ;; *) OUT=$OLDPWD/$OUT ;; esac
CHROME=1 OKHTTP=1 SNAPSHOT=0
while [ $# -gt 0 ]; do
  case $1 in
    --no-chrome) CHROME=0 ;;
    --no-okhttp) OKHTTP=0 ;;
    --chromium-snapshot) SNAPSHOT=1 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
# GNU coreutils' timeout, which macOS has only as gtimeout from Homebrew's coreutils
TIMEOUT=$(command -v timeout || command -v gtimeout)
if [ "$OKHTTP" = 1 ] && [ -z "$TIMEOUT" ]; then
  echo "OkCapture needs timeout or gtimeout (GNU coreutils; on macOS: brew install coreutils); or pass --no-okhttp" >&2
  exit 2
fi
BASE="https://$HOST:8443"
DEV=/data/local/tmp
SNAP_PKG=org.chromium.chrome
FAILED=0 SERVER= HASH= TOUCHED=0 STATE= WORK= LEFT=0 SIG=
# what cleanup undoes, each set before the change: adb root, the stay-awake setting as it
# was ("": not changed), the packages granted POST_NOTIFICATIONS, the Chromium snapshot
# installed
UNROOT=0 STAYON= GRANTED= UNINSTALL=0

ADB=(adb)  # cleanup puts timeout in front
# stdin from /dev/null: timeout runs adb in a process group of its own, where reading the
# terminal would stop it
dsh() { "${ADB[@]}" shell "$@" < /dev/null | tr -d '\r'; }
# an undo step that failed or was given up (124 from timeout, through pipefail in dsh):
# what may be left and how to undo it by hand; LEFT=1 ends the script with 3
undo_failed() { echo "::warning::could not undo on $ANDROID_SERIAL: $1; to undo it by hand, run: $2"; LEFT=1; }
cleanup() {
  # a second Ctrl+C must not end the shell halfway through the undo, nor a write to a
  # closed pipe (bash script 2>&1 | tee log: Ctrl+C ends tee too); children inherit the
  # ignored SIGPIPE and get EPIPE instead
  trap '' INT TERM HUP PIPE
  # once: after a signal trap ran it, the EXIT trap must not run it again
  trap - EXIT
  [ -n "$SERVER" ] && kill "$SERVER" 2>/dev/null
  if [ "$TOUCHED" = 1 ]; then
    # Ctrl+C is ignored now: an emulator that stopped answering must not hold the shell
    # (KILL 5 s after the TERM, for an adb that does not end on TERM)
    [ -n "$TIMEOUT" ] && ADB=("$TIMEOUT" -k 5 30 adb)
    local a="adb -s $ANDROID_SERIAL" cert="/data/misc/user/0/cacerts-added/$HASH.0"
    dsh am clear-debug-app ||
      undo_failed "the debug app, which reads $DEV/chrome-command-line" "$a shell am clear-debug-app"
    for p in $GRANTED; do
      dsh pm revoke "$p" android.permission.POST_NOTIFICATIONS ||
        undo_failed "the notification permission of $p" "$a shell pm revoke $p android.permission.POST_NOTIFICATIONS"
    done
    case $STAYON in
      "") ;;
      *[!0-9]*)  # it had no value (null)
        dsh svc power stayon false || undo_failed "the stay-awake setting" "$a shell svc power stayon false" ;;
      *) dsh settings put global stay_on_while_plugged_in "$STAYON" ||
           undo_failed "the stay-awake setting" "$a shell settings put global stay_on_while_plugged_in $STAYON" ;;
    esac
    dsh rm -f "$DEV/chrome-command-line" "$DEV/tamamo-ca.pem" "$DEV/okcap.jar" ||
      undo_failed "Chrome's command line and the files in $DEV" \
        "$a shell rm -f $DEV/chrome-command-line $DEV/tamamo-ca.pem $DEV/okcap.jar"
    if [ -n "$HASH" ] && ! dsh rm -f "$cert"; then
      local how="$a root; $a shell rm -f $cert"
      [ "$UNROOT" = 1 ] && how="$how; $a unroot"  # adbd did not run as root before
      undo_failed "the user CA $cert, which the emulator trusts" "$how"
    fi
    if [ "$UNINSTALL" = 1 ] && ! "${ADB[@]}" uninstall "$SNAP_PKG" < /dev/null > /dev/null; then
      undo_failed "the Chromium snapshot $SNAP_PKG, installed with every runtime permission (-g)" "$a uninstall $SNAP_PKG"
    fi
    # last: removing the user CA needs root
    if [ "$UNROOT" = 1 ] && ! "${ADB[@]}" unroot < /dev/null > /dev/null; then
      undo_failed "adb root: adbd may still run as root" "$a unroot"
    fi
  fi
  [ -n "$STATE" ] && rm -rf "$STATE"
  [ -n "$WORK" ] && rm -rf "$WORK"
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
# private to this run and removed on exit; STATE is not in $OUT: it holds the CA key
STATE=$(mktemp -d "${TMPDIR:-/tmp}/tamamo-capture-ca.XXXXXX") || exit 1
WORK=$(mktemp -d "${TMPDIR:-/tmp}/tamamo-android.XXXXXX") || exit 1
mkdir -p "$OUT"
if [ -z "${ANDROID_SERIAL:-}" ]; then
  adb wait-for-device || exit 1
  ANDROID_SERIAL=$(adb get-serialno) || { echo "more than one device: set ANDROID_SERIAL" >&2; exit 2; }
fi
export ANDROID_SERIAL
adb wait-for-device
# ro.kernel.qemu up to Android 11, ro.boot.qemu from Android 12
case "$ANDROID_SERIAL $(dsh getprop ro.kernel.qemu) $(dsh getprop ro.boot.qemu)" in
  emulator-*|*" 1 "*|*" 1") ;;
  *) echo "$ANDROID_SERIAL is not an emulator; this script changes the device's settings" >&2; exit 2 ;;
esac
TOUCHED=1
if [ "$(dsh id -u)" != 0 ]; then
  UNROOT=1
  adb root > /dev/null
  for _ in $(seq 30); do
    [ "$(dsh id -u 2>/dev/null)" = 0 ] && break
    sleep 2; adb wait-for-device
  done
fi
[ "$(dsh id -u)" = 0 ] || echo "adb root failed: the user CA cannot be installed"
SDK=$(dsh getprop ro.build.version.sdk)

: > "$WORK/start"  # the log of this run is newer
PYTHONPATH=scripts:tests:. python3 scripts/device_capture.py serve --ip 127.0.0.1 --no-mdns --name "$HOST" \
  --extra-ports --tcp-delay-after-quic 2 --out "$OUT" --state "$STATE" > "$OUT/server.log" 2>&1 &
SERVER=$!
listening() { (exec 3<>/dev/tcp/127.0.0.1/8443) 2>/dev/null; }
for _ in $(seq 60); do
  [ -f "$STATE/ca.pem" ] && listening && break
  sleep 1
done
listening || { cat "$OUT/server.log"; exit 1; }

count() { cat "$OUT"/capture-*.jsonl 2>/dev/null | grep -c "$1"; }
done_count() { count '"path": "/auto/done"'; }
h3_count() { count '"proto": "h3"'; }
# a marker request in the log before every client, so the records can be told apart
mark() { curl -sk -o /dev/null "https://127.0.0.1:8443/api/marker?client=$1" || true; }
wait_done() {  # wait_done PREVIOUS_COUNT SECONDS
  local t=0
  while [ "$(done_count)" -le "$1" ] && [ $t -lt "$2" ]; do sleep 2; t=$((t + 2)); done
  [ "$(done_count)" -gt "$1" ]
}
version() { dsh dumpsys package "$1" | grep -m1 versionName | sed 's/.*versionName=//'; }

# a subshell, not a group: cleanup, which a signal runs once it ends, writes to the
# script's output, not to env.txt
(
  for p in ro.build.version.release ro.build.version.sdk ro.build.type ro.build.fingerprint \
           ro.product.cpu.abi ro.product.cpu.abilist; do echo "$p=$(dsh getprop $p)"; done
  for p in com.android.chrome com.google.android.webview com.android.webview; do echo "$p $(version $p)"; done
  dsh pm list packages | grep -i -e chrom -e webview
) > "$OUT/env.txt" 2>&1
cat "$OUT/env.txt"

# the CA as a user CA (Chrome trusts those; okhttp and HttpURLConnection load ca.pem)
adb push "$STATE/ca.pem" "$DEV/tamamo-ca.pem" > /dev/null
if [ "$(dsh id -u)" = 0 ]; then  # without root: nothing installed, nothing for cleanup to remove
  HASH=$(openssl x509 -in "$STATE/ca.pem" -noout -subject_hash_old)
  dsh "mkdir -p /data/misc/user/0/cacerts-added && cp $DEV/tamamo-ca.pem /data/misc/user/0/cacerts-added/$HASH.0 &&
    chown -R system:system /data/misc/user/0/cacerts-added && chmod 755 /data/misc/user/0/cacerts-added &&
    chmod 644 /data/misc/user/0/cacerts-added/$HASH.0 && restorecon -R /data/misc/user/0/cacerts-added" ||
    echo "could not install the user CA"
fi
# the fallback: the key of the server's leaf certificate (the first in leaf-chain.pem)
spki() { openssl x509 -noout -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64; }
SPKI=$(spki < "$STATE/leaf-chain.pem")

dsh input keyevent 82  # unlock
STAYON=$(dsh settings get global stay_on_while_plugged_in)
STAYON=${STAYON:-null}
dsh svc power stayon true

chrome_round() {  # chrome_round PACKAGE MARKER EXTRA_FLAGS [SECONDS]: 0 if /auto/done was reached
  local pkg=$1 name=$2 n rc=0
  printf '_ --host-resolver-rules="MAP %s %s" --disable-fre --no-default-browser-check --no-first-run %s\n' \
    "$HOST" "$HOST_IP" "$3" > "$WORK/chrome-command-line"
  adb push "$WORK/chrome-command-line" "$DEV/chrome-command-line" > /dev/null
  dsh chmod 644 "$DEV/chrome-command-line"
  dsh am force-stop "$pkg"
  n=$(done_count)
  mark "$name"
  dsh am start -a android.intent.action.VIEW -d "$BASE/auto" "$pkg"
  if ! wait_done "$n" "${4:-300}"; then
    echo "$name: did not reach /auto/done"
    adb exec-out screencap -p > "$OUT/$name.png" || true
    adb logcat -d -t 3000 > "$OUT/$name.logcat.txt" 2>&1 || true
    rc=1
  fi
  dsh am force-stop "$pkg"
  return $rc
}

chrome_capture() {  # chrome_capture PACKAGE LABEL [FLAGS]
  local pkg=$1 ver name h extra=${3:-}
  ver=$(version "$pkg")
  if [ -z "$ver" ]; then echo "$2: $pkg is not installed" | tee -a "$OUT/result.txt"; return 1; fi
  dsh am set-debug-app --persistent "$pkg"  # Chrome reads $DEV/chrome-command-line
  # notifications (API 33 and later): granted for the run if they were not
  if [ "$SDK" -ge 33 ] 2>/dev/null &&
     [ "$(dsh dumpsys package "$pkg" | grep -c 'POST_NOTIFICATIONS: granted=true')" = 0 ]; then
    GRANTED="$GRANTED $pkg"  # first: revoking one that was not granted changes nothing
    dsh pm grant "$pkg" android.permission.POST_NOTIFICATIONS
  fi
  name=android-$SDK-$2-$ver
  h=$(h3_count)
  if chrome_round "$pkg" "$name" "$extra"; then
    echo "$name: done (user CA)" >> "$OUT/result.txt"
  else
    extra="$extra --ignore-certificate-errors-spki-list=$SPKI"
    if chrome_round "$pkg" "$name-spki" "$extra"; then
      echo "$name: done (user CA not honored, SPKI list)" >> "$OUT/result.txt"
    else
      echo "$name: FAILED" >> "$OUT/result.txt"
      return 1
    fi
  fi
  if [ "$(h3_count)" -gt "$h" ]; then
    echo "$name: HTTP/3 after Alt-Svc" >> "$OUT/result.txt"
    return 0
  fi
  # Chrome sends a QUIC ClientHello after the Alt-Svc but drops the handshake: it
  # takes QUIC only with a known root, unless the origin is forced to QUIC
  chrome_round "$pkg" "$name-forcequic" "$extra --origin-to-force-quic-on=$HOST:8443" 180
  if [ "$(h3_count)" -gt "$h" ]; then
    echo "$name: HTTP/3 with --origin-to-force-quic-on only" >> "$OUT/result.txt"
  else
    echo "$name: no HTTP/3" >> "$OUT/result.txt"
  fi
}

if [ "$CHROME" = 1 ]; then
  echo "::group::Chrome"
  chrome_capture com.android.chrome chrome || FAILED=1
  echo "::endgroup::"
fi

if [ "$SNAPSHOT" = 1 ]; then
  echo "::group::Chromium snapshot"
  SNAP=https://storage.googleapis.com/chromium-browser-snapshots/Android_Arm64
  REV=$(curl -sSf "$SNAP/LAST_CHANGE")
  [[ $REV =~ ^[0-9]+$ ]] || REV=  # a revision is a number; anything else fails the download below
  echo "Chromium snapshot r$REV"
  HAD_SNAP=$(version "$SNAP_PKG")
  APK=$WORK/chrome-android/apks/ChromePublic.apk
  INSTALLED=0
  if [ -n "$REV" ] && curl -sSfL -o "$WORK/chrome-android.zip" "$SNAP/$REV/chrome-android.zip" &&
     unzip -o -q "$WORK/chrome-android.zip" chrome-android/apks/ChromePublic.apk -d "$WORK"; then
    if [ -n "$HAD_SNAP" ]; then
      # without -g, which would grant it every runtime permission and stay so
      echo "note: $SNAP_PKG $HAD_SNAP was installed before: replaced by r$REV, which stays installed"
      adb install -r "$APK" && INSTALLED=1
    else
      UNINSTALL=1  # first: cleanup uninstalls it, also after Ctrl+C during the install
      # -R: refuses to replace one installed meanwhile, which -g would grant every runtime
      # permission and cleanup would uninstall
      if adb install -g -R "$APK"; then
        INSTALLED=1
      else
        UNINSTALL=0  # a failed install leaves nothing installed
      fi
    fi
  fi
  if [ "$INSTALLED" = 1 ]; then
    # arm64 code runs through translation, where the renderer process crashes ("Aw, Snap!")
    chrome_capture "$SNAP_PKG" chromium --single-process ||
      echo "Chromium snapshot: failed (experimental)"
  else
    echo "chromium-r$REV: install FAILED (experimental)" | tee -a "$OUT/result.txt"
  fi
  rm -rf "$WORK/chrome-android.zip" "$WORK/chrome-android"
  echo "::endgroup::"
fi

client() {  # client NAME ARGS...: run OkCapture, 0 if every request succeeded
  local name=android-$SDK-$1; shift
  mark "$name"
  # --foreground: adb stays in the script's process group, where Ctrl+C reaches it; stdin
  # from /dev/null all the same, so that it does not take what is typed or piped in
  "$TIMEOUT" --foreground 180 adb shell "CLASSPATH=$DEV/okcap.jar app_process $DEV OkCapture --ca $DEV/tamamo-ca.pem $* $BASE" < /dev/null 2>&1 |
    tr -d '\r' | tee "$OUT/$name.txt"
  if [ "$(tail -1 "$OUT/$name.txt")" = ok ]; then
    echo "$name: ok" >> "$OUT/result.txt"
  else
    echo "$name: FAILED" >> "$OUT/result.txt"; return 1
  fi
}

if [ "$OKHTTP" = 1 ]; then
  echo "::group::okhttp"
  OKCAP=${OKCAP:-$(bash scripts/android/build_okcap.sh "$WORK/okcap")}
  if adb push "$OKCAP" "$DEV/okcap.jar" > /dev/null; then
    client okhttp || FAILED=1
    client urlconnection --urlconnection || FAILED=1
  else
    echo "okhttp: build FAILED" >> "$OUT/result.txt"; FAILED=1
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
cat "$OUT/result.txt"
exit $FAILED
