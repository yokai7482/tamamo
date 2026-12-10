#!/usr/bin/env bash
# Build OkCapture.java with okhttp 4.12.0 into a dex archive that app_process runs
# (no APK, no Gradle):
#
#   bash scripts/android/build_okcap.sh [OUTDIR]     # prints OUTDIR/okcap.jar
#
# Needs a JDK 17 (javac, jar) and $ANDROID_HOME with a platform and build-tools (d8).
# okhttp, okio and the Kotlin standard library come from Maven Central.
set -euo pipefail
SRC=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-${TMPDIR:-/tmp}/okcap}
SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:?set ANDROID_HOME}}
ANDROID_JAR=$(ls -d "$SDK"/platforms/android-*/android.jar | sort -V | tail -1)
D8=$(ls -d "$SDK"/build-tools/*/d8 | sort -V | tail -1)
MAVEN=https://repo1.maven.org/maven2
mkdir -p "$OUT/lib"
rm -rf "$OUT/classes" "$OUT/okcap.jar" && mkdir "$OUT/classes"
for a in com/squareup/okhttp3/okhttp/4.12.0/okhttp-4.12.0.jar \
         com/squareup/okio/okio-jvm/3.6.0/okio-jvm-3.6.0.jar \
         org/jetbrains/kotlin/kotlin-stdlib/1.8.21/kotlin-stdlib-1.8.21.jar; do
  f=$OUT/lib/${a##*/}
  [ -s "$f" ] || curl -sSfL -o "$f" "$MAVEN/$a"
done
echo "android.jar: $ANDROID_JAR, d8: $D8" >&2
javac -source 8 -target 8 -Xlint:-options -bootclasspath "$ANDROID_JAR" \
  -cp "$(ls "$OUT"/lib/*.jar | tr '\n' ':')" -d "$OUT/classes" "$SRC/OkCapture.java" >&2
(cd "$OUT/classes" && jar cf ../okcap-classes.jar .)
"$D8" --min-api 24 --lib "$ANDROID_JAR" --output "$OUT/okcap.jar" "$OUT/okcap-classes.jar" "$OUT"/lib/*.jar >&2
echo "$OUT/okcap.jar"
