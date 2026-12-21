#!/usr/bin/env bash
# Build OkCapture.java with okhttp 4.12.0 into a dex archive that app_process runs
# (no APK, no Gradle):
#
#   bash scripts/android/build_okcap.sh [OUTDIR]     # prints OUTDIR/okcap.jar
#
# Needs a JDK 17 (javac, jar) and $ANDROID_HOME with a platform and build-tools (d8).
# okhttp, okio and the Kotlin standard library come from Maven Central and are checked
# against their SHA-256 on every run, also when OUTDIR already holds them. Without
# OUTDIR, the build goes to a new private directory.
set -euo pipefail
SRC=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$(mktemp -d "${TMPDIR:-/tmp}/okcap.XXXXXX")}
SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:?set ANDROID_HOME}}
ANDROID_JAR=$(ls -d "$SDK"/platforms/android-*/android.jar | sort -V | tail -1)
D8=$(ls -d "$SDK"/build-tools/*/d8 | sort -V | tail -1)
MAVEN=https://repo1.maven.org/maven2
mkdir -p "$OUT/lib"
rm -rf "$OUT/classes" "$OUT/okcap.jar" && mkdir "$OUT/classes"
# SHA-256 as published on Maven Central (.sha256; kotlin-stdlib has none there, its
# .sha1 43d50ab85bc7587adfe3dda3dbe579e5f8d51265 matches)
sha256() { if command -v sha256sum > /dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
while read -r sum a; do
  f=$OUT/lib/${a##*/}
  if [ ! -f "$f" ] || [ "$(sha256 "$f")" != "$sum" ]; then
    curl -sSfL -o "$f" "$MAVEN/$a"
    [ "$(sha256 "$f")" = "$sum" ] || { rm -f "$f"; echo "${a##*/}: SHA-256 mismatch" >&2; exit 1; }
  fi
done <<'JARS'
b1050081b14bb7a3a7e55a4d3ef01b5dcfabc453b4573a4fc019767191d5f4e0 com/squareup/okhttp3/okhttp/4.12.0/okhttp-4.12.0.jar
67543f0736fc422ae927ed0e504b98bc5e269fda0d3500579337cb713da28412 com/squareup/okio/okio-jvm/3.6.0/okio-jvm-3.6.0.jar
042a1cd1ac976cdcfe5eb63f1d8e0b0b892c9248e15a69c8cfba495d546ea52a org/jetbrains/kotlin/kotlin-stdlib/1.8.21/kotlin-stdlib-1.8.21.jar
JARS
echo "android.jar: $ANDROID_JAR, d8: $D8" >&2
LIBS=("$OUT/lib/okhttp-4.12.0.jar" "$OUT/lib/okio-jvm-3.6.0.jar" "$OUT/lib/kotlin-stdlib-1.8.21.jar")
# -proc:none: no annotation processor from the classpath runs during the build
javac -proc:none -source 8 -target 8 -Xlint:-options -bootclasspath "$ANDROID_JAR" \
  -cp "$(IFS=:; echo "${LIBS[*]}")" -d "$OUT/classes" "$SRC/OkCapture.java" >&2
(cd "$OUT/classes" && jar cf ../okcap-classes.jar .)
"$D8" --min-api 24 --lib "$ANDROID_JAR" --output "$OUT/okcap.jar" "$OUT/okcap-classes.jar" "${LIBS[@]}" >&2
echo "$OUT/okcap.jar"
