#!/usr/bin/env sh
# Build one Linux py3-none wheel inside a pypa image: manylinux2014 (glibc).
# No musllinux: musl calls the library's constructors without argc/argv, which the
# Go runtime of a c-shared library reads, and the library crashes when it loads.
# Usage: build-linux-wheel.sh [x86_64|aarch64]
#   (default: host architecture)
# Run on a runner of the same architecture (ubuntu-*-arm for aarch64).
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
arch="${1:-$(uname -m)}"
case "$arch" in
  x86_64|amd64) arch=x86_64; goarch=amd64 ;;
  aarch64|arm64) arch=aarch64; goarch=arm64 ;;
  *) echo "unsupported arch: $arch" >&2; exit 2 ;;
esac
case "${2:-glibc}" in
  # manylinux2014 (glibc 2.17), not the lowest tag the symbols allow: the Go runtime
  # needs Linux 3.2+, older manylinux tags would install on CentOS 5/6 (--only-plat:
  # auditwheel would otherwise add every older tag the symbols allow)
  glibc) image="quay.io/pypa/manylinux_2_28_${arch}"; plat="manylinux2014_${arch}" ;;
  *) echo "unsupported libc: $2" >&2; exit 2 ;;
esac
go_version="${GO_VERSION:-1.26.12}"

docker run --rm -e GO_VERSION="$go_version" -e GOARCH_HOST="$goarch" -e PLAT="$plat" -v "$root:/src" -w /src "$image" bash -lc '
set -eu
curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${GOARCH_HOST}.tar.gz" -o /tmp/go.tar.gz
rm -rf /usr/local/go
tar -C /usr/local -xzf /tmp/go.tar.gz
export PATH=/usr/local/go/bin:$PATH
CGO_ENABLED=1 go -C native build -buildvcs=false -trimpath -buildmode=c-shared -o ../tamamo/tamamo.so ./cshared
rm -f tamamo/tamamo.h
py=/opt/python/cp312-cp312/bin/python
"$py" -m pip install --disable-pip-version-check setuptools wheel auditwheel
"$py" setup.py bdist_wheel
mkdir -p dist/repaired
"$py" -m auditwheel repair --plat "$PLAT" --only-plat dist/*-linux_*.whl -w dist/repaired
rm -f dist/*-linux_*.whl
mv dist/repaired/*.whl dist/
rm -rf dist/repaired build tamamo.egg-info
'
