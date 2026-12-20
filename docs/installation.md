# Installing tamamo

Install tamamo from a prebuilt wheel, or build the native library from source for development and for platforms without a wheel.

## Requirements

tamamo needs Python 3.11 or later and has no Python dependencies. The wheels bundle the native library that does the network work, so you don't need Go or a C compiler to use tamamo.

## Install from PyPI

Install the latest release with pip:

```shell
python -m pip install tamamo
```

## Supported platforms

Prebuilt wheels are available for these platforms.

| Platform | Wheel tag | Requirements |
| --- | --- | --- |
| Windows x64 | `win_amd64` | Windows 10 or later |
| Windows on Arm | `win_arm64` | Windows 11 on Arm |
| Linux x86-64 | `manylinux2014_x86_64` | glibc 2.17 or later |
| Linux aarch64 | `manylinux2014_aarch64` | glibc 2.17 or later |
| macOS | `macosx_12_0_universal2` | macOS 12 or later, Apple silicon or Intel |

Each wheel is tagged `py3-none-<platform>`. tamamo loads its native library through `ctypes` and never links against `libpython`, so one wheel serves Python 3.11 to 3.15 and later 3.x releases, including the free-threaded builds (`python3.14t`): tamamo has no extension module that could turn the GIL back on, and a session is safe to use from several threads. CI installs every Linux wheel in the oldest supported manylinux2014 image to confirm the glibc requirement, and runs the tests on the free-threaded Python with the GIL off.

There are no wheels for 32-bit systems or FreeBSD. On these platforms, pip finds no matching distribution. To use tamamo there, build it from source.

## Verify the installation

To check that the package and its native library work, send a request:

```python
import tamamo

r = tamamo.get("https://httpbin.org/get")
print(tamamo.__version__, r.status_code, r.http_version)
# 0.6.1 200 2
```

tamamo loads the native library on the first request, so an import alone doesn't test it.

## Build from source

Build from source to work on tamamo, or to run it on a platform without a wheel.

### Prerequisites for building

* Go 1.26 or later, with cgo enabled
* A C compiler for cgo: MinGW-w64 on Windows (for example, from MSYS2) with `gcc` in your `PATH`, llvm-mingw for Windows on Arm, gcc on Linux, or the Xcode Command Line Tools on macOS
* Git and Python 3.11 or later

### Build on Windows

1. Clone the repository and change into it.

   ```shell
   git clone https://github.com/yokai7482/tamamo
   cd tamamo
   ```

1. In PowerShell, build the native library.

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass `
     -File ./scripts/build-native.ps1
   ```

   The script runs `go build -trimpath -buildmode=c-shared` and writes `tamamo/tamamo.dll` for the architecture of the machine. It uses `gcc` as the C compiler unless you set the `CC` environment variable.

   For Windows on Arm, the C compiler is `aarch64-w64-mingw32-clang` from [llvm-mingw](https://github.com/mstorsjo/llvm-mingw). `scripts/llvm-mingw.ps1` downloads a pinned release, checks its SHA-256, and puts it in `PATH` for the PowerShell session. An x64 machine can build the Arm library too:

   ```powershell
   ./scripts/llvm-mingw.ps1
   ./scripts/build-native.ps1 -Arch arm64
   ```

1. Install the package in editable mode.

   ```shell
   python -m pip install -e .
   ```

### Build on Linux and macOS

1. Clone the repository and change into it.

   ```shell
   git clone https://github.com/yokai7482/tamamo
   cd tamamo
   ```

1. Build the native library.

   ```shell
   sh scripts/build-native.sh
   ```

   The script writes `tamamo/tamamo.so` on Linux and `tamamo/tamamo.dylib` on macOS.

1. Install the package in editable mode.

   ```shell
   python -m pip install -e .
   ```

On macOS, the script builds the library for arm64 and amd64 and merges both into a universal2 library with `lipo`. Two environment variables control the macOS build:

* `TAMAMO_MAC_ARCHS`: the architectures to build, `arm64 amd64` by default; set it to `arm64` or `amd64` for a faster build for your machine only
* `MACOSX_DEPLOYMENT_TARGET`: the oldest supported macOS version, `12.0` by default

### Build a manylinux wheel

To build a Linux wheel like the published ones, run `scripts/build-linux-wheel.sh` with Docker on a machine of the target architecture:

```shell
sh scripts/build-linux-wheel.sh x86_64
```

Pass `aarch64` instead of `x86_64` on an ARM machine. Without an argument, the script uses the architecture of the host. The script builds the library inside a manylinux container with Go 1.26.12, which you can change with the `GO_VERSION` environment variable, and writes a `manylinux2014` wheel to `dist/`.

To check that each wheel contains exactly one native library of the right format and architecture for its platform tag, run `check_wheel.py`:

```shell
python scripts/check_wheel.py dist/*.whl
```

## Use your own native library

To load a native library from another location instead of the bundled one, set the `TAMAMO_LIBRARY` environment variable to its path. For example, on Linux:

```shell
TAMAMO_LIBRARY=/opt/tamamo/tamamo.so python app.py
```

tamamo reads the variable when it loads the library on the first request. If the file doesn't exist, the request raises `TLSClientError` with the path. If the file exists but can't be loaded, for example because it was built for another architecture or needs a missing C library, `ctypes` raises `OSError`.

## Install test dependencies

To run the test suite, install the package with the `test` extra, which adds pytest, pytest-asyncio, aioquic, h2, and pyOpenSSL:

```shell
python -m pip install -e ".[test]"
python -m pytest -q
```

The tests run offline against local TLS, HTTP/2, HTTP/3, and proxy servers. To add the checks against httpbin.org, pass `--run-online`. For more information, see [Developing tamamo](development.md).

## Further reading

* [Quickstart for tamamo](quickstart.md)
* [Known limitations](limitations.md)
