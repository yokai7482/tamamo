# Build the native library for Windows (tamamo/tamamo.dll).
#   ./scripts/build-native.ps1               the machine's architecture
#   ./scripts/build-native.ps1 -Arch arm64   Windows on Arm, also from an x64 machine
# amd64 builds with gcc (MinGW-w64), arm64 with aarch64-w64-mingw32-clang from
# llvm-mingw (scripts/llvm-mingw.ps1 installs it); $env:CC overrides either.
param(
    [ValidateSet("amd64", "arm64")]
    [string]$Arch = $(if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" })
)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$out = Join-Path $root "tamamo"
New-Item -ItemType Directory -Force $out | Out-Null
# environment variables belong to the process: put back what the caller had
$saved = @{}
foreach ($name in "CGO_ENABLED", "GOOS", "GOARCH", "CC") { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
try {
    $env:CGO_ENABLED = "1"
    $env:GOOS = "windows"
    $env:GOARCH = $Arch
    if (-not $env:CC) { $env:CC = if ($Arch -eq "arm64") { "aarch64-w64-mingw32-clang" } else { "gcc" } }
    if (-not (Get-Command $env:CC -ErrorAction SilentlyContinue)) {
        throw "C compiler '$($env:CC)' not found: install MinGW-w64 gcc (amd64) or run scripts/llvm-mingw.ps1 (arm64)"
    }
    go -C (Join-Path $root "native") build -trimpath -buildmode=c-shared -o (Join-Path $out "tamamo.dll") ./cshared
    if ($LASTEXITCODE -ne 0) { throw "go build failed ($LASTEXITCODE)" }
    Remove-Item (Join-Path $out "tamamo.h") -Force -ErrorAction SilentlyContinue
} finally {
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
}
