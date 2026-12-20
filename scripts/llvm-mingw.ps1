# Install llvm-mingw, the C compiler that cgo uses for Windows on Arm
# (aarch64-w64-mingw32-clang), and put it on PATH.
#   ./scripts/llvm-mingw.ps1 [-Dir DIR]
# Downloads the pinned release for the machine's architecture (an x64 machine gets
# the x64-hosted toolchain, which cross-compiles to arm64), checks its SHA-256, and
# unpacks it into DIR (default: $env:RUNNER_TEMP or %TEMP%). In GitHub Actions the
# bin directory goes to GITHUB_PATH, so later steps find the compiler.
param([string]$Dir = $(if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }))
$ErrorActionPreference = "Stop"
$version = "20261215"
$host_arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "aarch64" } else { "x86_64" }
$sha256 = @{
    "aarch64" = "229e7ee3a76c1a8a1814691508bbd1671976262f7b63b9c260aeac3bad047bc6"
    "x86_64"  = "3a8a99a53ba23f48e8f9c41214e3170a97aeb1b0b7d9dd2eb4e2c514669a2797"
}[$host_arch]
$name = "llvm-mingw-$version-ucrt-$host_arch"
$bin = Join-Path (Join-Path $Dir $name) "bin"
if (-not (Test-Path (Join-Path $bin "aarch64-w64-mingw32-clang.exe"))) {
    $zip = Join-Path $Dir "$name.zip"
    $url = "https://github.com/mstorsjo/llvm-mingw/releases/download/$version/$name.zip"
    Write-Host "downloading $url"
    Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
    $actual = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLowerInvariant()
    if ($actual -ne $sha256) { throw "$name.zip: SHA-256 $actual, expected $sha256" }
    Expand-Archive -Path $zip -DestinationPath $Dir -Force
    Remove-Item $zip
}
$env:PATH = "$bin;$env:PATH"
if ($env:GITHUB_PATH) { Add-Content -Path $env:GITHUB_PATH -Value $bin }
(& (Join-Path $bin "aarch64-w64-mingw32-clang.exe") --version)[0]  # whole output: a cut pipe would fail the step
if ($LASTEXITCODE -ne 0) { throw "aarch64-w64-mingw32-clang does not run ($LASTEXITCODE)" }
