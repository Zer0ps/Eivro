$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
if (-not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'Build on x64 Windows with the MSVC toolchain.' }
python scripts/fetch-windows.py
if ($LASTEXITCODE -ne 0) { throw 'Core verification failed.' }
& "$PSScriptRoot\fetch-inno.ps1"
$originalFlags = $env:CARGO_ENCODED_RUSTFLAGS
try {
    # Encoded flags supersede Cargo's target defaults. Keep the existing
    # static CRT requirement and preserve user-supplied compilation options.
    $flags = @('-C', 'target-feature=+crt-static')
    if ($originalFlags) { $flags += $originalFlags }
    elseif ($env:RUSTFLAGS) { $flags += ($env:RUSTFLAGS.Trim() -split '\s+') }
    $flags += "--remap-path-prefix=$HOME=/build/user"
    $flags += "--remap-path-prefix=$((Get-Location).Path)=/build/eivro"
    $env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]31
    cargo build --locked --release
    if ($LASTEXITCODE -ne 0) { throw 'Release build failed.' }
} finally {
    $env:CARGO_ENCODED_RUSTFLAGS = $originalFlags
}
& "$PSScriptRoot\package-windows.ps1"
