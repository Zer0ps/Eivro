#!/usr/bin/env python3
"""Fetch a pinned upstream Xray binary, verify it, then extract only named files."""
import argparse
import hashlib
import io
from pathlib import Path
import platform
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parent.parent
VERSION = "26.12.22"
ARCHES = {
    "x86_64": ("64", "70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e"),
    "aarch64": ("arm64-v8a", "8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6"),
}

MACOS_ARM64 = ("arm64-v8a", "c3557df4142391c5d10e9f05ef35bd7ed5ea0bb6e6d847eeb03ec350db2f130d")

def check_version():
    try:
        result = subprocess.run(
            [str(ROOT / "vendor/xray"), "version"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise SystemExit(f"Missing or unusable Xray; run python3 scripts/fetch-xray.py for {VERSION}")
    if result.returncode or not result.stdout.startswith(f"Xray {VERSION} ".encode()):
        raise SystemExit(f"Expected Xray {VERSION}; run python3 scripts/fetch-xray.py")


def main():
    if platform.system() == "Darwin" and platform.machine() != "arm64":
        raise SystemExit("Eivro for macOS requires Apple Silicon (arm64)")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check the bundled version without downloading")
    if parser.parse_args().check:
        check_version()
        return
    system = "macos" if platform.system() == "Darwin" else "linux"
    arch, digest = MACOS_ARM64 if system == "macos" else ARCHES[platform.machine()]
    url = f"https://github.com/XTLS/Xray-core/releases/download/v{VERSION}/Xray-{system}-{arch}.zip"
    result = subprocess.run(["curl", "--noproxy", "*", "-fL", "--silent", "--show-error", "--connect-timeout", "15", "--max-time", "120", "--max-filesize", "134217728", "--proto", "=https", "--proto-redir", "=https", url], stdout=subprocess.PIPE, check=True)
    if hashlib.sha256(result.stdout).hexdigest() != digest:
        raise SystemExit("Xray checksum mismatch; nothing installed")
    dest = ROOT / "vendor"
    dest.mkdir(exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(result.stdout)) as archive:
        for name, target in [("xray", "xray"), ("LICENSE", "xray.LICENSE")]:
            entry = archive.getinfo(name)
            if entry.is_dir() or entry.file_size > 128 * 1024 * 1024:
                raise SystemExit("Unexpected Xray archive entry")
            (dest / target).write_bytes(archive.read(entry))
    (dest / "xray").chmod(0o755)
    check_version()
    print(f"Verified Xray {VERSION} ({arch})")


if __name__ == "__main__":
    main()
