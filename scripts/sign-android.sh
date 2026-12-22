#!/usr/bin/env bash
# The isolated tag job must never replace a missing release key with a new one.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
dev="${EIVRO_DEV:-$HOME/.local/share/eivro-dev}"
if [[ "${1:-}" == --ci ]]; then
    : "${ANDROID_KEYSTORE_BASE64:?Missing Android keystore}"
    : "${ANDROID_KEYSTORE_PASSWORD:?Missing Android keystore password}"
    dev=$(mktemp -d "${RUNNER_TEMP:?}/eivro-signing.XXXXXXXX")
    trap 'rm -rf -- "$dev"' EXIT
    mkdir "$dev/signing"
    printf '%s' "$ANDROID_KEYSTORE_BASE64" | base64 --decode > "$dev/signing/eivro-development.p12"
    printf '%s\n' "$ANDROID_KEYSTORE_PASSWORD" > "$dev/signing/store.pass"
    unset ANDROID_KEYSTORE_BASE64 ANDROID_KEYSTORE_PASSWORD
elif [[ $# != 0 || "${GITHUB_ACTIONS:-}" == true ]]; then
    echo "GitHub releases require sign-android.sh --ci." >&2
    exit 1
elif [[ -f "$dev/env.sh" ]]; then
    source "$dev/env.sh"
fi
: "${ANDROID_HOME:?Set ANDROID_HOME first}"
tools="$ANDROID_HOME/build-tools/35.0.0"
identity="$dev/signing"
store="$identity/eivro-development.p12"
password="$identity/store.pass"
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["version"])')
mkdir -p "$identity" dist
if [[ ! -e "$store" && $# == 0 ]]; then
    if [[ ! -e "$password" ]]; then
        openssl rand -hex 32 > "$password"
    fi
    keytool -genkeypair -storetype PKCS12 -alias eivro-local -keyalg RSA -keysize 3072 \
        -validity 10000 -dname 'CN=Eivro Local Development' -keystore "$store" \
        -storepass:file "$password" -keypass:file "$password"
fi
if [[ "${1:-}" == --ci ]]; then
    expected="7bbc704321ea09ea68d36522d113279c0122ff3e6adf1b8b2a17338bdfa616cf"
    actual=$(keytool -exportcert -alias eivro-local -keystore "$store" -storepass:file "$password" | sha256sum | cut -d' ' -f1)
    [[ "$actual" == "$expected" ]] || { echo "Unexpected Android signing identity." >&2; exit 1; }
fi
artifacts=()
for abi in arm64-v8a x86_64 universal; do
    input="android/app/build/outputs/apk/release/app-$abi-release-unsigned.apk"
    dest="dist/eivro-$version-android-$abi.apk"
    "$tools/zipalign" -c -P 16 4 "$input"
    "$tools/apksigner" sign --ks "$store" --ks-key-alias eivro-local --ks-pass "file:$password" \
        --v4-signing-enabled false --out "$dest" "$input"
    certificate=$("$tools/apksigner" verify --verbose --print-certs "$dest")
    printf '%s\n' "$certificate"
    if [[ "${1:-}" == --ci ]]; then
        grep -Fxq "Signer #1 certificate SHA-256 digest: $expected" <<< "$certificate"
        metadata=$("$tools/aapt2" dump badging "$dest")
        grep -Fq "name='io.eivro.client' versionCode=" <<< "$metadata"
        grep -Fq "versionName='$version'" <<< "$metadata"
        if grep -Fq 'application-debuggable' <<< "$metadata"; then exit 1; fi
    fi
    "$tools/zipalign" -c -P 16 4 "$dest"
    artifacts+=("${dest#dist/}")
done
(cd dist && sha256sum "${artifacts[@]}" | tee SHA256SUMS-android)
