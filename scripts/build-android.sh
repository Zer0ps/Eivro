#!/usr/bin/env bash
# Build the app from the repository root using an isolated, user-owned SDK.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -f "${EIVRO_DEV:-$HOME/.local/share/eivro-dev}/env.sh" ]]; then
    source "${EIVRO_DEV:-$HOME/.local/share/eivro-dev}/env.sh"
fi
source scripts/env.sh
source scripts/release-paths.sh
: "${ANDROID_HOME:?Set ANDROID_HOME to your Android SDK}"
ndk="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/28.2.13676358}"
toolchain="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
out="$PWD/target/android-libs"
stage="${1:-all}"
if [[ "$stage" == all || "$stage" == unsigned || "$stage" == release || "$stage" == go ]]; then
    (cd android/core && go mod download && go mod verify)
fi
for abi in arm64-v8a x86_64; do
    case "$abi" in
        arm64-v8a) rust=aarch64-linux-android; arch=arm64 ;;
        x86_64) rust=x86_64-linux-android; arch=amd64 ;;
    esac
    mkdir -p "$out/$abi"
    cc="$toolchain/${rust}29-clang"
    if [[ "$stage" == all || "$stage" == unsigned || "$stage" == release || "$stage" == go ]]; then
        (
            cd android/core
            # Xray's Android adapter (anet) requires this Go linker flag.
            CGO_ENABLED=1 CC="$cc" GOOS=android GOARCH="$arch" \
                go build -mod=readonly -trimpath -buildvcs=false -buildmode=c-shared \
                -ldflags="-s -w -buildid= -checklinkname=0 -extldflags=-Wl,-z,max-page-size=16384" \
                -o "$out/$abi/libtunnel.so" .
        )
    fi
    if [[ "$stage" == all || "$stage" == unsigned || "$stage" == release || "$stage" == rust ]]; then
        cargo rustc --locked --release --no-default-features --lib --crate-type cdylib \
            --target "$rust" -- -C "linker=$cc" -C link-arg=-Wl,-z,max-page-size=16384
        cp "target/$rust/release/libeivro.so" "$out/$abi/libeivro.so"
    fi
done
case "$stage" in
    all|apk|unsigned|release)
        for abi in arm64-v8a x86_64; do
            for lib in eivro tunnel; do
                test -s "$out/$abi/lib$lib.so" || {
                    echo "Missing lib$lib.so for $abi. Run scripts/build-android.sh first." >&2
                    exit 1
                }
            done
        done
        if [[ "$stage" == release || "$stage" == unsigned ]]; then
            gradle -p android -PsplitApks=true :app:lintRelease :app:assembleRelease
            if [[ "$stage" == release ]]; then scripts/sign-android.sh; fi
        else
            gradle -p android :app:assembleDebug
            mkdir -p dist
            cp android/app/build/outputs/apk/debug/app-debug.apk dist/eivro-android-debug.apk
        fi
        ;;
    rust|go) ;;
    *) echo "Use all, go, rust, apk, unsigned or release" >&2; exit 2 ;;
esac
