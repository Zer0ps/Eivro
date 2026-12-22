#!/bin/sh
# Panic locations in Rust dependencies include the Cargo registry's absolute
# path even in a stripped executable. Keep local usernames out of artifacts.
eivro_separator=$(printf '\037')
if [ -z "${CARGO_ENCODED_RUSTFLAGS:-}" ] && [ -n "${RUSTFLAGS:-}" ]; then
    CARGO_ENCODED_RUSTFLAGS=$(printf '%s' "$RUSTFLAGS" | tr -s '[:space:]' '\037')
fi
eivro_flags="${CARGO_ENCODED_RUSTFLAGS:+$CARGO_ENCODED_RUSTFLAGS$eivro_separator}"
if [ -n "${HOME:-}" ]; then
    eivro_flags="${eivro_flags}--remap-path-prefix=$HOME=/build/user$eivro_separator"
fi
export CARGO_ENCODED_RUSTFLAGS="${eivro_flags}--remap-path-prefix=$PWD=/build/eivro"
unset eivro_flags eivro_separator
