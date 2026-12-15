#!/bin/sh
set -eu
cd -- "$(dirname -- "$0")"
for tool in cargo cmake c++; do
    command -v "$tool" >/dev/null 2>&1 || {
        printf 'Missing build tool: %s\n' "$tool" >&2
        exit 1
    }
done
case ${1-} in
    --test) cargo test --lib ;;
    "") ;;
    *) printf 'Usage: %s [--test]\n' "$0" >&2; exit 2 ;;
esac
if [ -f build/engines.cmake ]; then
    cmake -C build/engines.cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
else
    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
fi
if [ -n "${MUSTELA_UPDATE_CRATE:-}" ]; then
    manifest=Cargo.toml
    if [ "$(cat build/gotatun.revision)" != v0.11.0 ]; then manifest=build/rust-workspace/Cargo.toml; fi
    cargo update --manifest-path "$manifest" -p "$MUSTELA_UPDATE_CRATE"
fi
if [ -n "${MUSTELA_BUILD_JOBS:-}" ]; then
    cmake --build build --target mustela mustela-service --parallel "$MUSTELA_BUILD_JOBS"
else
    cmake --build build --target mustela mustela-service --parallel
fi
printf '\nRun: ./build/mustela 2>&1 | tee mustela-run.log\n'
