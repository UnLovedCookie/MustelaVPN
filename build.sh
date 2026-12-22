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
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
if [ -n "${MUSTELA_BUILD_JOBS:-}" ]; then
    cmake --build build --target mustela --parallel "$MUSTELA_BUILD_JOBS"
else
    cmake --build build --target mustela --parallel
fi
printf '\nRun: ./build/mustela 2>&1 | tee mustela-run.log\n'
