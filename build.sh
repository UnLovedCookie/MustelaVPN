#!/bin/sh
# Builds Mustela VPN from source. --install also installs it for this user.
set -eu
cd -- "$(dirname -- "$0")"
usage() { printf 'Usage: %s [--test | --install | --uninstall [--audit | --force]]\n' "$0" >&2; exit 2; }
die() { printf '%s\n' "$*" >&2; exit 1; }

install_source() {
    package=$(mktemp -d)
    trap 'rm -rf -- "$package"' EXIT
    sh packaging/package.sh "$package"
    sudo "$package/mustela-service" --install-service "$(id -u)" disconnect
}

case ${1-} in
    --uninstall) shift; exec sh packaging/uninstall.sh "$@" ;;
    --install)
        [ "$(id -u)" != 0 ] || die 'Run the installer as your desktop user.' ;;
    --test|"") ;;
    *) usage ;;
esac
[ "$#" -le 1 ] || usage
for tool in cargo cmake c++; do
    command -v "$tool" >/dev/null 2>&1 || {
        printf 'Missing build tool: %s\n' "$tool" >&2
        exit 1
    }
done
if [ "${1-}" = --test ]; then cargo test --lib; fi
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
if [ -n "${MUSTELA_BUILD_JOBS:-}" ]; then
    cmake --build build --target mustela --parallel "$MUSTELA_BUILD_JOBS"
else
    cmake --build build --target mustela --parallel
fi
if [ "${1-}" = --install ]; then install_source; exit; fi
printf '\nBuilt. Only the installed app may use the VPN service, so install it to run it: %s --install\n' "$0"
