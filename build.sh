#!/bin/sh
# Builds Mustela VPN from source. --install also installs it for this user.
set -eu
cd -- "$(dirname -- "$0")"
usage() { printf 'Usage: %s [--test | --install | --uninstall [--audit]]\n' "$0" >&2; exit 2; }
die() { printf '%s\n' "$*" >&2; exit 1; }

install_source() {
    binary=build/mustela-service
    desktop=build/mustela
    icon=ui/assets/mustela.png
    bindir="$HOME/.local/bin"
    apps="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
    data="${XDG_DATA_HOME:-$HOME/.local/share}/mustela"
    [ ! -L "$data" ] || die 'Refusing a symbolic link for the Mustela data directory.'
    install -d "$bindir" "$apps"
    install -d -m 0700 "$data"
    tmp=$(mktemp -d "$data/.install.XXXXXXXX")
    entry=$(mktemp "$apps/.mustela.XXXXXXXX")
    trap 'rm -f -- "$entry"; rm -rf -- "$tmp"' EXIT
    target=$data/mustela
    install -m 0755 "$desktop" "$tmp/mustela"
    install -m 0644 "$icon" "$data/icon.png"
    sudo /bin/sh "$PWD/packaging/dns-routing-install.sh" "$binary" packaging/mustela.service "$(id -u)" disconnect
    mv -fT -- "$tmp/mustela" "$target"
    launcher_dir=$(mktemp -d "$bindir/.mustela.XXXXXXXX")
    trap 'rm -f -- "$entry"; rm -rf -- "$tmp" "$launcher_dir"' EXIT
    ln -s -- "$target" "$launcher_dir/mustela"
    {
        grep -Ev '^(Exec|Icon)=' packaging/mustela.desktop
        printf 'Exec="%s"\nIcon=%s\n' "$bindir/mustela" "$data/icon.png"
    } > "$entry"
    chmod 644 "$entry"
    mv -fT -- "$launcher_dir/mustela" "$bindir/mustela"
    autostart="${XDG_CONFIG_HOME:-$HOME/.config}/autostart/mustela-login.desktop"
    if [ -f "$autostart" ] && [ ! -L "$autostart" ] && grep -Fxq 'Name=Mustela VPN' "$autostart"; then
        login_entry=$(mktemp "$(dirname -- "$autostart")/.mustela.XXXXXXXX")
        if awk '/^Exec=/ {print $0 " --tray"; next} {print}' "$entry" > "$login_entry"; then
            mv -fT -- "$login_entry" "$autostart"
        else
            rm -f -- "$login_entry"
        fi
    fi
    mv -f -- "$entry" "$apps/mustela.desktop"
    rm -f -- "${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/256x256/apps/mustela.png"
    echo "Installed $bindir/mustela"
}

case ${1-} in
    --uninstall) shift; exec sh packaging/uninstall.sh "$@" ;;
    --install)
        [ "$(id -u)" != 0 ] || die 'Run the installer as your desktop user.'
        # Desktop entries need escapes for these, which the uninstaller would have to match.
        case $HOME in *[\"\$\`\\%]*) die "Unsupported character in the home directory: $HOME" ;; esac ;;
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
printf '\nRun: ./build/mustela 2>&1 | tee mustela-run.log\n'
