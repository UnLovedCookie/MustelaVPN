#!/bin/sh
# Removes Mustela VPN from Linux: the app, its data, and the service, which removes
# itself (core/src/sys/service.rs). If it is too broken to run, force_remove does it.
#
# Run by the AppImage's --uninstall, by build.sh --uninstall, and by install.sh
# --uninstall on the website (UnLovedCookie/mustela-web), which runs the copy in the
# latest signed AppImage.
set -eu

usage='Usage: uninstall.sh [--audit | --force]
  --audit  List the installation paths without removing them.
  --force  Remove the service without its own checks, for a broken installation.'

die() { printf '%s\n' "$*" >&2; exit 1; }

# The AppImage supplies its own path through MUSTELA_UNINSTALL_IMAGE.
uninstall() {
    case $# in
        0) ;;
        1) case $1 in --audit|--force|--remove-appimage) ;; *) die "$usage" ;; esac ;;
        *) die "$usage" ;;
    esac

    uid=$(id -u)
    config=${XDG_CONFIG_HOME:-"$HOME/.config"}
    data=${XDG_DATA_HOME:-"$HOME/.local/share"}
    for path in "$config" "$data"; do
        case $path in
            /) die "Invalid account directory: $path" ;;
            /*) ;;
            *) die "Invalid account directory: $path" ;;
        esac
    done

    launcher=$HOME/.local/bin/mustela
    directory=/usr/local/mustela
    binary=$directory/mustela-service
    unit=/etc/systemd/system/mustela.service
    autostart=$config/autostart/mustela-login.desktop
    entry=$data/applications/mustela.desktop
    icon=$data/icons/hicolor/256x256/apps/mustela.png
    image=$HOME/Applications/MustelaVPN.AppImage
    image_from_app=${MUSTELA_UNINSTALL_IMAGE:-}

    # install.sh on the website marks its launcher entry; build.sh --install writes this Exec line.
    source_entry=false
    release_entry=false
    if [ -f "$entry" ] && [ ! -L "$entry" ]; then
        if grep -Fxq 'X-Mustela-Installer=release' "$entry"; then
            release_entry=true
        elif [ -z "$image_from_app" ] && grep -Fxq -- "Exec=\"$launcher\"" "$entry"; then
            source_entry=true
        fi
    fi

    download=
    if [ "${1-}" = --remove-appimage ]; then
        is_owned_appimage "$image_from_app" "$uid" ||
            die 'Run --uninstall --remove-appimage from your downloaded Mustela VPN AppImage.'
        download=$image_from_app
    elif [ -z "$image_from_app" ] && $release_entry && is_owned_appimage "$image" "$uid"; then
        download=$image
    fi

    audit=false
    force=false
    case ${1-} in --audit) audit=true ;; --force) force=true ;; esac
    set -- "$data/mustela"
    if [ -z "$image_from_app" ]; then set -- "$@" "$autostart"; fi
    if $source_entry; then set -- "$@" "$entry" "$icon"; fi
    if $release_entry; then set -- "$@" "$entry"; fi
    if $audit; then
        for path in "$launcher" "$@" "$binary" "$unit" "$directory" \
            /run/systemd/resolved.conf.d/zzzz-mustela-service.conf "$download"; do
            if [ -e "$path" ] || [ -L "$path" ]; then printf '%s\n' "$path"; fi
        done
        return
    fi

    if pgrep -u "$uid" -x mustela >/dev/null; then
        echo 'Closing Mustela VPN'
        pkill -TERM -u "$uid" -x mustela || :
        attempt=0
        while [ "$attempt" -lt 50 ] && pgrep -u "$uid" -x mustela >/dev/null; do
            sleep 0.1
            attempt=$((attempt + 1))
        done
        if pgrep -u "$uid" -x mustela >/dev/null; then
            die 'Mustela VPN did not exit. Uninstallation was stopped.'
        fi
    fi

    if [ -e "$unit" ] || [ -L "$unit" ] || [ -e "$directory" ] || [ -L "$directory" ] ||
        [ -e /run/mustela-killswitch-armed ] || [ -e /run/systemd/resolved.conf.d/zzzz-mustela-service.conf ]; then
        if command -v sudo >/dev/null 2>&1; then elevate=sudo
        elif command -v pkexec >/dev/null 2>&1; then elevate=pkexec
        else die 'Install sudo or Polkit to uninstall the system service.'
        fi
        echo "Removing the system service. $elevate asks for administrator approval."
        remove_service
    fi

    if [ -L "$launcher" ]; then
        case $(readlink -- "$launcher") in
            "$binary"|"$data/mustela/mustela") rm -- "$launcher" ;;
        esac
    fi
    if [ -n "$download" ]; then
        echo "Removing $download"
        rm -- "$download"
    fi
    for path; do
        if [ -e "$path" ] || [ -L "$path" ]; then echo "Removing $path"; fi
        rm -rf -- "$path"
    done
    printf '%s\n' 'Mustela VPN removed.'
}

# Prefers the service that the AppImage carries: it is the newest, and runs even if
# the installed one is damaged. Root cannot read the AppImage's mount, so unpack it.
remove_service() {
    service=$binary
    package=$(dirname -- "$0")/../service.tar
    if [ -f "$package" ]; then
        scratch=$(mktemp -d)
        trap 'rm -rf -- "$scratch"' EXIT
        tar -xf "$package" -C "$scratch"
        service=$scratch/mustela-service
    fi
    if ! $force && "$service" --version >/dev/null 2>&1; then
        "$elevate" "$service" --uninstall-service ||
            die 'The service was not removed. To remove it without its checks, add --force.'
    else
        echo 'Removing the service without its own help'
        force_remove | "$elevate" /bin/sh -s
    fi
}

# Prints the root commands that remove a service which cannot run. Each one is tried,
# whatever became of the others. The kill switch marker goes first, or the kill switch
# would stay on when the service stops.
force_remove() {
    cat <<'COMMANDS'
PATH=/usr/sbin:/usr/bin:/sbin:/bin
rm -f /usr/local/mustela/state/block-offline
systemctl disable --now mustela.service
{
    nft delete table inet mustela_killswitch
    nft delete table ip6 mustela_ipv6
    for priority in 11025 11026 11027 11028 11029; do
        for family in -4 -6; do
            while ip "$family" rule del priority "$priority"; do :; done
        done
    done
    ip link del dev mustela0
    ip link del dev mustela1
    ip link del dev mustela-ts
} 2>/dev/null
rm -f /run/systemd/resolved.conf.d/zzzz-mustela-*.conf /etc/systemd/system/mustela.service
rm -rf /run/mustela-* /usr/local/mustela
systemctl daemon-reload
systemctl try-restart systemd-resolved
[ ! -e /usr/local/mustela ]
COMMANDS
}

is_owned_appimage() {
    case $1 in
        /usr/local/mustela/*) return 1 ;;
        /*) ;;
        *) return 1 ;;
    esac
    [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u -- "$1")" = "$2" ] &&
        [ "$(od -An -tx1 -j8 -N3 -- "$1" | tr -d '[:space:]')" = 414902 ]
}

[ "$(id -u)" != 0 ] || die 'Run the uninstaller as your desktop user.'
uninstall "$@"
