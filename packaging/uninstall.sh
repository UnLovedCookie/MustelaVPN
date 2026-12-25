#!/bin/sh
# Removes Mustela VPN from Linux: the service, its network settings and app data.
#
# Run by the AppImage's --uninstall, by build.sh --uninstall, and by install.sh
# --uninstall on the website (UnLovedCookie/mustela-web), which runs the copy in the
# latest signed AppImage.
set -eu

usage='Usage: uninstall.sh [--audit]
  --audit  List the installation paths without removing them.'

die() { printf '%s\n' "$*" >&2; exit 1; }

# The AppImage supplies its own path through MUSTELA_UNINSTALL_IMAGE.
uninstall() {
    case $# in
        0) ;;
        1) case $1 in --audit|--remove-appimage) ;; *) die "$usage" ;; esac ;;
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
    if [ "${1-}" = --audit ]; then audit=true; fi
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
        "$elevate" /bin/bash -s <<'SYSTEM_CLEANUP'
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
exec 9>/run/mustela-dns-install.lock
flock -x 9

directory=/usr/local/mustela
binary=$directory/mustela-service
unit=/etc/systemd/system/mustela.service
override=/run/systemd/resolved.conf.d/zzzz-mustela-service.conf
die() { printf '%s\n' "$*" >&2; exit 1; }

for path in /usr/local /etc/systemd /etc/systemd/system "$directory" "$binary" "$directory/mustela.service"; do
    [[ ! -L $path ]] || die "Unsafe installation path: $path"
    if [[ -e $path ]]; then
        [[ $(stat -c %u -- "$path") = 0 ]] &&
            (( (0$(stat -c %a -- "$path") & 022) == 0 )) || die "Unsafe installation path: $path"
    fi
done
if [[ -L $unit && $(readlink -- "$unit") != "$directory/mustela.service" ]]; then
    die "Cannot identify the Mustela VPN unit at $unit."
fi
if [[ -e $unit ]]; then
    [[ -f $unit ]] && grep -Fxq "ExecStart=$binary --dns-router" "$unit" ||
        die "Cannot identify the Mustela VPN unit at $unit."
fi
if [[ -e $directory ]]; then
    [[ -d $directory ]] || die "Expected a directory: $directory"
    unexpected=$(find "$directory" -mindepth 1 -maxdepth 1 \
        ! -name mustela-service ! -name MustelaVPN.AppImage ! -name app ! -name install-service ! -name lib \
        ! -name state ! -name owner ! -name mustela.service ! -name '.mustela-service.*' -print -quit)
    [[ -z $unexpected ]] || die "Unexpected file in the Mustela VPN installation: $unexpected"
fi

# Clear the persistent lock before systemd calls the service's recovery hook.
rm -f -- "$directory/state/block-offline"
if [[ -f $unit ]]; then
    echo 'Stopping mustela.service'
    systemctl disable --now mustela.service || :
    if systemctl is-active --quiet mustela.service; then die 'Mustela VPN service is still running.'; fi
fi
echo 'Restoring DNS, routes and firewall settings'
recovery_tmp=$(mktemp -d /tmp/mustela-recovery.XXXXXXXX)
trap 'rm -rf -- "$recovery_tmp"' EXIT
recover() {
    env -u TARGET_APPIMAGE TMPDIR="$recovery_tmp" APPIMAGE_EXTRACT_AND_RUN=1 "$1" --recover-network
}
remove_table() {
    local listing
    if listing=$(LC_ALL=C nft list table "$1" "$2" 2>&1); then
        printf '%s\n' "$listing" | grep -Eq "^[[:space:]]*comment \"$3\";?$" ||
            die "Firewall table $2 lacks the Mustela ownership comment."
        nft delete table "$1" "$2"
    elif [[ $listing != *'No such file or directory'* ]]; then
        die "$listing"
    fi
}
if { [[ -x $binary ]] && recover "$binary"; } ||
   { [[ -x $directory/MustelaVPN.AppImage && ! -L $directory/MustelaVPN.AppImage ]] && recover "$directory/MustelaVPN.AppImage"; }; then
    :
else
    # Recover an interrupted uninstall even when the executable was already removed.
    if command -v nft >/dev/null; then
        remove_table inet mustela_killswitch 'Mustela VPN kill switch'
        remove_table ip6 mustela_ipv6 'Mustela VPN Riseup IPv6 guard'
    fi
    if command -v ip >/dev/null; then
        for family in -4 -6; do
            ip "$family" rule del priority 11027 not fwmark 42427 lookup 42427 protocol 187 2>/dev/null || :
        done
        if [[ -e /sys/class/net/mustela0 ]]; then
            details=$(ip -details -oneline link show dev mustela0)
            case $details in
                *'tun type tun'*) ip tuntap del dev mustela0 mode tun;;
                *'ovpn'*) ip link del dev mustela0;;
                *) die 'The mustela0 device has an unrecognized type.';;
            esac
        fi
    fi
    if [[ -e $override || -L $override ]]; then
        [[ ! -L $override ]] && grep -Fxq '# Mustela VPN DNS service' "$override" ||
            die "Cannot identify Mustela VPN’s DNS override at $override."
        rm -f -- "$override"
        if systemctl is-active --quiet systemd-resolved; then systemctl restart systemd-resolved; fi
    fi
fi
echo "Removing $directory and $unit"
rm -f -- /run/mustela-firewall.sock \
    /run/mustela-{dns-status,dns-error,dns-version,openvpn-status,wireguard-status,masque,profiles,preferences} \
    /run/mustela-riseup-ipv6{,.tmp} /run/mustela-killswitch-armed "$unit"
rm -rf -- /run/mustela-openvpn /run/mustela-updates "$directory"
systemctl daemon-reload
SYSTEM_CLEANUP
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
