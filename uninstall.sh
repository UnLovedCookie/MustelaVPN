#!/usr/bin/env bash
set -euo pipefail

die() { printf '%s\n' "$*" >&2; exit 1; }
[[ $EUID != 0 ]] || die 'Run uninstall.sh as your desktop user.'

config=${XDG_CONFIG_HOME:-"$HOME/.config"}
data=${XDG_DATA_HOME:-"$HOME/.local/share"}
state=${XDG_STATE_HOME:-"$HOME/.local/state"}
for path in "$config" "$data" "$state"; do
    [[ $path = /* && $path != / ]] || die "Invalid account directory: $path"
done

launcher=$HOME/.local/bin/mustela
binary=/usr/local/mustela/mustela-service
unit=/etc/systemd/system/mustela.service
user_paths=(
    "$config/Mustela VPN/Mustela VPN.conf"
    "$data/Mustela VPN/Mustela VPN" "$data/mustela" "$state/mustela"
)

entry=$data/applications/mustela.desktop
icon=$data/icons/hicolor/256x256/apps/mustela.png
if [[ -z ${MUSTELA_UNINSTALL_IMAGE:-} ]]; then
    user_paths+=("$config/autostart/mustela-login.desktop")
    if [[ -f $entry && ! -L $entry ]] && grep -Fxq "Exec=\"$launcher\"" "$entry"; then
        user_paths+=("$entry" "$icon")
    fi
fi
# The release installer (install.sh without a source tree) marks its entry.
if [[ -f $entry && ! -L $entry ]] && grep -Fxq 'X-Mustela-Installer=release' "$entry"; then
    user_paths+=("$entry")
fi

if [[ $# == 1 && $1 == --audit ]]; then
    for path in "$launcher" "${user_paths[@]}" "$binary" "$unit" \
        /usr/local/mustela /usr/share/polkit-1/actions/org.mustela.vpn.install-service.policy \
        /etc/mustela-firewall-owner /var/lib/mustela /run/systemd/resolved.conf.d/zzzz-mustela-service.conf; do
        if [[ -e $path || -L $path ]]; then printf '%s\n' "$path"; fi
    done
    exit 0
fi
download=
if [[ $# == 1 && $1 == --remove-appimage ]]; then
    download=${MUSTELA_UNINSTALL_IMAGE:-}
    [[ $download = /* && $download != /usr/local/mustela/* && -f $download && ! -L $download && -O $download ]] ||
        die 'Run --uninstall --remove-appimage from your downloaded Mustela VPN AppImage.'
    [[ $(od -An -tx1 -j8 -N3 -- "$download" | tr -d '[:space:]') == 414902 ]] ||
        die 'The selected file is not an AppImage.'
elif [[ $# != 0 ]]; then
    die 'Usage: ./uninstall.sh [--audit | --remove-appimage]'
fi
if pgrep -u "$EUID" -x mustela >/dev/null; then
    pkill -TERM -u "$EUID" -x mustela || :
    for ((attempt=0; attempt<50; ++attempt)); do
        if ! pgrep -u "$EUID" -x mustela >/dev/null; then break; fi
        sleep 0.1
    done
    if pgrep -u "$EUID" -x mustela >/dev/null; then
        die 'Mustela VPN did not exit. Uninstallation was stopped.'
    fi
fi

directory=/usr/local/mustela
policy=/usr/share/polkit-1/actions/org.mustela.vpn.install-service.policy
if [[ -e $unit || -L $unit || -e $directory || -L $directory || -e $policy ||
      -e /var/lib/mustela || -e /etc/mustela-firewall-owner || -e /run/mustela-killswitch-armed ||
      -e /run/systemd/resolved.conf.d/zzzz-mustela-service.conf ]]; then
    sudo /bin/bash -s <<'SYSTEM_CLEANUP'
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
exec 9>/run/mustela-dns-install.lock
flock -x 9

directory=/usr/local/mustela
binary=$directory/mustela-service
unit=/etc/systemd/system/mustela.service
policy=/usr/share/polkit-1/actions/org.mustela.vpn.install-service.policy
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
rm -f -- /var/lib/mustela/block-offline "$directory/state/block-offline"
if [[ -f $unit ]]; then
    systemctl disable --now mustela.service || :
    if systemctl is-active --quiet mustela.service; then die 'Mustela VPN service is still running.'; fi
fi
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
rm -f -- /etc/mustela-firewall-owner /run/mustela-firewall.sock \
    /run/mustela-{dns-status,dns-error,dns-version,openvpn-status,wireguard-status,masque,profiles,preferences} \
    /run/mustela-riseup-ipv6{,.tmp} /run/mustela-killswitch-armed "$unit" "$policy"
rm -rf -- /var/lib/mustela /run/mustela-openvpn /run/mustela-updates "$directory"
systemctl daemon-reload
SYSTEM_CLEANUP
fi

if [[ -L $launcher ]]; then
    case $(readlink -- "$launcher") in
        "$binary"|"$data/mustela/desktop/launch"|"$data/mustela/mustela") rm -- "$launcher";;
    esac
fi
rm -rf -- "${user_paths[@]}"
rmdir -- "$config/Mustela VPN" "$data/Mustela VPN" 2>/dev/null || :
if [[ -n $download ]]; then rm -- "$download"; fi
printf '%s\n' 'Mustela VPN removed.'
