#!/bin/sh
# Removes Mustela VPN from Linux: the app and the service, which remove themselves
# (core/src/sys/service.rs), and what the app left in the home folder. If the service is
# too broken to run, force_remove does it.
#
# Run by build.sh --uninstall, and by install.sh --uninstall on the website
# (UnLovedCookie/mustela-web), which runs the copy in the latest signed package.
set -eu

usage='Usage: uninstall.sh [--audit | --force]
  --audit  List the installation paths without removing them.
  --force  Remove the service without its own checks, for a broken installation.'

die() { printf '%s\n' "$*" >&2; exit 1; }

directory=/usr/local/mustela
unit=/etc/systemd/system/mustela.service
entry=/usr/local/share/applications/mustela.desktop

uninstall() {
    [ "$#" -le 1 ] || die "$usage"
    case ${1-} in ''|--audit|--force) ;; *) die "$usage" ;; esac
    autostart=${XDG_CONFIG_HOME:-"$HOME/.config"}/autostart/mustela-login.desktop
    log=$HOME/mustela.log

    if [ "${1-}" = --audit ]; then
        for path in "$directory" "$unit" "$entry" /run/systemd/resolved.conf.d/zzzz-mustela-service.conf \
            "$autostart" "$log" "$log.1"; do
            if [ -e "$path" ] || [ -L "$path" ]; then printf '%s\n' "$path"; fi
        done
        return
    fi

    uid=$(id -u)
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

    if [ -e "$unit" ] || [ -L "$unit" ] || [ -L "$entry" ] || [ -e "$directory" ] || [ -L "$directory" ] ||
        [ -e /run/mustela-killswitch-armed ] || [ -e /run/systemd/resolved.conf.d/zzzz-mustela-service.conf ]; then
        if command -v sudo >/dev/null 2>&1; then elevate=sudo
        elif command -v pkexec >/dev/null 2>&1; then elevate=pkexec
        else die 'Install sudo or Polkit to uninstall the system service.'
        fi
        echo "Removing the app and its service. $elevate asks for administrator approval."
        remove_service "${1-}"
    fi

    for path in "$autostart" "$log" "$log.1"; do
        if [ -e "$path" ] || [ -L "$path" ]; then echo "Removing $path"; rm -f -- "$path"; fi
    done
    printf '%s\n' 'Mustela VPN removed.'
}

# Prefers the service that came with this script: it is the newest, and runs even if the
# installed one is damaged.
remove_service() {
    service=$(dirname -- "$0")/mustela-service
    [ -f "$service" ] || service=$directory/mustela-service
    if [ "$1" != --force ] && "$service" --version >/dev/null 2>&1; then
        "$elevate" "$(realpath "$service")" --uninstall-service ||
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
rm -f /run/systemd/resolved.conf.d/zzzz-mustela-*.conf /etc/systemd/system/mustela.service \
    /usr/local/share/applications/mustela.desktop
rm -rf /run/mustela-* /usr/local/mustela
systemctl daemon-reload
groupdel mustela-vpn 2>/dev/null
systemctl try-restart systemd-resolved
[ ! -e /usr/local/mustela ]
COMMANDS
}

[ "$(id -u)" != 0 ] || die 'Run the uninstaller as your desktop user.'
uninstall "$@"
