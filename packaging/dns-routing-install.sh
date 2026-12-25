#!/bin/sh
set -efu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
umask 077
die() { printf '%s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die 'Administrator approval is required to install the service.'
directory=/usr/local/mustela
unit=/etc/systemd/system/mustela.service
owner=$directory/owner
if [ "$#" = 2 ] && [ -n "${PKEXEC_UID-}" ]; then
    approval=$2
    uid=$PKEXEC_UID
    unit_source=$(dirname -- "$0")/mustela.service
else
    [ "$#" = 4 ] || die 'Run the desktop installer to install the service.'
    approval=$4
    uid=$3
    unit_source=$2
    [ -z "${PKEXEC_UID-}" ] || [ "$PKEXEC_UID" = "$uid" ] ||
        die 'The desktop user does not match the authenticated installer.'
fi
case $uid in ''|0|*[!0-9]*) die 'Invalid desktop user.';; esac
version=$(systemctl --version | awk 'NR==1 {print $2}')
[ "$version" -ge 252 ] || die 'Mustela VPN encrypted DNS requires systemd 252 or newer.'
systemctl is-active --quiet systemd-resolved || die 'Start systemd-resolved before installing Mustela VPN.'
exec 9>/run/mustela-dns-install.lock
flock -x 9
for path in /usr/local /etc/systemd /etc/systemd/system; do
    [ -d "$path" ] && [ ! -L "$path" ] && [ "$(stat -c %u "$path")" = 0 ] &&
        [ "$((0$(stat -c %a "$path") & 022))" -eq 0 ] || die "Unsafe directory: $path"
done
for path in "$directory" "$directory/mustela-service" "$directory/state" "$owner" "$directory/mustela.service"; do
    [ ! -L "$path" ] || die "Refusing symbolic link: $path"
done
if [ -e "$directory" ]; then
    [ -d "$directory" ] && [ "$(stat -c %u "$directory")" = 0 ] &&
        [ "$((0$(stat -c %a "$directory") & 022))" -eq 0 ] || die "Unsafe directory: $directory"
fi
if [ -L "$unit" ] && [ "$(readlink -- "$unit")" != "$directory/mustela.service" ]; then
    die "Refusing an unrelated service link: $unit"
fi
if [ -e "$unit" ]; then
    [ -f "$unit" ] && grep -Fxq "ExecStart=$directory/mustela-service --dns-router" "$unit" ||
        die "Unrecognized Mustela VPN service: $unit"
fi
if [ -d "$directory" ]; then
    unexpected=$(find "$directory" -mindepth 1 -maxdepth 1 \
        ! -name mustela-service ! -name MustelaVPN.AppImage ! -name app ! -name install-service ! -name lib \
        ! -name state ! -name owner ! -name mustela.service ! -name '.mustela-service.*' -print -quit)
    [ -z "$unexpected" ] || die "Unexpected file in the Mustela VPN installation: $unexpected"
fi

echo 'Unpacking the service'
temp=$(mktemp -d /usr/local/.mustela-install.XXXXXXXX)
trap 'rm -rf -- "$temp"' EXIT
install -d -m 0755 "$temp/new"
install -m 0644 "$unit_source" "$temp/new-unit"
case $approval in keep|disconnect) ;; *) die 'Invalid service update choice.';; esac
magic=$(od -An -tx1 -N4 "$1" | tr -d '[:space:]')
case $magic in
    1f8b*)
        install -m 0600 "$1" "$temp/service.tar.gz"
        tar --extract --gzip --file "$temp/service.tar.gz" --directory "$temp/new" --no-same-owner --no-same-permissions
        [ -f "$temp/new/mustela-service" ] && [ -d "$temp/new/lib" ] ||
            die 'The service package is incomplete.'
        invalid=$(find "$temp/new" ! -type f ! -type d -print -quit)
        [ -z "$invalid" ] || die 'The service package contains an unexpected file type.'
        # Packages from 1.0.3 carry their own unit and installer. The service
        # uses that installer later to apply updates without asking again.
        if [ -e "$temp/new/mustela.service" ]; then
            [ -f "$temp/new/mustela.service" ] || die 'The service package contains an invalid unit.'
            install -m 0644 "$temp/new/mustela.service" "$temp/new-unit"
        fi
        if [ -e "$temp/new/install-service" ]; then
            [ -f "$temp/new/install-service" ] || die 'The service package contains an invalid installer.'
        fi
        chmod -R a+rX,go-w "$temp/new"
        chmod 0755 "$temp/new/mustela-service"
        ;;
    7f454c46)
        [ "$#" = 4 ] || die 'Use the Mustela VPN service package.'
        [ "$(od -An -tx1 -j8 -N3 "$1" | tr -d '[:space:]')" != 414902 ] ||
            die 'Install the service package rather than the desktop AppImage.'
        install -m 0755 "$1" "$temp/new/mustela-service"
        ;;
    *) die 'Unrecognized Mustela VPN service package.';;
esac
"$temp/new/mustela-service" --version >/dev/null || die 'The Mustela VPN service cannot run on this system.'
grep -Fxq "ExecStart=$directory/mustela-service --dns-router" "$temp/new-unit" ||
    die 'The package contains an invalid Mustela VPN unit.'

if [ -L "$unit" ]; then
    touch "$temp/previous-unit-link"
elif [ -f "$unit" ]; then
    cp -p -- "$unit" "$temp/previous-unit"
fi
# Keep an installer beside the service, so it can apply verified updates later.
[ -f "$temp/new/install-service" ] || install -m 0755 "$0" "$temp/new/install-service"
chmod 0755 "$temp/new/install-service"
install -d -m 0700 "$temp/new/state"
install -m 0644 "$temp/new-unit" "$temp/new/mustela.service"
printf '%s\n' "$uid" > "$temp/new-owner"
install -m 0644 "$temp/new-owner" "$temp/new/owner"

state=$directory/state
if [ -d "$state" ]; then
    [ "$(stat -c %u "$state")" = 0 ] && [ "$((0$(stat -c %a "$state") & 022))" -eq 0 ] ||
        die "Unsafe Mustela state directory: $state"
    invalid=$(find "$state" \( ! -type f ! -type d -o ! -user root \) -print -quit)
    [ -z "$invalid" ] || die 'Unexpected file in Mustela service state.'
fi
was_active=false
if [ -f "$unit" ]; then
    echo 'Stopping the previous service'
    if systemctl is-active --quiet mustela.service; then
        was_active=true
        [ "$approval" = disconnect ] || [ ! -e /sys/class/net/mustela0 ] ||
            die 'The VPN is connected. Disconnect it or approve disconnecting when opening the new AppImage.'
    fi
    systemctl stop mustela.service || {
        if systemctl is-active --quiet mustela.service; then die 'The previous service could not be stopped.'; fi
    }
fi
# Copy after stopping the service so that live credentials cannot change during the upgrade.
if [ -d "$state" ] && ! (cp -a -- "$state/." "$temp/new/state/" &&
    chmod -R go-rwx "$temp/new/state"); then
    if $was_active; then
        systemctl start mustela.service || die 'Could not copy the service data or restart the previous service.'
    fi
    die 'Could not copy the service data.'
fi

service_ready() {
    service_name=mustela.service
    [ ! -L "$unit" ] || service_name=$directory/mustela.service
    systemctl daemon-reload && systemctl enable --now "$service_name" || return 1
    echo 'Waiting for the service to start'
    attempts=0
    while [ "$attempts" -lt 80 ]; do
        if [ -s /run/mustela-dns-version ] && systemctl is-active --quiet mustela.service; then return 0; fi
        attempts=$((attempts + 1))
        sleep 0.25
    done
    return 1
}
apply_install() {
    if [ -d "$directory" ]; then mv -- "$directory" "$temp/previous" || return 1; fi
    mv -- "$temp/new" "$directory" && ln -sfn -- "$directory/mustela.service" "$unit" || return 1
    rm -f -- /run/mustela-dns-version && service_ready
}
echo "Installing $("$temp/new/mustela-service" --version) in $directory"
if ! apply_install; then
    echo 'The service did not start. Its last messages:' >&2
    journalctl --unit mustela.service --lines 20 --no-pager --output cat >&2 || :
    systemctl disable --now mustela.service || :
    if [ ! -d "$temp/new" ]; then rm -rf -- "$directory"; fi
    if [ -d "$temp/previous" ]; then mv -- "$temp/previous" "$directory"; fi
    if [ -f "$temp/previous-unit-link" ]; then
        ln -sfn -- "$directory/mustela.service" "$unit"
    elif [ -f "$temp/previous-unit" ]; then
        rm -f -- "$unit"
        install -m 0644 "$temp/previous-unit" "$unit"
    else
        rm -f -- "$unit"
    fi
    rm -f -- /run/mustela-dns-version
    if [ -f "$unit" ]; then
        service_ready || die 'The previous installation was restored but its service could not start.'
        die 'The upgrade failed. The previous installation was restored.'
    fi
    systemctl daemon-reload
    die 'The Mustela VPN service could not start.'
fi
