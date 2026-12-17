#!/bin/sh
# Installs or removes Mustela VPN on Linux.
#
#   Latest release:  curl -fsSL https://raw.githubusercontent.com/UnLovedCookie/MustelaVPN/main/install.sh | sh
#   Source checkout: ./install.sh
#
# Everything is defined in functions and run from the last line, so a download
# cut short by the network runs nothing.
set -eu

usage() {
    cat <<'USAGE'
Usage:
  install.sh [--release] [--version vX.Y.Z]
      Download the AppImage and service package from GitHub Releases, verify
      their SHA-256 checksums and install them. This is the default when the
      script does not run from a source checkout.
  ./install.sh [--pinned | --update-engine ENGINE | --update-crate CRATE]
      Build and install from a source checkout.
  install.sh --uninstall [--audit]
      Remove Mustela VPN, or list the installation paths without removing them.
USAGE
}

die() { printf '%s\n' "$*" >&2; exit 1; }

# Writes a desktop entry for $1 (executable) and $2 (icon) from the template on
# stdin. Desktop entry Exec uses its own escaping and can launch outside the
# shell PATH.
desktop_entry() {
    MUSTELA_EXEC="$1" MUSTELA_ICON="$2" awk '
/^Icon=/ {
    path=ENVIRON["MUSTELA_ICON"]
    if (path ~ /[[:cntrl:]]/) exit 1
    printf "Icon="
    for (i=1;i<=length(path);i++) {
        c=substr(path,i,1)
        if (c==sprintf("%c",92)) printf "%c",92
        printf "%s",c
    }
    printf "\n"
    next
}
/^Exec=/ {
    path=ENVIRON["MUSTELA_EXEC"]
    if (path ~ /[[:cntrl:]]/) exit 1
    printf "Exec="
    printf "%c", 34
    for (i=1;i<=length(path);i++) {
        c=substr(path,i,1)
        if (c==sprintf("%c",92)) printf "%c%c%c",92,92,92
        else if (c==sprintf("%c",34) || c=="$" || c==sprintf("%c",96)) printf "%c%c",92,92
        else if (c=="%") printf "%%"
        printf "%s",c
    }
    printf "%c\n",34
    next
}
{print}'
}

download() {
    curl --proto '=https' --tlsv1.2 -fSL --retry 3 --progress-bar -o "$2" "$1" ||
        die "Could not download $1"
}

# Installs a published release: the AppImage for the desktop and the service
# package for mustela.service, both checked against the release's .sha256 files.
install_release() {
    repo=${MUSTELA_REPOSITORY:-UnLovedCookie/MustelaVPN}
    tag=${MUSTELA_VERSION-}
    while [ "$#" -gt 0 ]; do
        case $1 in
            --release) ;;
            --version) [ "$#" -ge 2 ] || die 'Specify a version, for example --version v1.4.0.'; tag=$2; shift ;;
            --version=*) tag=${1#--version=} ;;
            *) usage >&2; exit 1 ;;
        esac
        shift
    done
    [ "$(uname -m)" = x86_64 ] || die 'Mustela VPN releases are built for x86-64 only. Build from source on other systems.'
    for tool in curl sha256sum systemctl tar; do
        command -v "$tool" >/dev/null 2>&1 || die "Install $tool, then run the installer again."
    done
    if command -v sudo >/dev/null 2>&1; then elevate=sudo
    elif command -v pkexec >/dev/null 2>&1; then elevate=pkexec
    else die 'Install sudo or Polkit so the installer can set up the system service.'
    fi

    if [ -z "$tag" ]; then
        # The latest-release page redirects to the tag. This avoids the GitHub API rate limit.
        latest=$(curl --proto '=https' --tlsv1.2 -fsSL -o /dev/null -w '%{url_effective}' \
            "https://github.com/$repo/releases/latest") || die 'Could not find the latest Mustela VPN release.'
        tag=${latest##*/}
    fi
    case $tag in [0-9]*) tag=v$tag ;; esac
    printf '%s\n' "$tag" | grep -Eqx 'v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}' || die "Invalid Mustela VPN version: $tag"

    image_name=MustelaVPN-$tag-x86_64.AppImage
    service_name=MustelaService-$tag-x86_64.tar.gz
    base=https://github.com/$repo/releases/download/$tag
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    echo "Downloading Mustela VPN $tag"
    for name in "$image_name" "$service_name"; do
        download "$base/$name" "$work/$name"
        download "$base/$name.sha256" "$work/$name.sha256"
        # Each .sha256 file names exactly its own asset.
        expected=$(awk 'NR == 1 {print $1}' "$work/$name.sha256")
        printf '%s\n' "$expected" | grep -Eqx '[0-9a-f]{64}' || die "Invalid checksum file for $name."
        actual=$(sha256sum -- "$work/$name" | awk '{print $1}')
        [ "$actual" = "$expected" ] || die "Checksum mismatch for $name. Nothing was installed."
    done
    echo 'Checksums verified.'

    # The service package carries its own installer and unit. The installed
    # service keeps using that installer to apply later updates itself.
    mkdir "$work/service"
    tar --extract --gzip --file "$work/$service_name" --directory "$work/service" --no-same-owner \
        install-service mustela.service || die 'The service package is incomplete.'
    chmod 0700 "$work/service/install-service"
    echo 'Installing the system service. Administrator approval is required.'
    if [ "$elevate" = sudo ]; then
        sudo "$work/service/install-service" "$work/$service_name" "$work/service/mustela.service" "$(id -u)" disconnect
    else
        pkexec --disable-internal-agent "$work/service/install-service" "$work/$service_name" disconnect
    fi

    apps_dir="$HOME/Applications"
    entries="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
    data="${XDG_DATA_HOME:-$HOME/.local/share}/mustela"
    for path in "$apps_dir" "$data"; do
        [ ! -L "$path" ] || die "Refusing a symbolic link: $path"
    done
    install -d "$apps_dir" "$entries"
    install -d -m 0700 "$data"
    image=$apps_dir/MustelaVPN.AppImage
    [ ! -L "$image" ] || die "Refusing a symbolic link: $image"

    # The AppImage runtime can extract single files without FUSE.
    chmod 0755 "$work/$image_name"
    icon=$data/icon.png
    if (cd "$work" && "./$image_name" --appimage-extract mustela.png >/dev/null 2>&1) &&
        [ -f "$work/squashfs-root/mustela.png" ] && [ ! -L "$work/squashfs-root/mustela.png" ]; then
        install -m 0644 "$work/squashfs-root/mustela.png" "$icon"
    elif [ ! -f "$icon" ]; then
        icon=mustela
    fi

    # Replace the AppImage in one step, so a running copy keeps its file.
    staged=$(mktemp "$apps_dir/.MustelaVPN.XXXXXXXX")
    install -m 0755 "$work/$image_name" "$staged"
    mv -f -- "$staged" "$image"

    entry=$(mktemp "$entries/.mustela.XXXXXXXX")
    {
        desktop_entry "$image" "$icon" <<'ENTRY'
[Desktop Entry]
Type=Application
Name=Mustela VPN
Comment=VPN and encrypted DNS
Exec=mustela
Icon=mustela
Terminal=false
Categories=Network;
StartupNotify=true
ENTRY
        # The uninstall command uses this marker to identify release entries.
        echo 'X-Mustela-Installer=release'
    } > "$entry" || { rm -f -- "$entry"; die 'Could not write the desktop entry.'; }
    chmod 644 "$entry"
    mv -f -- "$entry" "$entries/mustela.desktop"

    # Retire a launcher left by an earlier source install.
    launcher=$HOME/.local/bin/mustela
    if [ -L "$launcher" ] && [ "$(readlink -- "$launcher")" = "$data/mustela" ]; then
        rm -f -- "$launcher" "$data/mustela"
    fi

    if ! command -v fusermount3 >/dev/null 2>&1 && ! command -v fusermount >/dev/null 2>&1; then
        echo 'Note: FUSE was not found. Install fuse3, or start Mustela VPN with APPIMAGE_EXTRACT_AND_RUN=1.'
    fi
    echo "Installed Mustela VPN $tag at $image"
    echo 'Open Mustela VPN from your application menu.'
}

# The AppImage supplies its own path through MUSTELA_UNINSTALL_IMAGE.
uninstall_mustela() {
    case $# in
        0) ;;
        1) case $1 in --audit|--remove-appimage) ;; *) usage >&2; exit 1 ;; esac ;;
        *) usage >&2; exit 1 ;;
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

    source_entry=false
    release_entry=false
    if [ -f "$entry" ] && [ ! -L "$entry" ]; then
        if grep -Fxq 'X-Mustela-Installer=release' "$entry"; then
            release_entry=true
        elif [ -z "$image_from_app" ]; then
            exec_line=$(printf 'Exec=\n' | desktop_entry "$launcher" "$icon")
            if grep -Fxq -- "$exec_line" "$entry"; then source_entry=true; fi
        fi
    fi

    download=
    if [ "${1-}" = --remove-appimage ]; then
        is_owned_appimage "$image_from_app" "$uid" ||
            die 'Run --uninstall --remove-appimage from your downloaded Mustela VPN AppImage.'
        download=$image_from_app
    elif [ -z "$image_from_app" ] && $release_entry; then
        exec_line=$(printf 'Exec=\n' | desktop_entry "$image" "$icon")
        if grep -Fxq -- "$exec_line" "$entry" && is_owned_appimage "$image" "$uid"; then
            download=$image
        fi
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
    if [ -n "$download" ]; then rm -- "$download"; fi
    rm -rf -- "$@"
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

main() {
    case $(uname -s) in
        Linux) ;;
        MINGW*|MSYS*|CYGWIN*)
            die 'On Windows, run this in PowerShell: irm https://raw.githubusercontent.com/UnLovedCookie/MustelaVPN/main/install.ps1 | iex' ;;
        *) die 'Mustela VPN runs on Linux and Windows.' ;;
    esac
    case ${1-} in
        -h|--help) usage; exit 0 ;;
    esac
    [ "$(id -u)" != 0 ] || die 'Run the installer as your desktop user.'
    if [ "${1-}" = --uninstall ]; then
        shift
        uninstall_mustela "$@"
        return
    fi
    # A piped script ("curl ... | sh") has no source tree next to it.
    source_tree=false
    if [ "${0##*/}" = install.sh ] && [ -f "$0" ] && [ -f "$(dirname -- "$0")/build.sh" ] &&
        [ -f "$(dirname -- "$0")/CMakeLists.txt" ]; then
        source_tree=true
    fi
    case ${1-} in
        --release|--version|--version=*) source_tree=false ;;
    esac
    if ! $source_tree; then
        install_release "$@"
        exit
    fi
    cd -- "$(dirname -- "$0")"
    install_source "$@"
}

install_source() {
    binary=build/mustela-service
    desktop=build/mustela
    icon=ui/assets/mustela.png
    mkdir -p build
    if [ ! -x build/engine-versions ] || [ packaging/engines.rs -nt build/engine-versions ] ||
        [ core/src/json.rs -nt build/engine-versions ]; then
        rustc --edition 2021 packaging/engines.rs -o build/engine-versions.tmp
        mv -f -- build/engine-versions.tmp build/engine-versions
    fi
    unset MUSTELA_UPDATE_CRATE
    case ${1-} in
        --update-crate)
            [ "$#" = 2 ] || { echo 'Specify one dependency to update.' >&2; exit 1; }
            awk -v name="$2" '/^\[/ { section = ($0 == "[dependencies]") } section && $1 == name && $2 == "=" { found = 1 } END { exit !found }' core/Cargo.toml ||
                { echo 'Unknown direct Rust dependency.' >&2; exit 1; }
            MUSTELA_UPDATE_CRATE=$2
            export MUSTELA_UPDATE_CRATE
            set -- --pinned
            ;;
    esac
    build/engine-versions "$@"
    sh build.sh
    bindir="$HOME/.local/bin"
    apps="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
    data="${XDG_DATA_HOME:-$HOME/.local/share}/mustela"
    [ ! -L "$data" ] || { echo 'Refusing a symbolic link for the Mustela data directory.' >&2; exit 1; }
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
    desktop_entry "$bindir/mustela" "$data/icon.png" < packaging/mustela.desktop > "$entry"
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

main "$@"
