#!/bin/sh
# Installs Mustela VPN on Linux.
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
  ./install.sh [--pinned | --update-engine ENGINE | --update-crate CRATE | --update-go-module MODULE]
      Build and install from a source checkout.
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
            --version) [ "$#" -ge 2 ] || die 'Specify a version, for example --version v1.2.0.'; tag=$2; shift ;;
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
        # uninstall.sh removes entries that carry this key.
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
    if [ ! -x build/engine-versions ] || [ transport/engines.rs -nt build/engine-versions ] ||
        [ core/src/json.rs -nt build/engine-versions ]; then
        rustc --edition 2021 transport/engines.rs -o build/engine-versions.tmp
        mv -f -- build/engine-versions.tmp build/engine-versions
    fi
    unset MUSTELA_UPDATE_CRATE MUSTELA_UPDATE_GO
    case ${1-} in
        --update-crate|--update-go-module)
            [ "$#" = 2 ] || { echo 'Specify one dependency to update.' >&2; exit 1; }
            if [ "$1" = --update-crate ]; then
                awk -v name="$2" '/^\[/ { section = ($0 == "[dependencies]") } section && $1 == name && $2 == "=" { found = 1 } END { exit !found }' core/Cargo.toml ||
                    { echo 'Unknown direct Rust dependency.' >&2; exit 1; }
                MUSTELA_UPDATE_CRATE=$2
                export MUSTELA_UPDATE_CRATE
            else
                awk -v name="$2" '$1 == name && $2 ~ /^v[0-9]/ { found = 1 } END { exit !found }' transport/go.mod ||
                    { echo 'Unknown direct Go dependency.' >&2; exit 1; }
                MUSTELA_UPDATE_GO=$2
                export MUSTELA_UPDATE_GO
            fi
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
    # Retire only the AppImage cache created by older Mustela installers.
    legacy=$data/desktop
    if [ -d "$legacy" ] && [ ! -L "$legacy" ] && [ -f "$legacy/MustelaVPN.AppImage" ]; then
        rm -rf -- "$legacy/app"
        rm -f -- "$legacy/launch" "$legacy/MustelaVPN.AppImage"
        rmdir -- "$legacy" 2>/dev/null || :
    fi
    mv -f -- "$entry" "$apps/mustela.desktop"
    rm -f -- "${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/256x256/apps/mustela.png"
    echo "Installed $bindir/mustela"
}

main "$@"
