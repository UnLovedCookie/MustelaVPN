#!/bin/sh
# Packages build/ for Linux: the app and the service, with the libraries they need.
#   package.sh          writes dist/MustelaVPN-vX.Y.Z-linux-x64.tar.gz
#   package.sh FOLDER   puts the files in FOLDER instead (build.sh --install)
# `mustela-service --install-service` in the package installs all of it (core/src/sys/service.rs).
set -eu
cd -- "$(dirname -- "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
package=${1:-"$work/package"}

install -d "$package/lib"
install -m 0755 build/mustela build/mustela-service "$package/"
install -m 0644 ui/assets/mustela.png packaging/uninstall.sh "$package/"
ldd "$package/mustela" > "$work/app"
ldd "$package/mustela-service" > "$work/service"
if grep '=> not found' "$work/app" "$work/service"; then
    echo 'Error: unresolved Mustela dependency.' >&2
    exit 1
fi
# The app runs with a group of its own, so the loader ignores $ORIGIN there. It must need only
# what every system has; it loads the desktop's own OpenGL, X11 and Wayland libraries at run time.
awk '$2 == "=>" && $1 !~ /^(libc|libm|libdl|libpthread|librt|libgcc_s)\.so|ld-linux/ {print; found=1} END {exit found}' "$work/app" ||
    { echo 'Error: the app needs a library that may be missing on other systems.' >&2; exit 1; }
awk '$2 == "=>" && $3 ~ /^\// {print $1, $3}' "$work/service" | sort -u | while read -r name path; do
    case $name in
        libc.so.*|libm.so.*|libdl.so.*|libpthread.so.*|librt.so.*|libresolv.so.*|libutil.so.*|*ld-linux*) continue ;;
    esac
    install -m 0644 "$path" "$package/lib/$name"
done
[ "$#" = 0 ] || exit 0

version=$(sed -n 's/^project(MustelaVPN VERSION \([0-9][0-9.]*\) LANGUAGES CXX)$/\1/p' CMakeLists.txt)
[ -n "$version" ] && [ "$(uname -m)" = x86_64 ]
mkdir -p dist
name=MustelaVPN-v$version-linux-x64.tar.gz
tar -C "$package" --owner=0 --group=0 -I 'gzip -9' -cf "dist/$name" mustela mustela-service mustela.png uninstall.sh lib
(cd dist && sha256sum "$name" > "$name.sha256")
