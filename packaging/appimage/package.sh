#!/bin/sh
# Packages build/: the service tarball, then the AppImage that carries it.
#   --service-only  stop after the service
#   --package-only  skip the checks at the end
set -eu
cd -- "$(dirname -- "$0")/../.."
version=$(sed -n 's/^project(MustelaVPN VERSION \([0-9][0-9.]*\) LANGUAGES CXX)$/\1/p' CMakeLists.txt)
[ -n "$version" ] && [ "$(uname -m)" = x86_64 ]
tools=$(mktemp -d)
trap 'rm -rf -- "$tools"' EXIT

copy_dependencies() {
    libraries=$1 destination=$2
    if grep '=> not found' "$libraries"; then
        echo 'Error: unresolved Mustela dependency.' >&2
        return 1
    fi
    awk '$2 == "=>" && $3 ~ /^\// {print $1, $3}' "$libraries" | sort -u > "$tools/dependencies"
    while read -r name path; do
        case $name in
            libc.so.*|libm.so.*|libdl.so.*|libpthread.so.*|librt.so.*|libresolv.so.*|libutil.so.*|*ld-linux*) continue ;;
        esac
        install -m 0644 "$path" "$destination/$name"
    done < "$tools/dependencies"
}

service_layout=$tools/service
install -d "$service_layout/lib"
install -m 0755 build/mustela-service "$service_layout/"
# The service has this unit built in. The updaters of 1.18.1 and earlier read this copy.
install -m 0644 packaging/mustela.service "$service_layout/"
ldd "$service_layout/mustela-service" > "$tools/service-libraries"
copy_dependencies "$tools/service-libraries" "$service_layout/lib"

mkdir -p dist
service=MustelaService-v$version-x86_64.tar.gz
tar -C "$service_layout" -I "gzip -9" -cf "dist/$service" mustela-service mustela.service lib
if [ "${1-}" = --service-only ]; then exit 0; fi

# The upstream continuous tags can move. Pin both assets by ID and checksum.
download_tool() {
    gh api -H 'Accept: application/octet-stream' "repos/$1/releases/assets/$2" > "$tools/$3"
    printf '%s  %s\n' "$4" "$tools/$3" | sha256sum -c -
    chmod u+x "$tools/$3"
}
download_tool AppImage/appimagetool 715388534 appimagetool-x86_64.AppImage \
    e8c1169c4af66c3184d7ee110713d4be04befe671fa358e2c1591ee840553b03
download_tool AppImage/type2-runtime 657374641 runtime-x86_64 \
    617aa77314d57c8b8e4fae9c3f0b35af7b30d5529cb69e98f64f92510ed98a46

appdir=$tools/AppDir
share=$appdir/usr/share/mustela
install -d "$share/packaging" "$appdir/usr/bin" "$appdir/usr/lib"
install -m 0755 packaging/uninstall.sh "$share/packaging/"
install -m 0644 packaging/mustela.desktop "$share/"
cat /proc/sys/kernel/random/uuid > "$share/appimage-build-id"
install -m 0644 ui/assets/mustela.png "$appdir/"
install -m 0755 build/mustela "$appdir/usr/bin/"
install -m 0755 packaging/appimage/AppRun "$appdir/"
install -Dm644 packaging/appimage/net.mustela.vpn.appdata.xml "$appdir/usr/share/metainfo/net.mustela.vpn.appdata.xml"
install -Dm644 packaging/mustela.desktop "$appdir/usr/share/applications/net.mustela.vpn.desktop"
install -Dm644 ui/assets/mustela.png "$appdir/usr/share/icons/hicolor/256x256/apps/mustela.png"
ln -s usr/share/applications/net.mustela.vpn.desktop "$appdir/net.mustela.vpn.desktop"
ln -s mustela.png "$appdir/.DirIcon"

# The egui desktop loads the host's OpenGL, X11 and Wayland libraries at run time.
ldd "$appdir/usr/bin/mustela" > "$tools/libraries"
copy_dependencies "$tools/libraries" "$appdir/usr/lib"

# Stored unpacked here: the image compresses it better than gzip does. AppRun and uninstall.sh unpack it.
gzip -dc "dist/$service" > "$share/service.tar"
image=MustelaVPN-v$version-x86_64.AppImage
# Embed zsync update information so AppImageUpdate and similar tools can fetch only changed blocks
# from the latest GitHub release. appimagetool writes the .zsync file when zsyncmake is available.
repository=$(cat build/release-repository.txt)
update="gh-releases-zsync|${repository%%/*}|${repository#*/}|latest|MustelaVPN-*-x86_64.AppImage.zsync"
rm -f -- "$image.zsync" "dist/$image.zsync"
export APPIMAGE_EXTRACT_AND_RUN=1 ARCH=x86_64 XDG_DATA_HOME="$tools/smoke-data"
"$tools/appimagetool-x86_64.AppImage" --runtime-file "$tools/runtime-x86_64" \
    --mksquashfs-opt -Xcompression-level --mksquashfs-opt 22 --mksquashfs-opt -b --mksquashfs-opt 1M \
    --updateinformation "$update" "$appdir" "dist/$image"
# zsyncmake writes the .zsync file to the current directory.
if [ -f "$image.zsync" ]; then mv -f -- "$image.zsync" "dist/$image.zsync"; fi
if [ -n "${CI-}" ] && [ ! -s "dist/$image.zsync" ]; then
    echo 'Error: appimagetool did not create the zsync file. Install zsyncmake.' >&2
    exit 1
fi
(cd dist && sha256sum "$image" > "$image.sha256" && sha256sum "$service" > "$service.sha256")
# CI only builds artifacts. Keep the manual packaging checks available locally.
if [ "${1-}" = --package-only ]; then exit 0; fi
test "$("$service_layout/mustela-service" --version)" = "$version"
"dist/$image" --smoke-test
"dist/$image" --uninstall --audit
# Exercise the installed service execution mode without changing the runner's network.
sudo unshare --mount --net --propagation private sh -eu -c '
    mount -t tmpfs tmpfs /run
    "$1" --restore-firewall
' sh "$service_layout/mustela-service"

# A desktop launcher points to the original download, including paths with spaces.
fixture="$tools/desktop launcher"
mkdir "$fixture"
ln -s -- "$(realpath "dist/$image")" "$fixture/mustela"
"$fixture/mustela" --smoke-test
