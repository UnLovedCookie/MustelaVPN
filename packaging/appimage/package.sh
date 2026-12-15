#!/bin/sh
set -eu
cd -- "$(dirname -- "$0")/../.."
version=$(sed -n 's/^project(MustelaVPN VERSION \([0-9][0-9.]*\) LANGUAGES CXX)$/\1/p' CMakeLists.txt)
[ -n "$version" ] && [ "$(uname -m)" = x86_64 ]
tools=$(mktemp -d)
trap 'rm -rf -- "$tools"' EXIT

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
plugins=$appdir/usr/plugins
install -d "$share/packaging" "$appdir/usr/bin" "$appdir/usr/lib" "$plugins/platforms"
install -m 0755 uninstall.sh "$share/"
install -m 0755 packaging/dns-routing-install.sh "$share/packaging/"
install -m 0644 packaging/mustela.service "$share/packaging/"
install -m 0644 packaging/mustela.desktop "$share/"
cat /proc/sys/kernel/random/uuid > "$share/appimage-build-id"
install -m 0644 ui/assets/mustela.png "$appdir/"
install -m 0755 build/mustela "$appdir/usr/bin/"
install -m 0755 packaging/appimage/AppRun "$appdir/"
ln -s usr/share/mustela/mustela.desktop "$appdir/mustela.desktop"
ln -s mustela.png "$appdir/.DirIcon"

qt_plugins=$(qmake6 -query QT_INSTALL_PLUGINS)
install -m 0644 "$qt_plugins/platforms/libqoffscreen.so" "$qt_plugins/platforms/libqxcb.so" "$plugins/platforms/"
for plugin in "$qt_plugins/platforms"/libqwayland*.so; do
    install -m 0644 "$plugin" "$plugins/platforms/"
done
for group in wayland-decoration-client wayland-graphics-integration-client wayland-shell-integration; do
    if [ -d "$qt_plugins/$group" ]; then cp -R "$qt_plugins/$group" "$plugins/"; fi
done

ldd "$appdir/usr/bin/mustela" > "$tools/libraries"
find "$plugins" -type f -name '*.so' -exec ldd '{}' ';' >> "$tools/libraries"
copy_dependencies() {
    libraries=$1 destination=$2
    if grep '=> not found' "$libraries"; then
        echo 'Error: unresolved Mustela dependency.' >&2
        return 1
    fi
    awk '$2 == "=>" && $3 ~ /^\// {print $1, $3}' "$libraries" | sort -u > "$tools/dependencies"
    while read -r name path; do
        case $name in
            libc.so.*|libm.so.*|libdl.so.*|libpthread.so.*|librt.so.*|libresolv.so.*|libutil.so.*|ld-linux*) continue ;;
        esac
        install -m 0644 "$path" "$destination/$name"
    done < "$tools/dependencies"
}
copy_dependencies "$tools/libraries" "$appdir/usr/lib"

service_layout=$tools/service
install -d "$service_layout/lib"
install -m 0755 build/mustela-service packaging/dns-routing-install.sh "$service_layout/"
mv -- "$service_layout/dns-routing-install.sh" "$service_layout/install-service"
install -m 0644 packaging/mustela.service "$service_layout/"
ldd "$service_layout/mustela-service" > "$tools/service-libraries"
if grep -q 'libQt' "$tools/service-libraries"; then
    echo 'The headless service unexpectedly links Qt.' >&2
    exit 1
fi
copy_dependencies "$tools/service-libraries" "$service_layout/lib"
test "$("$service_layout/mustela-service" --version)" = "$version"

mkdir -p dist
image=MustelaVPN-v$version-x86_64.AppImage
service=MustelaService-v$version-x86_64.tar.gz
tar -C "$service_layout" -czf "dist/$service" mustela-service install-service mustela.service lib
install -m 0644 "dist/$service" "$share/service.tar.gz"
# Embed zsync update information so AppImageUpdate and similar tools can fetch only changed blocks
# from the latest GitHub release. appimagetool writes the .zsync file when zsyncmake is available.
repository=$(cat build/release-repository.txt)
update="gh-releases-zsync|${repository%%/*}|${repository#*/}|latest|MustelaVPN-*-x86_64.AppImage.zsync"
rm -f -- "$image.zsync" "dist/$image.zsync"
export APPIMAGE_EXTRACT_AND_RUN=1 ARCH=x86_64 XDG_DATA_HOME="$tools/smoke-data"
"$tools/appimagetool-x86_64.AppImage" --runtime-file "$tools/runtime-x86_64" \
    --updateinformation "$update" "$appdir" "dist/$image"
# zsyncmake writes the .zsync file to the current directory.
if [ -f "$image.zsync" ]; then mv -f -- "$image.zsync" "dist/$image.zsync"; fi
if [ -n "${CI-}" ] && [ ! -s "dist/$image.zsync" ]; then
    echo 'Error: appimagetool did not create the zsync file. Install zsyncmake.' >&2
    exit 1
fi
(cd dist && sha256sum "$image" > "$image.sha256" && sha256sum "$service" > "$service.sha256")
QT_QPA_PLATFORM=offscreen "dist/$image" --smoke-test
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
QT_QPA_PLATFORM=offscreen "$fixture/mustela" --smoke-test
