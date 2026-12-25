#!/bin/bash
# Installs, updates, rolls back and removes the real service, as the desktop user of a
# disposable computer with systemd and sudo. CI runs it for every pull request.
#   service_install.sh PACKAGE OLD_PACKAGE   (OLD_PACKAGE is 1.18.1, which has a shell installer)
set -euo pipefail
package=$(realpath "$1") old=$(realpath "$2")
repository=$(realpath "$(dirname "$0")/..")
installed=/usr/local/mustela
marker=$installed/state/install-test
work=$(mktemp -d)
step='starting'
finish() {
    status=$?
    rm -rf -- "$work"
    [[ $status == 0 ]] || { echo "Failed at: $step"; sudo journalctl -b -u mustela -u mustela-service-update --no-pager | tail -60; }
}
trap finish EXIT
step() { step=$1; echo "==> $1"; }
process() { systemctl show -P MainPID mustela.service; }
table() { sudo nft list table inet mustela_killswitch >/dev/null 2>&1; }
mkdir "$work/new" "$work/old"
tar -xzf "$package" -C "$work/new"
tar -xzf "$old" -C "$work/old"

# Updates as the running service does, with a package that it downloaded.
self_update() {
    local before cached=/run/mustela-updates/MustelaService-v99.0.0-x86_64.tar.gz
    before=$(process)
    sudo install -D -m 0600 "$package" "$cached"
    sudo $installed/mustela-service --apply-service-update "$cached"
    for _ in {1..120}; do
        sleep 0.5
        if ! systemctl is-active --quiet mustela-service-update && systemctl is-active --quiet mustela &&
            [[ $(process) != "$before" ]]; then break; fi
    done
    [[ $(process) != "$before" ]]
    cmp $installed/mustela-service "$work/new/mustela-service"
    [[ $(sudo cat $marker) == kept && $(cat $installed/owner) == "$(id -u)" ]]
}
removed() {
    [[ ! -e $installed && ! -L /etc/systemd/system/mustela.service && -z $(compgen -G '/run/mustela-*' | grep -v install.lock) ]]
    if systemctl is-active --quiet mustela || table; then return 1; fi
    getent hosts github.com >/dev/null
}
kill_switch_on() {
    echo 1 | sudo tee $installed/state/block-offline >/dev/null
    sudo systemctl restart mustela
    for _ in {1..20}; do if table; then return; fi; sleep 0.2; done
    return 1
}

step 'Installing the old release'
sudo "$work/old/install-service" "$old" "$work/old/mustela.service" "$(id -u)" disconnect
echo kept | sudo tee $marker >/dev/null
step 'Updating it to this build'
self_update
step 'Updating this build to itself'
self_update
sudo test ! -e $installed/install-service -a ! -e $installed/state/update

step 'Rolling back when the new version does not start'
sudo mkdir /etc/systemd/system/mustela.service.d
# The installer keeps the previous version in this folder until the new one runs.
printf '[Service]\nExecStartPre=/bin/sh -c "! ls -d /usr/local/.mustela-install.*/previous"\n' |
    sudo tee /etc/systemd/system/mustela.service.d/test.conf >/dev/null
if sudo "$work/new/mustela-service" --install-service "$(id -u)" disconnect 2>"$work/log"; then exit 1; fi
cat "$work/log"
grep -q 'The previous installation was restored' "$work/log"
[[ $(sudo cat $marker) == kept ]] && systemctl is-active mustela
sudo rm -r /etc/systemd/system/mustela.service.d

step 'Uninstalling with the kill switch on, as the AppImage does'
kill_switch_on
mkdir "$work/packaging"
cp "$repository/packaging/uninstall.sh" "$work/packaging/"
gzip -dc "$package" > "$work/service.tar"
sh "$work/packaging/uninstall.sh"
removed

step 'Uninstalling a service that cannot run'
sudo "$work/new/mustela-service" --install-service "$(id -u)" keep
kill_switch_on
printf 'damaged' > "$work/damaged"
sudo install -m 0755 "$work/damaged" $installed/mustela-service
sh "$repository/packaging/uninstall.sh"
removed
echo 'All passed'
