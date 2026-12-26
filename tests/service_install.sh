#!/bin/bash
# Installs, updates, rolls back and removes the real service, as the desktop user of a
# disposable computer with systemd and sudo. CI runs it for every pull request.
#   service_install.sh PACKAGE TEST_APP   (TEST_APP is the app built with the test-requests feature)
set -euo pipefail
package=$(realpath "$1") test_app=$(realpath "$2")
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
mkdir "$work/new"
tar -xzf "$package" -C "$work/new"

# Updates as the running service does, with a package that it downloaded.
self_update() {
    local before cached=/run/mustela-updates/MustelaVPN-v99.0.0-linux-x64.tar.gz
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
    cmp $installed/mustela "$work/new/mustela"
    [[ -g $installed/mustela ]]
    [[ $(sudo cat $marker) == kept && $(cat $installed/owner) == "$(id -u)" ]]
}
removed() {
    [[ ! -e $installed && ! -L /etc/systemd/system/mustela.service && ! -L /usr/local/share/applications/mustela.desktop && -z $(find /run -maxdepth 1 -name 'mustela-*' ! -name '*install.lock') ]]
    if systemctl is-active --quiet mustela || table || getent group mustela-vpn; then return 1; fi
    getent hosts github.com >/dev/null
}
kill_switch_on() {
    echo 1 | sudo tee $installed/state/block-offline >/dev/null
    sudo systemctl restart mustela
    for _ in {1..20}; do if table; then return; fi; sleep 0.2; done
    return 1
}

step 'Installing'
cp -r "$work/new" "$work/test"
cp "$test_app" "$work/test/mustela"
sudo "$work/test/mustela-service" --install-service "$(id -u)" keep
echo kept | sudo tee $marker >/dev/null
[[ $(stat -c '%a %U %G' $installed/mustela) == '2755 root mustela-vpn' && $(getent group mustela-vpn) == *: ]]
grep -qx "Exec=$installed/mustela" /usr/local/share/applications/mustela.desktop

step 'Only the installed app may use the service'
answered() { "$@" --request windscribe_waiting | tee -a "$work/answers" | grep -q '"ok":true'; }
cp $installed/mustela "$work/copy"
answered $installed/mustela
# The kernel gives the group to the installed file, but not to a copy of it, in a process
# that may not gain rights, or under a debugger.
if answered "$work/copy"; then exit 1; fi
if answered setpriv --no-new-privs $installed/mustela; then exit 1; fi
if command -v strace >/dev/null && answered strace -f -qq -o /dev/null $installed/mustela; then exit 1; fi
# Neither its environment nor its memory lets another program in.
printf 'int x;' | cc -shared -x c -o "$work/other.so" -
LD_DEBUG=files LD_PRELOAD=$work/other.so $installed/mustela --request windscribe_waiting 2>&1 | tee "$work/preload" | grep -q '"ok":true'
if grep -q other.so "$work/preload"; then exit 1; fi
# Another program of this user, straight to the socket.
[[ -z $(curl -s --max-time 5 --http0.9 --unix-socket /run/mustela-firewall.sock http://service/) ]]
sudo journalctl -b -u mustela --no-pager | grep -q "refused a request from user $(id -u), group $(id -g),"

step 'Updating this build to itself'
self_update
sudo test ! -e $installed/state/update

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

step 'Uninstalling with the kill switch on'
kill_switch_on
sh "$work/new/uninstall.sh"
removed

step 'Uninstalling a service that cannot run'
sudo "$work/new/mustela-service" --install-service "$(id -u)" keep
kill_switch_on
printf 'damaged' > "$work/damaged"
sudo install -m 0755 "$work/damaged" $installed/mustela-service
sh "$repository/packaging/uninstall.sh"
removed
echo 'All passed'
