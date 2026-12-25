#!/usr/bin/env bash
# Installs the x86_64 APK on a running emulator, connects to the selected provider through
# the app's own UI and checks that the VPN comes up and nothing crashed.
# Usage: android-emulator-test.sh APK OUTPUT_DIR
set -euo pipefail
apk=$1 out=$2
package=net.mustela.vpn
mkdir -p "$out"
adb logcat -c
adb logcat -v time > "$out/logcat.txt" 2>&1 &
logcat=$!
trap 'kill $logcat 2>/dev/null || true' EXIT

shot() { adb exec-out screencap -p > "$out/$1.png" || true; }
screen_text() {
  # A theme change can restart UiAutomation. Never read a previous dump.
  adb shell 'rm -f /sdcard/ui.xml && uiautomator dump /sdcard/ui.xml >/dev/null && cat /sdcard/ui.xml' 2>/dev/null
}
fail() { echo "::error::$1"; shot failure; screen_text > "$out/ui.xml" || true; exit 1; }
# Only the app's own crashes count: a Java crash names the process on the
# line after "FATAL EXCEPTION", a native one names it on its own line. Tools
# such as uiautomator can crash on their own when the theme changes.
crashed() {
  grep -E -A1 "FATAL EXCEPTION|Fatal signal|UnsatisfiedLinkError" "$out/logcat.txt" \
    | grep -E "Process: $package|\($package\)|UnsatisfiedLinkError" || true
}

adb install -r "$apk"
# Grant what the first run would ask for: notifications, and the VPN
# consent that Android otherwise shows as a dialog.
adb shell pm grant "$package" android.permission.POST_NOTIFICATIONS
adb shell appops set "$package" ACTIVATE_VPN allow
adb shell am start -W -n "$package/.MainActivity"
sleep 5
[ -z "$(crashed)" ] || { crashed; fail "The app crashed on launch."; }
adb shell pidof "$package" >/dev/null || fail "The app is not running after launch."
shot launched

# Finds an element by its text or content description; prints its centre.
center() {
  local bounds attempt
  for attempt in 1 2 3; do
    bounds=$(screen_text | grep -o "\(text\|content-desc\)=\"\($1\)\"[^>]*bounds=\"\[[0-9]*,[0-9]*\]\[[0-9]*,[0-9]*\]\"" \
    | grep -o '\[[0-9]*,[0-9]*\]\[[0-9]*,[0-9]*\]' | sed -n '1p') || bounds=
    [ -z "$bounds" ] || break
    sleep 1
  done
  [ -n "$bounds" ] || return 1
  read -r x1 y1 x2 y2 < <(tr '[],' '   ' <<<"$bounds")
  echo "$(( (x1 + x2) / 2 )) $(( (y1 + y2) / 2 ))"
}
# Taps one of the four tabs of the navigation pill, by its spoken name.
tab() {
  local names=(Home VPN DNS Settings) point
  point=$(center "${names[$1]}, tab $(( $1 + 1 )) of 4") || fail "No ${names[$1]} tab on screen."
  adb shell input tap $point
  sleep 1
}
# Screenshots of every page, for reviewing the interface.
pages() {
  for page in 1 2 3 0; do tab $page; shot "$1-page-$page"; done
}
pages light-disconnected
# The Region screen slides in over the app and Back returns, and a swipe turns the page.
adb shell input tap $(center "Region") || fail "No Region row on Home."
sleep 2; shot regions
adb shell input tap $(center "Back") || fail "The Region screen did not open."
sleep 1
read -r width height < <(adb shell wm size | grep -o '[0-9]*x[0-9]*' | tail -1 | tr x ' ')
adb shell input swipe $((width * 4 / 5)) $((height / 3)) $((width / 5)) $((height / 3)) 150
sleep 1; shot swiped
center "Privacy policy\|Protocol" >/dev/null || fail "Swiping did not open the VPN page."
tab 0

# Tap the power button, with the default settings (Automatic VPN and DNS).
point=$(center "Connect VPN") || fail "No power button on screen."
adb shell input tap $point

connected=
for _ in $(seq 1 60); do
  sleep 3
  [ -z "$(crashed)" ] || { crashed; fail "The app crashed while connecting."; }
  if screen_text > "$out/connected-ui.xml" && grep -q 'text="Connected"' "$out/connected-ui.xml"; then connected=1; break; fi
  # Windscribe may ask for a captcha, over the connected screen.
  if grep -q 'text="Windscribe captcha"' "$out/connected-ui.xml"; then adb shell input tap $(center "Cancel\|CANCEL") || true; fi
done
shot connect-result
grep -o 'text="[^"]*"' "$out/connected-ui.xml" | grep -v 'text=""' || true
grep -E "OVPN|Mustela|mustela" "$out/logcat.txt" | tail -40 || true
[ -n "$connected" ] || fail "The app did not connect within 3 minutes."
# Saved whole: a pipe into head would end dumpsys early, and pipefail
# would count that as a failure.
adb shell dumpsys connectivity > "$out/connectivity.txt"
grep -E "ni\{VPN|Transports: VPN" "$out/connectivity.txt" | cut -c1-400 || true
grep -qE "ni\{VPN|Transports: VPN" "$out/connectivity.txt" || fail "Android shows no VPN network."
echo "Connected to the selected provider through the app."
pages light-connected
# The dark palette, as the desktop follows the system theme.
adb shell cmd uimode night yes
sleep 3
[ -z "$(crashed)" ] || { crashed; fail "The app crashed when the theme changed."; }
pages dark-connected
adb shell cmd uimode night no
sleep 3

# The kill switch is Android's own: the row says that it is off and opens Android's VPN settings.
# With it on there, the VPN stays up and the row says so.
tap() {
  local point
  point=$(center "$1") || fail "No \"$1\" on screen."
  adb shell input tap $point
  sleep 2
}
tab 3
center "Off" >/dev/null || fail "The kill switch row does not say that it is off."
tap "Kill switch"; shot kill-switch-steps
tap "Open"
tap "Settings"
tap "Always-on VPN"
tap "Block connections without VPN"
# Android asks before it blocks.
if center "Turn on\|TURN ON" >/dev/null; then tap "Turn on\|TURN ON"; fi
shot android-kill-switch
# Android's settings opened inside the app's task: start that over.
adb shell am start -W -f 0x10008000 -n "$package/.MainActivity"
sleep 2; tab 3
blocked=
for _ in $(seq 1 60); do
  sleep 3
  [ -z "$(crashed)" ] || { crashed; fail "The app crashed after turning on Android's kill switch."; }
  if center "On" >/dev/null; then blocked=1; break; fi
done
shot kill-switch-result
[ -n "$blocked" ] || fail "The kill switch row did not say that Android's kill switch is on within 3 minutes."
if grep -q "tunnel's network is not ready" "$out/logcat.txt"; then fail "Encrypted DNS could not use the tunnel."; fi
adb shell dumpsys connectivity > "$out/reconnected-network.txt"
grep -qE "ni\{VPN|Transports: VPN" "$out/reconnected-network.txt" || fail "Android lost the VPN network."
echo "Connected with Android's kill switch on."
