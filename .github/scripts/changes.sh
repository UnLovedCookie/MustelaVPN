#!/usr/bin/env bash
# Sets one output per test area: true when files it covers changed since the
# previous push (or the pull request base). Any doubt runs everything: manual
# runs, new branches, an unreachable base, or a change to the workflow itself.
set -u
all=false
if [ "$GITHUB_EVENT_NAME" = workflow_dispatch ] || [ -z "${BASE:-}" ] ||
   [ "$BASE" = 0000000000000000000000000000000000000000 ] ||
   ! git fetch -q --depth=1 origin "$BASE" ||
   ! files=$(git diff --name-only FETCH_HEAD HEAD); then
  all=true; files=
fi
printf '%s\n' "$files" | grep -q '^\.github/' && all=true
[ -n "$files" ] && printf 'Changed files:\n%s\n' "$files"
area() { # name, path regex
  local hit=$all
  printf '%s\n' "$files" | grep -qE "$2" && hit=true
  echo "$1=$hit" | tee -a "$GITHUB_OUTPUT"
}
area rust      '^(core/|Cargo\.)'
area ui        '^(ui/|core/|Cargo\.|CMakeLists\.txt|packaging/cmake/Desktop)'
area engines   '^(packaging/engines\.rs|core/src/json\.rs|CMakeLists\.txt|packaging/cmake/)'
area tunnel    '^(core/|ui/openvpn3|ui/service_main|packaging/cmake/|tests/|CMakeLists\.txt|Cargo\.)'
area install   '^(packaging/|CMakeLists\.txt|install\.sh|uninstall\.sh)'
