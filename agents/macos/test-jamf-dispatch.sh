#!/bin/zsh --no-rcs
# Checks how ordinode-agent.sh reads its install arguments: the command line,
# a Jamf Pro policy (mount point, computer, user, then parameters 4..6) and
# $ORDINODE_SERVER / $ORDINODE_TOKEN. Runs anywhere zsh runs (Linux or a
# Mac): it installs under a temporary ORDINODE_ROOT, never as root, and the
# server address is unreachable, so the first check-in fails harmlessly.
#
#   zsh agents/macos/test-jamf-dispatch.sh
emulate -L zsh
here="${0:A:h}"
agent="$here/ordinode-agent.sh"
server="https://127.0.0.1:9"
token="tok_TEST0123456789abcdefSECRET"
fails=0

# check <name> <expected server> <expected token> -- <env...> -- <args...>
check() {
  local name="$1" want_server="$2" want_token="$3"; shift 4
  local -a envs; while [[ "$1" != -- ]]; do envs+=("$1"); shift; done; shift
  local root; root="$(mktemp -d)"
  env -i PATH="$PATH" HOME="$root" ORDINODE_ROOT="$root" "${envs[@]}" zsh --no-rcs "$agent" "$@" >"$root/out" 2>&1 </dev/null
  local dir="$root/Library/Application Support/Ordinode"
  local got_server got_token
  got_server="$(sed -n 's/^server=//p' "$dir/agent.conf" 2>/dev/null)"
  got_token="$(cat "$dir/enrollment-token" 2>/dev/null)"
  if [[ "$got_server" != "$want_server" || "$got_token" != "$want_token" ]]; then
    print -r -- "FAIL $name: server=[$got_server] token=[$got_token]"; sed 's/^/    /' "$root/out"; fails=$((fails + 1))
  elif grep -rqs -- "$token" "$root/Library/Logs" "$root/out"; then
    print -r -- "FAIL $name: the token appears in the log or the output"; fails=$((fails + 1))
  else
    print -r -- "ok   $name"
  fi
  rm -rf "$root"
}

check "command line"            "$server" "$token" -- -- install --server "$server" --token "$token"
check "environment"             "$server" "$token" -- ORDINODE_SERVER="$server" ORDINODE_TOKEN="$token" -- install
check "Jamf parameters 4 and 5" "$server" "$token" -- -- / ACME-MB-0142 alex.rivera "$server" "$token"
check "Jamf, token from env"    "$server" "$token" -- ORDINODE_TOKEN="$token" -- / ACME-MB-0142 alex.rivera "$server"
check "Jamf, whole command in parameter 4" "$server" "$token" -- -- / ACME-MB-0142 alex.rivera "install --server $server --token $token"

# Without a server, a Jamf call must stop with an error, not print usage.
root="$(mktemp -d)"
env -i PATH="$PATH" HOME="$root" ORDINODE_ROOT="$root" zsh --no-rcs "$agent" / ACME-MB-0142 alex.rivera "" "$token" >"$root/out" 2>&1 </dev/null
rc=$?
if (( rc == 0 )) || grep -q '^usage:' "$root/out" || ! grep -q 'https:// URL' "$root/out"; then
  print -r -- "FAIL Jamf without a server: rc=$rc"; sed 's/^/    /' "$root/out"; fails=$((fails + 1))
elif grep -rqs -- "$token" "$root"; then
  print -r -- "FAIL Jamf without a server: the token was written somewhere"; fails=$((fails + 1))
else
  print -r -- "ok   Jamf without a server"
fi
rm -rf "$root"

# Plain usage still answers 2.
zsh --no-rcs "$agent" >/dev/null 2>&1; rc=$?
if (( rc == 2 )); then print -r -- "ok   usage"; else print -r -- "FAIL usage: rc=$rc"; fails=$((fails + 1)); fi

(( fails == 0 )) && print -r -- "all passed" || { print -r -- "$fails failed"; exit 1; }
