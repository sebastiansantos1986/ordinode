#!/bin/zsh --no-rcs
# Checks how ordinode-agent.sh reads its install arguments: the command line,
# a Jamf Pro policy (mount point, computer, user, then parameters 4..6) and
# $ORDINODE_SERVER / $ORDINODE_TOKEN, and that a Jamf policy running again
# on an enrolled Mac keeps its identity instead of enrolling again. Runs anywhere zsh runs (Linux or a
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

# An expired certificate (2019-2020, test only) for the "expired" state.
EXPIRED_PEM='-----BEGIN CERTIFICATE-----
MIIBGTCBwaADAgECAgEBMAoGCCqGSM49BAMCMBcxFTATBgNVBAMMDGV4cGlyZWQt
dGVzdDAeFw0xOTAxMDEwMDAwMDBaFw0yMDAxMDEwMDAwMDBaMBcxFTATBgNVBAMM
DGV4cGlyZWQtdGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABArAFFywPIpp
eou8hM3OJNQsfUZczvFkwSXvmNzq9AbysWuP4vuImAducmejGs5r0Jv6RNq9ez23
lJDRMho45/4wCgYIKoZIzj0EAwIDRwAwRAIgQ1WcccvcYnXDfRcL1iwlxdmWdlS5
0k7r4XMCLjhmNNACIC+0GRfD+hdMBbQiPf4ZDIIb+rUiMGxSMAUeAP1uczW+
-----END CERTIFICATE-----'

# check <name> <state> <expected server> <expected token> <p12 kept: yes|no> -- <env...> -- <args...>
# state: new (nothing installed), enrolled (identity for $server, valid
# certificate), expired (identity for $server, expired certificate),
# nocert (identity for $server, no certificate file), other (identity for
# another server). Expected token "" = no token written.
check() {
  local name="$1" state="$2" want_server="$3" want_token="$4" want_p12="$5"; shift 6
  local -a envs; while [[ "$1" != -- ]]; do envs+=("$1"); shift; done; shift
  local root; root="$(mktemp -d)"
  local dir="$root/Library/Application Support/Ordinode"
  if [[ "$state" != new ]]; then
    mkdir -p "$dir"
    print -r -- "fake identity" > "$dir/agent.p12"
    print -r -- "server=$([[ $state == other ]] && print https://old.example || print $server)" > "$dir/agent.conf"
    case "$state" in
      enrolled) openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$root/k.pem" -out "$dir/agent.crt" -subj /CN=test -days 3650 >/dev/null 2>&1 ;;
      expired) print -r -- "$EXPIRED_PEM" > "$dir/agent.crt" ;;
    esac
  fi
  env -i PATH="$PATH" HOME="$root" ORDINODE_ROOT="$root" "${envs[@]}" zsh --no-rcs "$agent" "$@" >"$root/out" 2>&1 </dev/null
  local got_server got_token got_p12=no
  got_server="$(sed -n 's/^server=//p' "$dir/agent.conf" 2>/dev/null)"
  got_token="$(cat "$dir/enrollment-token" 2>/dev/null)"
  [[ -f "$dir/agent.p12" ]] && got_p12=yes
  if [[ "$got_server" != "$want_server" || "$got_token" != "$want_token" || "$got_p12" != "$want_p12" ]]; then
    print -r -- "FAIL $name: server=[$got_server] token=[$got_token] identity kept=$got_p12"; sed 's/^/    /' "$root/out"; fails=$((fails + 1))
  elif grep -rqs -- "$token" "$root/Library/Logs" "$root/out"; then
    print -r -- "FAIL $name: the token appears in the log or the output"; fails=$((fails + 1))
  elif [[ "$state" == enrolled && -z "$want_token" && "$1" == /* ]] && ! grep -qs "already enrolled" "$root/Library/Logs/Ordinode/agent.log"; then
    print -r -- "FAIL $name: no \"already enrolled\" in the log"; fails=$((fails + 1))
  else
    print -r -- "ok   $name"
  fi
  rm -rf "$root"
}

check "command line"            new "$server" "$token" no -- -- install --server "$server" --token "$token"
check "environment"             new "$server" "$token" no -- ORDINODE_SERVER="$server" ORDINODE_TOKEN="$token" -- install
check "Jamf parameters 4 and 5" new "$server" "$token" no -- -- / ACME-MB-0142 alex.rivera "$server" "$token"
check "Jamf, token from env"    new "$server" "$token" no -- ORDINODE_TOKEN="$token" -- / ACME-MB-0142 alex.rivera "$server"
check "Jamf, whole command in parameter 4" new "$server" "$token" no -- -- / ACME-MB-0142 alex.rivera "install --server $server --token $token"
check "Jamf, quoted whole command" new "$server" "$token" no -- -- / ACME-MB-0142 alex.rivera "install --server '$server' --token \"$token\""
# Policies that run again: an enrolled Mac keeps its identity, the token is not used.
check "Jamf again, enrolled"    enrolled "$server" "" yes -- -- / ACME-MB-0142 alex.rivera "$server" "$token"
check "Jamf again, no cert file" nocert "$server" "" yes -- -- / ACME-MB-0142 alex.rivera "$server" "$token"
check "Jamf, expired certificate" expired "$server" "$token" no -- -- / ACME-MB-0142 alex.rivera "$server" "$token"
check "Jamf, another server"    other "$server" "$token" no -- -- / ACME-MB-0142 alex.rivera "$server" "$token"
# The command line is unchanged: an explicit token enrolls again.
check "command line again, enrolled" enrolled "$server" "$token" no -- -- install --server "$server" --token "$token"
check "command line upgrade, no token" enrolled "$server" "" yes -- -- install --server "$server"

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
