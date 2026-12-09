#!/bin/zsh --no-rcs
# Checks the macOS agent's app patching (ordinode-agent.sh, "app patching")
# anywhere zsh runs: the script is sourced for its functions
# (ORDINODE_LIB_ONLY), under a temporary ORDINODE_ROOT, with fake pkgutil,
# spctl, codesign, installer, PlistBuddy and osascript, a fake server (api)
# and a fake download. Nothing is installed and nothing leaves this machine.
#
#   zsh agents/macos/test-patch.sh
emulate -L zsh
here="${0:A:h}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fails=0
check() { if eval "$2"; then :; else print -r -- "FAIL: $1"; (( fails++ )); fi }

export ORDINODE_ROOT="$tmp/root" ORDINODE_LIB_ONLY=1
mkdir -p "$ORDINODE_ROOT/Library/Application Support/Ordinode" "$ORDINODE_ROOT/Library/Logs/Ordinode" "$ORDINODE_ROOT/Applications" "$tmp/bin"
# Fake tools. PlistBuddy reads "Key=Value" lines.
cat > "$tmp/bin/PlistBuddy" <<'EOF'
#!/bin/sh
key="${2#Print :}"; sed -n "s/^$key=//p" "$3"
EOF
cat > "$tmp/bin/pkgutil" <<'EOF'
#!/bin/sh
cat "$2.sig"
EOF
cat > "$tmp/bin/spctl" <<'EOF'
#!/bin/sh
exit "${FAKE_SPCTL:-0}"
EOF
cat > "$tmp/bin/installer" <<'EOF'
#!/bin/sh
# "Installs" the pkg: its payload file names the new version.
echo "installer $*" >> "$FAKE_CALLS"
printf 'CFBundleIdentifier=com.google.Chrome\nCFBundleShortVersionString=%s\n' "$(cat "$2.version")" > "$ORDINODE_ROOT/Applications/Google Chrome.app/Contents/Info.plist"
EOF
cat > "$tmp/bin/osascript" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod +x "$tmp/bin"/*
export ORDINODE_PLISTBUDDY="$tmp/bin/PlistBuddy" ORDINODE_PKGUTIL="$tmp/bin/pkgutil" ORDINODE_SPCTL="$tmp/bin/spctl" \
  ORDINODE_INSTALLER="$tmp/bin/installer" ORDINODE_OSASCRIPT="$tmp/bin/osascript" FAKE_CALLS="$tmp/calls"
: > "$FAKE_CALLS"
source "$here/ordinode-agent.sh"

# --- pure helpers ---
check "ver_cmp numeric" '[[ "$(ver_cmp 131.0.6778.140 131.0.6778.85)" == 1 ]]'
check "ver_cmp equal" '[[ "$(ver_cmp 6.3.1 6.3.1.0)" == 0 ]]'
check "ver_cmp older" '[[ "$(ver_cmp 4.41.97 4.41.105)" == -1 ]]'
check "host allowed" 'patch_host_ok https://dl.google.com/x.pkg'
check "host case" 'patch_host_ok https://DL.google.com/x.pkg'
check "http refused" '! patch_host_ok http://dl.google.com/x.pkg'
check "port refused" '! patch_host_ok https://dl.google.com:8443/x.pkg'
check "userinfo refused" '! patch_host_ok https://a@dl.google.com/x.pkg'
check "suffix refused" '! patch_host_ok https://dl.google.com.evil.example/x.pkg'
check "unknown refused" '! patch_host_ok https://evil.example/x.pkg'
PATCH_ERR=""; patch_download "https://evil.example/x.pkg" 100 "$tmp/x" 2>/dev/null
check "download refuses unknown host" '[[ "$PATCH_ERR" == host_not_allowed && ! -e "$tmp/x" ]]'

# --- fake server and download ---
# api runs in a command substitution (a subshell): reports go to a file
# (a global name the agent's functions do not use for locals).
api() { # api <method> <path> <body> <out> [mtls]
  [[ "$1" == POST ]] && print -r -- "$2 $(cat "$3")" >> "$TEST_REPORTS"
  print -rn -- "${FAKE_HTTP:-200}"
}
patch_download() { cp "$tmp/fixture.$2" "$3" 2>/dev/null || cp "$tmp/fixture" "$3"; }
mkdir -p "$DIR"; touch "$DIR/agent.p12"
TEST_REPORTS="$tmp/reports"; typeset -a REPORTS

app="$ORDINODE_ROOT/Applications/Google Chrome.app"
reset_app() {
  rm -rf "$app"; mkdir -p "$app/Contents"
  printf 'CFBundleIdentifier=com.google.Chrome\nCFBundleShortVersionString=%s\n' "$1" > "$app/Contents/Info.plist"
}
GOOD_SIG='Package "GoogleChrome.pkg":
   Status: signed by a developer certificate issued by Apple for distribution
   Certificate Chain:
    1. Developer ID Installer: Google LLC (EQHXZ8M8AV)
       Expires: 2027-02-01
    2. Developer ID Certification Authority'
fixture() { # fixture <signature text> <version it installs>
  print -r -- "pkg bytes" > "$tmp/fixture"
  print -r -- "$1" > "$tmp/fixture.sig"; print -r -- "$2" > "$tmp/fixture.version"
}
job() { # job <overrides...>: the 17 fields of a Chrome job
  local -a f=(job-1 "Google Chrome" now 131.0.6778.140 "https://dl.google.com/dl/chrome/mac/universal/stable/gcem/GoogleChrome.pkg" ""
    1073741824 pkg EQHXZ8M8AV com.google.Chrome "/Applications/Google Chrome.app" never 0 "Update Google Chrome" "body" "Google Chrome" google-chrome-mac)
  local kv; for kv in "$@"; do f[${kv%%=*}]="${kv#*=}"; done
  print -rl -- "${f[@]}"
}
run_job() {
  local -a f; f=("${(@f)$(job "$@")}")
  : > "$TEST_REPORTS"; PATCH_ERR="" PATCH_MSG=""
  # The pkg's .sig / .version companions travel with the download.
  patch_download() { cp "$tmp/fixture" "$3"; cp "$tmp/fixture.sig" "$3.sig"; cp "$tmp/fixture.version" "$3.version"; }
  patch_job "${f[@]}"
  local rc=$?
  REPORTS=("${(@f)$(cat "$TEST_REPORTS")}"); [[ -s "$TEST_REPORTS" ]] || REPORTS=()
  return $rc
}

# 1. Happy path: older Chrome, valid signature, installs, reports the new version.
reset_app 130.0.6723.117; fixture "$GOOD_SIG" 131.0.6778.140
run_job; rc=$?
check "happy path returns 0 (rc=$rc $PATCH_ERR $PATCH_MSG)" '(( rc == 0 ))'
check "installer ran" 'grep -q "installer -pkg .*download.pkg -target /" "$FAKE_CALLS"'
check "reported succeeded with the new version" '[[ "${REPORTS[-1]}" == *"\"status\":\"succeeded\""*"\"installed_version\":\"131.0.6778.140\""* ]]'
check "progress reported" '[[ "${REPORTS[1]}" == *"\"phase\":\"checking\""* ]]'
check "work folder removed" '[[ ! -e "$DIR/patches/job-1" ]]'

# 2. Wrong Team ID: nothing installed.
: > "$FAKE_CALLS"; reset_app 130.0.6723.117; fixture "${GOOD_SIG/EQHXZ8M8AV/ABCDE12345}" 131.0.6778.140
run_job; rc=$?
check "wrong team id fails" '(( rc == 1 )) && [[ "$PATCH_ERR" == signer_mismatch ]]'
check "wrong team id installs nothing" '! grep -q installer "$FAKE_CALLS"'

# 3. Unsigned / not Developer ID.
: > "$FAKE_CALLS"; reset_app 130.0.6723.117; fixture 'Package "x.pkg":
   Status: no signature' 131.0.6778.140
run_job; rc=$?
check "unsigned fails" '(( rc == 1 )) && [[ "$PATCH_ERR" == signature_invalid ]] && ! grep -q installer "$FAKE_CALLS"'

# 4. Gatekeeper rejects.
: > "$FAKE_CALLS"; reset_app 130.0.6723.117; fixture "$GOOD_SIG" 131.0.6778.140
FAKE_SPCTL=3 run_job; rc=$?
check "gatekeeper rejection fails" '(( rc == 1 )) && [[ "$PATCH_ERR" == signature_invalid ]] && ! grep -q installer "$FAKE_CALLS"'

# 5. SHA-256 mismatch.
: > "$FAKE_CALLS"; reset_app 130.0.6723.117
run_job 6=0000000000000000000000000000000000000000000000000000000000000000; rc=$?
check "hash mismatch fails" '(( rc == 1 )) && [[ "$PATCH_ERR" == hash_mismatch ]] && ! grep -q installer "$FAKE_CALLS"'

# 6. Already current / not installed / another app at the path.
reset_app 131.0.6778.140; run_job; rc=$?
check "already current reports success without downloading" '(( rc == 2 )) && [[ "${REPORTS[-1]}" == *"already up to date"* ]]'
rm -rf "$app"; run_job; rc=$?
check "not installed" '(( rc == 1 )) && [[ "$PATCH_ERR" == not_installed ]]'
reset_app 130.0; sed -i.bak 's/com.google.Chrome/com.evil.Chrome/' "$app/Contents/Info.plist"; run_job; rc=$?
check "another bundle id at the path" '(( rc == 1 )) && [[ "$PATCH_ERR" == not_installed ]]'

# 7. Hostile jobs are refused before anything happens.
reset_app 130.0.6723.117
for bad in "17=evil-app" "17=" "17=google-chrome-win" "5=https://evil.example/x.pkg" "5=http://dl.google.com/dl/chrome/mac/universal/stable/gcem/GoogleChrome.pkg" \
           "5=https://dl.google.com/dl/earth/client/advanced/current/GoogleEarthProMac-Intel.dmg" "5=https://zoom.us/client/latest/ZoomInstallerIT.pkg" \
           "5=https://dl.google.com/dl/chrome/mac/universal/stable/gcem/GoogleChrome.pkg?x" "4=1;rm" "6=xyz" "7=99999999999" "7=2147483648"; do
  : > "$FAKE_CALLS"; run_job "$bad"; rc=$?
  check "refuses $bad" '(( rc == 1 )) && [[ "$PATCH_ERR" == bad_job ]] && (( ${#REPORTS} == 0 )) && ! grep -q installer "$FAKE_CALLS"'
done

# 7b. Hostile installer / signer / app fields from the server are replaced by
# the agent's own rules (Shield): the job still installs Chrome's pkg, checked
# against Google's Team ID, at the Chrome path.
: > "$FAKE_CALLS"; reset_app 130.0.6723.117; fixture "$GOOD_SIG" 131.0.6778.140
run_job "8=sh" "9=ABCDE12345" "10=com.evil.app" "11=/Applications/Utilities/Terminal.app" "12=prompt" "16=Finder"; rc=$?
check "hostile fields are overridden by the rules (rc=$rc $PATCH_ERR $PATCH_MSG)" '(( rc == 0 )) && grep -q "installer -pkg .*download.pkg -target /" "$FAKE_CALLS"'
: > "$FAKE_CALLS"; reset_app 130.0.6723.117; fixture "${GOOD_SIG/EQHXZ8M8AV/ABCDE12345}" 131.0.6778.140
run_job "9=ABCDE12345"; rc=$?
check "the server cannot choose the Team ID" '(( rc == 1 )) && [[ "$PATCH_ERR" == signer_mismatch ]] && ! grep -q installer "$FAKE_CALLS"'

# 7c. URL patterns: versioned URLs must carry the target version.
patch_rule mozilla-firefox-mac
check "firefox URL of the target version" 'patch_url_ok "https://download-installer.cdn.mozilla.net/pub/firefox/releases/133.0.3/mac/en-US/Firefox%20133.0.3.pkg" 133.0.3'
check "older firefox build refused" '! patch_url_ok "https://download-installer.cdn.mozilla.net/pub/firefox/releases/115.0/mac/en-US/Firefox%20115.0.pkg" 133.0.3'
check "dots are literal" '! patch_url_ok "https://download-installer.cdn.mozilla.net/pub/firefox/releases/133x0x3/mac/en-US/Firefox%20133x0x3.pkg" 133.0.3'
patch_rule vscode-mac
check "vscode URL" 'patch_url_ok "https://vscode.download.prss.microsoft.com/dbazure/download/stable/fabdb6a30b49f79a7aba0f2ad9df9b399473380f/VSCode-darwin-universal.zip" 1.96.2'
check "vscode URL of another product" '! patch_url_ok "https://vscode.download.prss.microsoft.com/dbazure/download/stable/fabdb6a30b49f79a7aba0f2ad9df9b399473380f/VSCode-darwin-arm64.zip" 1.96.2'
bad_rules=0; for l in "${PATCH_RULES[@]}"; do patch_rule "${l%%|*}" || (( bad_rules++ )); done
check "every rule parses" '(( bad_rules == 0 && ${#PATCH_RULES} == 6 ))'
PATCH_ERR=""; PATCH_JOB_HOSTS="dl.google.com"
check "redirect to another app host refused" '! patch_host_ok https://the.earth.li/x.msi "$PATCH_JOB_HOSTS"'
PATCH_JOB_HOSTS=""

# 8. The server canceled the job (409 on a progress report): stop, report nothing more.
reset_app 130.0.6723.117; fixture "$GOOD_SIG" 131.0.6778.140; : > "$FAKE_CALLS"
FAKE_HTTP=409 run_job; rc=$?
check "canceled job stops" '(( rc == 1 )) && [[ "$PATCH_ERR" == canceled ]] && ! grep -q installer "$FAKE_CALLS"'

if (( fails )); then print -r -- "$fails check(s) failed"; exit 1; fi
print -r -- "macOS patch logic OK"
