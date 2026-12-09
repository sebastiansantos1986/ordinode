#!/bin/zsh --no-rcs
# Ordinode Agent for macOS (script edition).
#
# A read-only agent built only from tools every Mac has (zsh, curl, openssl,
# PlistBuddy, launchd): nothing to compile, sign or notarize. Every hour (and
# at startup) it reports to Ordinode:
#   - computer name, serial number, model, architecture, signed-in user
#   - macOS version and build, uptime
#   - installed apps (/Applications and every user's ~/Applications)
#   - FileVault, firewall, Gatekeeper, System Integrity Protection,
#     automatic login
#   - pending macOS updates (daily, from softwareupdate's cached scan)
#   - compliance: when the console sets a baseline (CIS, NIST...), it runs
#     Ordinode's read-only check script once a day and reports failed rules
# Every 2 minutes it also checks for popups from the console (popup rules:
# "please restart", "CrowdStrike is missing", announcements) and shows them
# to the signed-in user, then reports which button they clicked.
# App patching (when the server has it on, MDM_APP_PATCHING): it updates an
# app already in /Applications to the version an admin asked for, with the
# vendor's installer, only from hosts built into this script and only after
# checking the Developer ID Team ID and Gatekeeper ("app patching" below).
# Apart from that it never installs, removes or changes settings; on the
# user's behalf it only does what the user clicks in a popup: open a link,
# or a normal restart (apps can still ask to save documents).
#
# Usage (as root):
#   ordinode-agent.sh install --server https://ordinode.example [--token <token>] [--ca-sha256 <hex>] [--interval 3600] [--poll 120] [--no-patching]
#     (without --token or $ORDINODE_TOKEN it asks for the token, hidden;
#     on a Mac already enrolled, installing again without a token upgrades
#     the agent and keeps its identity)
#   Jamf Pro policy: add this script with Parameter 4 = server URL,
#     Parameter 5 = enrollment token (Parameter 6 = CA fingerprint, optional)
#   ordinode-agent.sh run          check in now and show waiting popups
#   ordinode-agent.sh tick         what launchd runs every --poll seconds:
#                                  popups, and the check-in when it is due
#   ordinode-agent.sh status
#   ordinode-agent.sh uninstall
#
# Identity: on first run it creates an ECDSA P-256 key (root-only file),
# sends a certificate request with the one-time enrollment token to
# POST /agent/v1/enroll and uses the issued client certificate for mutual
# TLS afterwards. The token is deleted once enrollment succeeds.

umask 077
LOCKED=0
SCRIPT_PATH="${0:A}"   # $0 is the function name inside functions

AGENT_VERSION="2.3.0"
ROOT="${ORDINODE_ROOT:-}"                       # tests only: install under a prefix
DIR="$ROOT/Library/Application Support/Ordinode"
LOGDIR="$ROOT/Library/Logs/Ordinode"
LOG="$LOGDIR/agent.log"
PLIST="$ROOT/Library/LaunchDaemons/com.ordinode.agent.plist"
LABEL="com.ordinode.agent"
SELF_DST="$DIR/ordinode-agent.sh"
PLISTBUDDY="${ORDINODE_PLISTBUDDY:-/usr/libexec/PlistBuddy}"
SOCKETFW="${ORDINODE_SOCKETFW:-/usr/libexec/ApplicationFirewall/socketfilterfw}"
COMPLIANCE_RESULT="${ORDINODE_COMPLIANCE_RESULT:-/Library/Preferences/org.ordinode.compliance.plist}"
API="/agent/v1"
OSASCRIPT="${ORDINODE_OSASCRIPT:-/usr/bin/osascript}"
OPEN="${ORDINODE_OPEN:-/usr/bin/open}"
POPUP_WAIT="${ORDINODE_POPUP_WAIT:-3600}"     # seconds a popup stays up
# Ordinode Notifier (SwiftUI notifications: alerts and corner toasts) when
# installed. It was called "Regina Pro": that app is used when the new one
# is not there, so existing installs keep working. ORDINODE_NOTIFIER (or the
# older ORDINODE_REGINA) names one executable instead (tests).
NOTIFIER_APP="/Applications/Utilities/Ordinode Notifier.app/Contents/MacOS/Ordinode Notifier"
NOTIFIER_LEGACY="/Applications/Utilities/Regina Pro.app/Contents/MacOS/Regina Pro"
ICONDIR="$ROOT/Library/Application Support/Ordinode Icons"   # root-owned, readable by users

log() {
  mkdir -p "$LOGDIR" 2>/dev/null
  print -r -- "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> "$LOG"
  [[ -t 1 ]] && print -r -- "$*"
  return 0
}

die() {
  log "error: $*"
  print -u2 -r -- "Ordinode Agent: $*"
  (( LOCKED )) && rm -rf "$DIR/.lock"
  exit 1
}

now_iso() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# --- small helpers -----------------------------------------------------------

json_escape() {
  # Escape a string for JSON (backslash, quote, control characters dropped).
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\t'/ }"
  s="${s//$'\r'/ }"
  s="${s//$'\n'/ }"
  print -rn -- "$s" | LC_ALL=C tr -d '\000-\037'
}

jstr() { print -rn -- "\"$(json_escape "$1")\""; }        # JSON string
jbool() { [[ -z "$1" ]] && print -rn -- null || print -rn -- "$1"; }   # true|false|"" -> null

json_field() {
  # json_field <file> <key>: first string value of "key" (flat lookups only).
  sed -n "s/.*\"$2\":\"\\([^\"]*\\)\".*/\\1/p" "$1" | head -n 1
}
json_number() { sed -n "s/.*\"$2\":\\([0-9][0-9]*\\).*/\\1/p" "$1" | head -n 1; }
json_bool() { sed -n "s/.*\"$2\":\\(true\\|false\\).*/\\1/p" "$1" | head -n 1; }

sha256_of() {
  if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
  else sha256sum "$1" | cut -d' ' -f1; fi
}

b64_encode_file() { base64 < "$1" | tr -d '\n'; }
b64_decode_to() {
  # b64_decode_to <out>: base64 on stdin -> file (macOS -D / -d, GNU -d)
  local tmp="$1.b64"
  cat > "$tmp"
  base64 -d -i "$tmp" > "$1" 2>/dev/null || base64 -D -i "$tmp" -o "$1" 2>/dev/null || base64 -d "$tmp" > "$1"
  rm -f "$tmp"
}

conf_get() { [[ -f "$DIR/agent.conf" ]] && sed -n "s/^$1=//p" "$DIR/agent.conf" | head -n 1; }
state_get() { [[ -f "$DIR/state" ]] && sed -n "s/^$1=//p" "$DIR/state" | head -n 1; }
state_set() {
  local f="$DIR/state" tmp
  tmp="$(mktemp "$DIR/.state.XXXXXX")"
  [[ -f "$f" ]] && grep -v "^$1=" "$f" > "$tmp" || true
  print -r -- "$1=$2" >> "$tmp"
  mv -f "$tmp" "$f"
}

curl_base() {
  # Common curl options: TLS 1.2+, timeouts, pinned CA when installed.
  local -a opts=(-sS --proto '=https' --tlsv1.2 --connect-timeout 20 --max-time 300)
  [[ -n "${ORDINODE_ALLOW_HTTP:-}" ]] && opts=(-sS --connect-timeout 20 --max-time 300)
  [[ -f "$DIR/server-ca.pem" ]] && opts+=(--cacert "$DIR/server-ca.pem")
  print -rl -- "${opts[@]}"
}

# api <method> <path> <body-file|-> <out-file> [mtls] -> prints HTTP status
api() {
  # (never name a variable "path": zsh ties it to $PATH)
  local method="$1" urlpath="$2" body="$3" out="$4" mtls="${5:-}" server
  server="$(conf_get server)"
  local -a opts
  opts=("${(@f)$(curl_base)}")
  opts+=(-X "$method" -o "$out" -w '%{http_code}' -H 'Accept: application/json')
  if [[ "$body" != "-" ]]; then
    opts+=(-H 'Content-Type: application/json' --data-binary "@$body")
  fi
  if [[ -n "$mtls" ]]; then
    opts+=(--cert-type P12 --cert "$DIR/agent.p12:$(cat "$DIR/agent.p12.pass")")
  fi
  curl "${opts[@]}" "$server$API$urlpath" 2>>"$LOG" || print -rn -- 000
}

# --- device facts ------------------------------------------------------------

serial_number() {
  ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk -F'"' '/IOPlatformSerialNumber/ {print $4; exit}'
}
computer_name() { scutil --get ComputerName 2>/dev/null || hostname; }
console_user() {
  local u
  u="$(stat -f %Su /dev/console 2>/dev/null)"
  [[ "$u" == "root" || "$u" == "loginwindow" ]] && u=""
  print -rn -- "$u"
}
console_uid() { id -u "$1" 2>/dev/null; }
# as_user <command...>: run in the signed-in user's GUI session.
as_user() {
  local user uid
  user="$(console_user)"
  [[ -n "$user" ]] || return 1
  if [[ -n "$ROOT" ]]; then "$@"; return; fi   # tests
  uid="$(console_uid "$user")"
  [[ -n "$uid" ]] || return 1
  /bin/launchctl asuser "$uid" /usr/bin/sudo -u "$user" "$@"
}
# kern.boottime: "{ sec = 1733300000, usec = 12345 } Thu Dec ..." (not usec)
boot_epoch() { sysctl -n kern.boottime 2>/dev/null | sed -n 's/^{ *sec = \([0-9]*\),.*/\1/p'; }

onoff() { # onoff <command output> <pattern-for-on> <pattern-for-off>
  if [[ "$1" == *$~2* ]]; then print -rn -- true
  elif [[ "$1" == *$~3* ]]; then print -rn -- false
  fi
}

security_json() {
  local fv fw gk sip al
  fv="$(onoff "$(fdesetup status 2>/dev/null)" 'FileVault is On' 'FileVault is Off')"
  fw="$(onoff "$("$SOCKETFW" --getglobalstate 2>/dev/null)" '(enabled|State = 1|State = 2)' '(disabled|State = 0)')"
  gk="$(onoff "$(spctl --status 2>/dev/null)" 'assessments enabled' 'assessments disabled')"
  sip="$(onoff "$(csrutil status 2>/dev/null)" 'status: enabled' 'status: disabled')"
  if defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser >/dev/null 2>&1; then al=true; else al=false; fi
  print -rn -- "{\"firewall\":$(jbool "$fw"),\"gatekeeper\":$(jbool "$gk"),\"sip\":$(jbool "$sip"),\"auto_login\":$al}"
}

plist_value() { "$PLISTBUDDY" -c "Print :$2" "$1" 2>/dev/null; }

apps_json() {
  local first=1 app info name ver bid
  local -a roots apps
  roots=("$ROOT/Applications" "$ROOT/Applications/Utilities")
  for home in "$ROOT"/Users/*(N/); do
    [[ "${home:t}" == "Shared" ]] && continue
    roots+=("$home/Applications")
  done
  typeset -A seen
  print -rn -- "["
  for r in "${roots[@]}"; do
    [[ -d "$r" ]] || continue
    for app in "$r"/*.app(N); do
      info="$app/Contents/Info.plist"
      [[ -f "$info" ]] || continue
      bid="$(plist_value "$info" CFBundleIdentifier)"
      [[ -z "$bid" ]] && bid="${app:t:r}"
      [[ -n "${seen[$bid]:-}" ]] && continue
      seen[$bid]=1
      name="$(plist_value "$info" CFBundleDisplayName)"
      [[ -z "$name" ]] && name="$(plist_value "$info" CFBundleName)"
      [[ -z "$name" ]] && name="${app:t:r}"
      ver="$(plist_value "$info" CFBundleShortVersionString)"
      [[ -z "$ver" ]] && ver="$(plist_value "$info" CFBundleVersion)"
      (( first )) || print -rn -- ","
      first=0
      print -rn -- "{\"name\":$(jstr "$name"),\"version\":$(jstr "$ver"),\"install_source\":\"applications\",\"bundle_identifier\":$(jstr "$bid")}"
    done
  done
  print -rn -- "]"
}

pending_updates_json() {
  # Cached results of the last automatic scan (no network scan here).
  local out first=1 label="" line title ver restart
  out="$(softwareupdate --list --no-scan 2>/dev/null)"
  print -rn -- "["
  while IFS= read -r line; do
    if [[ "$line" == *"Label: "* ]]; then
      label="${line##*Label: }"
    elif [[ "$line" == *"Title: "* && -n "$label" ]]; then
      title="${${line##*Title: }%%,*}"
      ver=""; [[ "$line" == *"Version: "* ]] && ver="${${line##*Version: }%%,*}"
      restart=false; [[ "$line" == *"Action: restart"* ]] && restart=true
      (( first )) || print -rn -- ","
      first=0
      print -rn -- "{\"name\":$(jstr "$title"),\"version\":$(jstr "$ver"),\"restart\":$restart,\"security\":$([[ "$title" == *Security* ]] && print -rn true || print -rn false)}"
      label=""
    fi
  done <<< "$out"
  print -rn -- "]"
}

# --- enrollment and certificates -----------------------------------------------

new_key_and_csr() {
  # new_key_and_csr <prefix>: <prefix>.key (EC P-256) and <prefix>.csr.der
  openssl ecparam -name prime256v1 -genkey -noout -out "$1.key" 2>>"$LOG" || return 1
  chmod 600 "$1.key"
  openssl req -new -key "$1.key" -subj "/CN=ordinode-agent" -outform DER -out "$1.csr.der" 2>>"$LOG"
}

install_identity() {
  # install_identity <prefix> <response-file>: key + issued cert -> agent.p12
  local cert_b64 pass
  cert_b64="$(json_field "$2" certificate)"
  [[ -n "$cert_b64" ]] || { log "no certificate in the server response"; return 1; }
  print -rn -- "$cert_b64" | b64_decode_to "$1.crt.der"
  openssl x509 -inform DER -in "$1.crt.der" -out "$1.crt" 2>>"$LOG" || return 1
  pass="$(openssl rand -hex 24)"
  openssl pkcs12 -export -inkey "$1.key" -in "$1.crt" -out "$1.p12" -passout "pass:$pass" -name "Ordinode Agent" 2>>"$LOG" || return 1
  print -rn -- "$pass" > "$1.p12.pass"
  chmod 600 "$1.p12" "$1.p12.pass"
  mv -f "$1.key" "$DIR/agent.key"
  mv -f "$1.crt" "$DIR/agent.crt"
  mv -f "$1.p12.pass" "$DIR/agent.p12.pass"
  mv -f "$1.p12" "$DIR/agent.p12"
  rm -f "$1.crt.der" "$1.csr.der"
}

enroll() {
  local token tmp body resp code serial attempt
  token="$(cat "$DIR/enrollment-token" 2>/dev/null)"
  [[ -n "$token" ]] || die "not enrolled and no enrollment token: reinstall with --token from the Ordinode console (Computers > Agents)"
  tmp="$(mktemp -d "$DIR/.enroll.XXXXXX")"
  new_key_and_csr "$tmp/id" || { rm -rf "$tmp"; die "could not create the agent key"; }
  serial="$(serial_number)"
  body="$tmp/body.json"
  print -rn -- "{\"token\":$(jstr "$token"),\"csr\":\"$(b64_encode_file "$tmp/id.csr.der")\",\"platform\":\"macos\",\"serial_number\":$(jstr "$serial"),\"hostname\":$(jstr "$(computer_name)"),\"model\":$(jstr "$(sysctl -n hw.model 2>/dev/null)"),\"architecture\":$(jstr "$(uname -m)"),\"assigned_user\":$(jstr "$(console_user)"),\"agent_version\":$(jstr "$AGENT_VERSION")}" > "$body"
  resp="$tmp/resp.json"
  for attempt in {1..20}; do
    code="$(api POST /enroll "$body" "$resp")"
    [[ "$code" == 409 ]] || break
    log "enrollment: waiting for the MDM install to be confirmed (409); retrying in 30 s"
    sleep "${ORDINODE_RETRY_SLEEP:-30}"
  done
  if [[ "$code" != 201 && "$code" != 200 ]]; then
    log "enrollment failed: HTTP $code $(head -c 300 "$resp" 2>/dev/null)"
    rm -rf "$tmp"
    die "enrollment failed (HTTP $code); see $LOG"
  fi
  install_identity "$tmp/id" "$resp" || { rm -rf "$tmp"; die "could not install the agent certificate"; }
  state_set agent_id "$(sed -n 's/.*"agent":{"id":"\([^"]*\)".*/\1/p' "$resp" | head -n 1)"
  state_set device_id "$(json_field "$resp" device_id)"
  rm -rf "$tmp"
  rm -f "$DIR/enrollment-token"        # single-use: forget it
  log "enrolled as agent $(state_get agent_id) (device $(state_get device_id))"
}

renew() {
  local tmp code
  tmp="$(mktemp -d "$DIR/.renew.XXXXXX")"
  new_key_and_csr "$tmp/id" || { rm -rf "$tmp"; return 1; }
  print -rn -- "{\"csr\":\"$(b64_encode_file "$tmp/id.csr.der")\"}" > "$tmp/body.json"
  code="$(api POST /renew "$tmp/body.json" "$tmp/resp.json" mtls)"
  if [[ "$code" == 200 ]] && install_identity "$tmp/id" "$tmp/resp.json"; then
    log "renewed the agent certificate"
  else
    log "certificate renewal failed: HTTP $code"
  fi
  rm -rf "$tmp"
}

# --- compliance --------------------------------------------------------------

compliance_get() {
  if [[ -n "${ORDINODE_COMPLIANCE_RESULT:-}" ]]; then
    sed -n "s/^$1=//p" "$COMPLIANCE_RESULT" | head -n 1
  else
    defaults read "$COMPLIANCE_RESULT" "$1" 2>/dev/null
  fi
}

# run_compliance: daily, when the console set a baseline. Prints a JSON
# compliance block (or nothing).
run_compliance() {
  local baseline="$1" last major tmp code failed f first=1 out=""
  [[ -n "$baseline" ]] || return 0
  last="$(state_get compliance_at)"; last="${last:-0}"
  (( $(date +%s) - last < ${ORDINODE_COMPLIANCE_EVERY:-86400} )) && return 0
  major="$(sw_vers -productVersion | cut -d. -f1)"
  tmp="$(mktemp -d "$DIR/.compliance.XXXXXX")"
  code="$(api GET "/compliance-script?macos=$major" - "$tmp/check.sh" mtls)"
  if [[ "$code" == 200 ]]; then
    chmod 700 "$tmp/check.sh"
    log "compliance: running the $baseline check for macOS $major"
    /bin/zsh --no-rcs "$tmp/check.sh" >> "$LOG" 2>&1 || log "compliance: the check script failed"
    state_set compliance_at "$(date +%s)"
    if [[ "$(compliance_get baseline)" == "$baseline" ]]; then
      failed="$(compliance_get failed)"
      local checked; checked="$(compliance_get checked)"
      [[ "$checked" == <-> ]] || checked=0
      out="{\"baseline\":$(jstr "$baseline"),\"macos\":$(jstr "$(compliance_get macos)"),\"checked_at\":$(jstr "$(compliance_get checked_at)"),\"checked\":$checked,\"failed\":["
      for f in "${(@s:,:)failed}"; do
        [[ -n "$f" ]] || continue
        (( first )) || out+=","
        first=0
        out+="$(jstr "$f")"
      done
      out+="]}"
    fi
  elif [[ "$code" != 204 ]]; then
    log "compliance: could not download the check script (HTTP $code)"
  fi
  rm -rf "$tmp"
  print -rn -- "$out"
}

# --- check-in ------------------------------------------------------------------

checkin() {
  local tmp code policy baseline boot uptime sec updates="" updates_at="" compliance body hb
  tmp="$(mktemp -d "$DIR/.run.XXXXXX")"
  # Policy (compliance baseline); failures are not fatal.
  code="$(api GET /policy - "$tmp/policy.json" mtls)"
  if [[ "$code" == 401 ]]; then
    rm -rf "$tmp"
    die "the server no longer accepts this agent's certificate (revoked?). Reinstall with a new token."
  fi
  baseline=""; [[ "$code" == 200 ]] && baseline="$(json_field "$tmp/policy.json" compliance_baseline)"
  if [[ "$code" == 200 ]]; then
    local allow; allow="$(json_bool "$tmp/policy.json" allow_custom_popups)"
    [[ -n "$allow" ]] && state_set popups_allowed "$allow"
  fi

  sec="$(security_json)"
  local enc; enc="$(onoff "$(fdesetup status 2>/dev/null)" 'FileVault is On' 'FileVault is Off')"
  boot="$(boot_epoch)"
  uptime=""; [[ -n "$boot" ]] && uptime=$(( $(date +%s) - boot ))
  local last_upd; last_upd="$(state_get updates_at)"; last_upd="${last_upd:-0}"
  if (( $(date +%s) - last_upd >= ${ORDINODE_UPDATES_EVERY:-86400} )); then
    updates="$(pending_updates_json)"
    updates_at="$(now_iso)"
    state_set updates_at "$(date +%s)"
  fi
  compliance="$(run_compliance "$baseline")"

  hb="{\"seen_at\":\"$(now_iso)\",\"hostname\":$(jstr "$(computer_name)"),\"model\":$(jstr "$(sysctl -n hw.model 2>/dev/null)"),\"architecture\":$(jstr "$(uname -m)"),\"assigned_user\":$(jstr "$(console_user)"),\"agent_version\":$(jstr "$AGENT_VERSION"),\"disk_encrypted\":$(jbool "$enc"),\"online\":true,\"security\":$sec"
  [[ -n "$uptime" ]] && hb+=",\"uptime_seconds\":$uptime,\"last_reboot_at\":\"$(date -u -r "$boot" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d "@$boot" +%Y-%m-%dT%H:%M:%SZ)\""
  [[ -n "$updates" ]] && hb+=",\"pending_updates\":$updates,\"updates_at\":\"$updates_at\""
  [[ -n "$compliance" ]] && hb+=",\"compliance\":$compliance"
  hb+="}"
  print -rn -- "$hb" > "$tmp/hb.json"
  code="$(api POST /heartbeat "$tmp/hb.json" "$tmp/hb-resp.json" mtls)"
  [[ "$code" == 200 ]] || { log "heartbeat failed: HTTP $code $(head -c 300 "$tmp/hb-resp.json" 2>/dev/null)"; rm -rf "$tmp"; return 1; }

  print -rn -- "{\"captured_at\":\"$(now_iso)\",\"os\":{\"name\":\"macOS\",\"version\":$(jstr "$(sw_vers -productVersion)"),\"build\":$(jstr "$(sw_vers -buildVersion)")},\"software\":$(apps_json)}" > "$tmp/inv.json"
  code="$(api POST /inventory "$tmp/inv.json" "$tmp/inv-resp.json" mtls)"
  if [[ "$code" == 200 ]]; then
    log "reported $(json_number "$tmp/inv-resp.json" software_count) apps"
  else
    log "inventory failed: HTTP $code $(head -c 300 "$tmp/inv-resp.json" 2>/dev/null)"
  fi
  [[ "$(json_bool "$tmp/hb-resp.json" renew_certificate)" == true ]] && renew
  state_set checkin_at "$(date +%s)"
  rm -rf "$tmp"
  return 0
}

# --- popups ---------------------------------------------------------------------

# Splits GET /notifications into records (\x1e) of fields (\x1f):
# id mode primary_action button url title body later_label icon style
# position organization
POPUP_SPLIT_JS='function run(a){var s=$.NSString.stringWithContentsOfFileEncodingError(a[0],4,null).js;var d=JSON.parse(s);var out=[];(d.items||[]).forEach(function(n){var ap=n.appearance||{};var b=n.button||ap.primary_label||"OK";out.push([n.id,n.mode||"",n.primary_action||"ok",b,n.url||"",n.title||"",n.body||"",ap.secondary_label||"Later",n.icon||"",n.style||"alert",n.position||"",ap.organization||""].map(function(x){return String(x).replace(/[\x1e\x1f]/g," ")}).join("\x1f"))});return out.join("\x1e")}'
# Shows one popup (runs as the user): title body primary later seconds.
# The answer is the exit code, the same as the Windows agent:
#   10 primary button   11 later button   12 no answer in time   other: error
# A native NSAlert, answered by button position (first = primary): on macOS
# 27 Standard Additions' display dialog / display alert sometimes report the
# other button's label. The alert closes by itself after <seconds>.
POPUP_EXIT_PRIMARY=10
POPUP_EXIT_LATER=11
POPUP_EXIT_TIMEOUT=12
POPUP_SHOW_JS='function run(a){ObjC.import("stdlib");var code=1;try{ObjC.import("AppKit");var app=$.NSApplication.sharedApplication;app.setActivationPolicy(1);var al=$.NSAlert.alloc.init;al.messageText=a[0];al.informativeText=a[1];al.alertStyle=0;try{if(a[5]&&a[5].charAt(0)=="/"){var im=$.NSImage.alloc.initWithContentsOfFile(a[5]);if(im&&!im.isNil())al.icon=im}else if(a[5]){var sy=$.NSImage.imageWithSystemSymbolNameAccessibilityDescription(a[5],$());if(sy&&!sy.isNil())al.icon=sy}}catch(e){}al.addButtonWithTitle(a[2]);al.addButtonWithTitle(a[3]);try{ObjC.registerSubclass({name:"OrdinodePopupTimeout",methods:{"fire:":{types:["void",["id"]],implementation:function(t){$.NSApp.abortModal}}}});var tm=$.NSTimer.timerWithTimeIntervalTargetSelectorUserInfoRepeats(parseInt(a[4],10),$.OrdinodePopupTimeout.alloc.init,"fire:",$(),false);$.NSRunLoop.currentRunLoop.addTimerForMode(tm,$.NSModalPanelRunLoopMode)}catch(e){}app.activateIgnoringOtherApps(true);var r=al.runModal;code=r==1000?10:(r==1001?11:12)}catch(e){console.log("popup error: "+e)}$.exit(code)}'

# popup_icon <icon>: prints what to show: an image path (downloaded once from
# the server, checked against its SHA-256), an SF Symbol name, or nothing.
popup_icon() {
  local icon="$1" sha file server
  case "$icon" in
    sf:*) [[ "${icon#sf:}" =~ '^[a-z0-9][a-z0-9.]{0,80}$' ]] && print -rn -- "${icon#sf:}" ;;
    img:*)
      sha="${icon#img:}"
      [[ "$sha" =~ '^[0-9a-f]{64}$' ]] || return 0
      file="$ICONDIR/$sha.png"
      if [[ ! -f "$file" ]]; then
        mkdir -p "$ICONDIR" && chmod 755 "$ICONDIR"
        server="$(conf_get server)"
        local -a opts; opts=("${(@f)$(curl_base)}")
        curl "${opts[@]}" -o "$file.part" "$server/agent/download/icons/$sha" 2>>"$LOG" || { rm -f "$file.part"; return 0; }
        if [[ "$(sha256_of "$file.part")" != "$sha" ]]; then
          log "icon $sha: checksum mismatch, not used"; rm -f "$file.part"; return 0
        fi
        mv -f "$file.part" "$file" && chmod 644 "$file"
      fi
      print -rn -- "$file" ;;
  esac
}

# notifier_path prints the Ordinode Notifier executable to use: the
# override, else "Ordinode Notifier.app", else the legacy "Regina Pro.app";
# nothing (exit 1) when none is installed.
notifier_path() {
  local p
  for p in "${ORDINODE_NOTIFIER:-${ORDINODE_REGINA:-}}" "$NOTIFIER_APP" "$NOTIFIER_LEGACY"; do
    [[ -n "$p" && -x "$p" ]] && { print -r -- "$p"; return 0; }
    # An explicit override that is not there means "no notifier app".
    [[ -n "$p" && ( -n "${ORDINODE_NOTIFIER:-}" || -n "${ORDINODE_REGINA:-}" ) ]] && return 1
  done
  return 1
}

# notifier_popup <app> <style> <position> <title> <body> <primary> <later> <icon> <subtitle>
# Shows the popup with Ordinode Notifier (or the legacy Regina Pro, same
# flags); prints nothing, exits 10/11/12 like POPUP_SHOW_JS (the app: 0
# first button, 2 second, 11 dismissed, 20 timeout).
notifier_popup() {
  local app="$1"; shift
  local style="$1" pos="${2//_/-}" title="$3" body="$4" primary="${5//,/ }" later="${6//,/ }" icon="$7" sub="$8" rc
  local -a args
  if [[ "$style" == toast ]]; then
    args=(--mode toast --toast-title "$title" --toast-message "$body" --toast-buttons "$primary,$later"
          --toast-position "${pos:-top-right}" --position "${pos:-top-right}" --toast-auto-dismiss "$POPUP_WAIT")
    [[ -n "$icon" ]] && args+=(--toast-icon "$icon")
    [[ -n "$sub" ]] && args+=(--toast-subtitle "$sub")
  else
    args=(--mode alert --title "$title" --message "$body" --alert-buttons "$primary,$later" --alert-timeout "$POPUP_WAIT"
          --position "${pos:-center}")
    [[ -n "$icon" ]] && args+=(--icon "$icon")
  fi
  as_user "$app" "${args[@]}" >/dev/null 2>&1
  rc=$?
  case $rc in
    0) return $POPUP_EXIT_PRIMARY ;;
    2|11) return $POPUP_EXIT_LATER ;;
    20) return $POPUP_EXIT_TIMEOUT ;;
    *) return 100 ;;
  esac
}

new_action_id() { uuidgen 2>/dev/null || openssl rand -hex 16; }

# show_popup <id> <mode> <primary_action> <button> <url> <title> <body> <later>
# (in the background: the user may take a while to answer)
show_popup() {
  local id="$1" act="$3" button="${4:-OK}" url="$5" title="$6" body="$7" later="${8:-Later}" choice action tmp
  local style="${10:-alert}" position="${11:-}" org="${12:-}" icon shown=alert
  [[ "$button" == "$later" ]] && later="Later"
  icon="$(popup_icon "$9")"
  [[ "$org" == "Your Organization" ]] && org=""
  local rc notifier
  if notifier="$(notifier_path)"; then
    shown="notifier $style"
    case "$notifier" in
      "$NOTIFIER_APP") log "popup $id: shown with Ordinode Notifier ($notifier)" ;;
      "$NOTIFIER_LEGACY") log "popup $id: shown with Regina Pro, the former name of Ordinode Notifier ($notifier)" ;;
      *) log "popup $id: shown with $notifier (ORDINODE_NOTIFIER)" ;;
    esac
    notifier_popup "$notifier" "$style" "$position" "$title" "$body" "$button" "$later" "$icon" "$org"
    rc=$?
  else
    as_user "$OSASCRIPT" -l JavaScript -e "$POPUP_SHOW_JS" "$title" "$body" "$button" "$later" "$POPUP_WAIT" "$icon" >/dev/null 2>>"$LOG"
    rc=$?
  fi
  case $rc in
    $POPUP_EXIT_PRIMARY) choice=primary ;;
    $POPUP_EXIT_LATER) choice=later ;;
    $POPUP_EXIT_TIMEOUT) choice=timeout ;;
    *)
      # Not answered: leave the popup unanswered in the console (it shows as
      # "On screen") rather than reporting a choice the user did not make.
      log "popup $id: could not show it (exit code $rc)"
      return 0 ;;
  esac
  action=defer
  if [[ "$choice" == primary ]]; then
    case "$act" in
      restart)
        action=restart
        # A normal restart, as from the Apple menu: apps can ask to save.
        as_user "$OSASCRIPT" -e 'tell application "loginwindow" to «event aevtrrst»' >>"$LOG" 2>&1 ;;
      url)
        action=details
        if [[ "$url" =~ '^(https?|jamfselfservice|companyportal):' ]]; then as_user "$OPEN" "$url" >>"$LOG" 2>&1; fi ;;
      *) action=dismiss ;;
    esac
  fi
  log "popup $id ($shown): exit $rc ($choice) -> $action"
  tmp="$(mktemp -d "$DIR/.popup.XXXXXX")"
  print -rn -- "{\"action_id\":\"$(new_action_id)\",\"action\":\"$action\"}" > "$tmp/a.json"
  local code; code="$(api POST "/notifications/$id/actions" "$tmp/a.json" "$tmp/out.json" mtls)"
  [[ "$code" == 200 || "$code" == 201 ]] || log "popup $id: reporting the answer failed (HTTP $code)"
  rm -rf "$tmp"
}

# popups: fetch waiting popups, mark them delivered, show them.
popups() {
  [[ -f "$DIR/agent.p12" ]] || return 0
  [[ "$(state_get popups_allowed)" == false ]] && return 0
  [[ -n "$(console_user)" ]] || return 0      # nobody signed in: they stay queued
  local tmp code out rec id
  tmp="$(mktemp -d "$DIR/.poll.XXXXXX")"
  code="$(api GET /notifications - "$tmp/n.json" mtls)"
  if [[ "$code" != 200 ]]; then
    [[ "$code" == 501 ]] || log "popup check failed: HTTP $code"
    rm -rf "$tmp"; return 0
  fi
  if ! grep -q '"id"' "$tmp/n.json"; then rm -rf "$tmp"; return 0; fi
  out="$("$OSASCRIPT" -l JavaScript -e "$POPUP_SPLIT_JS" "$tmp/n.json" 2>>"$LOG")"
  rm -rf "$tmp"
  local -a recs fields
  recs=("${(@ps:\x1e:)out}")
  for rec in "${recs[@]}"; do
    [[ -n "$rec" ]] || continue
    fields=("${(@ps:\x1f:)rec}")
    id="${fields[1]}"
    [[ "$id" =~ '^[A-Za-z0-9_-]{1,100}$' ]] || continue
    tmp="$(mktemp -d "$DIR/.ack.XXXXXX")"
    print -rn -- "{}" > "$tmp/b.json"
    code="$(api POST "/notifications/$id/ack" "$tmp/b.json" "$tmp/o.json" mtls)"
    rm -rf "$tmp"
    [[ "$code" == 204 || "$code" == 200 ]] || { log "popup $id: ack failed (HTTP $code)"; continue; }
    show_popup "${fields[@]}" &!
  done
}

# --- app patching ----------------------------------------------------------------
# Ordinode patch jobs update one catalog app (Chrome, Firefox, Zoom...) that is
# already in /Applications to the vendor's latest version. The server says
# which app (catalog ID) and version; this script decides everything else
# from its own PATCH_RULES (installer, Team ID, bundle, app path, download
# URL pattern and hosts):
#   - downloads only over HTTPS from PATCH_ALLOWED_HOSTS (built in here, so a
#     server cannot point it anywhere else; every redirect is checked), at most
#     max_bytes, into a root-only folder;
#   - checks the SHA-256 when the vendor publishes one, and ALWAYS the
#     signature: a pkg must be signed with a Developer ID Installer
#     certificate of the catalog's Team ID (pkgutil --check-signature) and be
#     accepted by Gatekeeper (spctl, notarized); an app (from a dmg or zip)
#     must pass codesign --verify --deep --strict, carry the Team ID and
#     bundle ID, and be accepted by Gatekeeper;
#   - installs with installer -pkg ... -target / or by replacing the app
#     bundle (the old one is kept until the new one is in place); nothing
#     else runs: no scripts or commands from the server;
#   - checks the installed version afterwards and reports it.
# When the app is running and must close, the signed-in user is asked first
# and the app is asked to quit the normal way (it can ask to save). Turn app
# patching off on a Mac: install --no-patching (agent.conf patching=off).
PATCH_ALLOWED_HOSTS=(
  cdn.zoom.us dl.google.com download-installer.cdn.mozilla.net downloads.slack-edge.com
  msedge.sf.dl.delivery.mp.microsoft.com vscode.download.prss.microsoft.com zoom.us
)
# This agent's own rules per catalog app (a copy of the safety fields of the
# server's catalog.json; agents/patch_test.go keeps them equal). The installer
# type, Team ID, bundle ID, app path, processes, the download URL pattern and
# hosts and whether a SHA-256 is required come from HERE, never from the
# server: a server (compromised or not) can only choose one of these apps and
# a version newer than the installed one. Unknown apps are refused (bad_job).
# id|installer|team id|bundle id|app path|processes|close|url regex ({version}
# = the target version)|hosts|sha256 required|max MB
PATCH_RULES=(
  'google-chrome-mac|pkg|EQHXZ8M8AV|com.google.Chrome|/Applications/Google Chrome.app|Google Chrome|never|^https://dl\.google\.com/dl/chrome/mac/universal/stable/gcem/GoogleChrome\.pkg$|dl.google.com|0|1024'
  'microsoft-edge-mac|pkg|UBF8T346G9|com.microsoft.edgemac|/Applications/Microsoft Edge.app|Microsoft Edge|never|^https://msedge\.sf\.dl\.delivery\.mp\.microsoft\.com/filestreamingservice/files/[A-Za-z0-9-]+/MicrosoftEdge-{version}\.pkg$|msedge.sf.dl.delivery.mp.microsoft.com|1|1024'
  'mozilla-firefox-mac|pkg|43AQ936H96|org.mozilla.firefox|/Applications/Firefox.app|firefox|prompt|^https://download-installer\.cdn\.mozilla\.net/pub/firefox/releases/{version}/mac/en-US/Firefox%20{version}\.pkg$|download-installer.cdn.mozilla.net|0|1024'
  'zoom-mac|pkg|BJ4HAAB9B3|us.zoom.xos|/Applications/zoom.us.app|zoom.us|prompt|^https://zoom\.us/client/latest/ZoomInstallerIT\.pkg$|zoom.us cdn.zoom.us|0|1024'
  'vscode-mac|zip|UBF8T346G9|com.microsoft.VSCode|/Applications/Visual Studio Code.app|Code,Electron|prompt|^https://vscode\.download\.prss\.microsoft\.com/dbazure/download/stable/[0-9a-f]{40}/VSCode-darwin-universal\.zip$|vscode.download.prss.microsoft.com|1|1024'
  'slack-mac|dmg|BQR82RBBHL|com.tinyspeck.slackmacgap|/Applications/Slack.app|Slack|prompt|^https://downloads\.slack-edge\.com/desktop-releases/mac/universal/{version}/[A-Za-z0-9._-]+\.dmg$|downloads.slack-edge.com|0|1024'
)
PATCHDIR="$DIR/patches"
PATCH_MAX_JOBS=5
PATCH_PROMPT_WAIT="${ORDINODE_PATCH_PROMPT_WAIT:-900}"
PKGUTIL="${ORDINODE_PKGUTIL:-/usr/sbin/pkgutil}"
SPCTL="${ORDINODE_SPCTL:-/usr/sbin/spctl}"
CODESIGN="${ORDINODE_CODESIGN:-/usr/bin/codesign}"
HDIUTIL="${ORDINODE_HDIUTIL:-/usr/bin/hdiutil}"
UNZIP="${ORDINODE_UNZIP:-/usr/bin/unzip}"
INSTALLER="${ORDINODE_INSTALLER:-/usr/sbin/installer}"
# Prints the job's fields separated by \x1f (see patch_job for the order).
PATCH_JOB_JS='function run(a){var s=$.NSString.stringWithContentsOfFileEncodingError(a[0],4,null).js;var j=JSON.parse(s);var i=j.installer||{};return [j.id,j.name,j.mode,j.target_version,j.download_url,j.sha256||"",j.max_bytes||0,i.type,j.team_id||"",j.bundle_id||"",j.app_path||"",j.close||"never",j.can_defer?"1":"0",j.prompt_title||"",j.prompt_body||"",(j.processes||[]).join(","),j.app_id||""].map(function(x){return String(x).replace(/[\x00-\x1f]/g," ")}).join("\x1f")}'

# ver_cmp a b: prints -1, 0 or 1 (numeric parts: 131.0.6778.140 > 131.0.6778.85).
ver_cmp() {
  local -a x y
  x=(${(s: :)${1//[^0-9]/ }}) y=(${(s: :)${2//[^0-9]/ }})
  local i n=$(( ${#x} > ${#y} ? ${#x} : ${#y} )) p q
  for (( i = 1; i <= n; i++ )); do
    p=$(( 10#${x[i]:-0} )) q=$(( 10#${y[i]:-0} ))
    (( p < q )) && { print -- -1; return; }
    (( p > q )) && { print -- 1; return; }
  done
  print -- 0
}

# patch_host_ok <url>: https, default port, no user info, host in the list.
patch_host_ok() {
  local u="$1" rest host
  [[ "$u" == https://* ]] || return 1
  rest="${u#https://}"
  host="${rest%%[/?#]*}"
  [[ "$host" == *[@:]* || -z "$host" ]] && return 1
  host="${(L)host}"
  (( ${PATCH_ALLOWED_HOSTS[(Ie)$host]} )) || return 1
  # And, for a job, one of its app's hosts (PATCH_JOB_HOSTS, set by patch_job).
  [[ -z "${2:-}" ]] && return 0
  local -a hosts; hosts=(${(s: :)2})
  (( ${hosts[(Ie)$host]} ))
}

# patch_rule <app id>: sets PR_* from PATCH_RULES; returns 1 for an app this
# agent does not know.
patch_rule() {
  local l; local -a f
  [[ "$1" =~ '^[a-z0-9][a-z0-9-]{1,62}$' ]] || return 1
  for l in "${PATCH_RULES[@]}"; do
    [[ "${l%%|*}" == "$1" ]] || continue
    f=("${(@s:|:)l}")
    (( ${#f} == 11 )) || return 1
    PR_TYPE="${f[2]}" PR_TEAM="${f[3]}" PR_BID="${f[4]}" PR_APP="${f[5]}" PR_PROCS="${f[6]}" PR_CLOSE="${f[7]}"
    PR_URL="${f[8]}" PR_HOSTS="${f[9]}" PR_SHA="${f[10]}" PR_MAXMB="${f[11]}"
    return 0
  done
  return 1
}

# patch_url_ok <url> <version>: the URL is a download of the PR_* app for
# that version (its anchored pattern, version included where the vendor puts
# it in the URL, so no older build) on one of its hosts.
patch_url_ok() {
  local u="$1" v="$2" ev re
  [[ "$v" =~ '^[0-9][0-9A-Za-z.+_-]{0,63}$' && "$u" != *[[:space:]]* ]] || return 1
  ev="${v//./\\.}"; ev="${ev//+/\\+}"
  re="${PR_URL//\{version\}/$ev}"
  [[ "$u" =~ $re ]] || return 1
  patch_host_ok "$u" "$PR_HOSTS"
}

# patch_report <id> <status> [key value]...: values are JSON strings except
# progress / reboot_required. Prints the HTTP status.
patch_report() {
  local id="$1" st="$2" body tmp code; shift 2
  body="{\"status\":$(jstr "$st")"
  while (( $# >= 2 )); do
    case "$1" in
      progress) body+=",\"progress\":$(( ${2:-0} + 0 ))" ;;
      reboot_required) body+=",\"reboot_required\":${2:-false}" ;;
      *) body+=",\"$1\":$(jstr "$2")" ;;
    esac
    shift 2
  done
  body+="}"
  tmp="$(mktemp -d "$DIR/.report.XXXXXX")"
  print -rn -- "$body" > "$tmp/b.json"
  code="$(api POST "/patch-jobs/$id/report" "$tmp/b.json" "$tmp/o.json" mtls)"
  rm -rf "$tmp"
  print -rn -- "$code"
}

# patch_progress <id> <phase> <percent>: returns 1 when the server canceled the job.
patch_progress() {
  local code; code="$(patch_report "$1" running phase "$2" progress "$3")"
  [[ "$code" == 404 || "$code" == 409 ]] && { PATCH_ERR=canceled; PATCH_MSG="the job was canceled on the server"; return 1; }
  return 0
}

patch_running() { # patch_running <comma-separated process names>
  local p
  for p in ${(s:,:)1}; do pgrep -x -- "$p" >/dev/null 2>&1 && return 0; done
  return 1
}

# patch_download <url> <max bytes> <file>: manual redirects, each hop checked.
patch_download() {
  local u="$1" max="$2" out="$3" hop res code next
  local -a opts=(-sS --proto '=https' --tlsv1.2 --connect-timeout 20 --max-time 3600 --max-filesize "$max"
                 -A "Ordinode-Agent/$AGENT_VERSION" -w '%{http_code} %{redirect_url}')
  for (( hop = 0; hop <= 5; hop++ )); do
    [[ -n "${PATCH_JOB_HOSTS:-}" ]] && patch_host_ok "$u" "$PATCH_JOB_HOSTS" || { PATCH_ERR=host_not_allowed; PATCH_MSG="refusing to download from ${u%%\?*}"; return 1; }
    rm -f "$out"
    res="$(curl "${opts[@]}" -o "$out" -- "$u" 2>>"$LOG")" || { PATCH_ERR=download_failed; PATCH_MSG="curl failed (${res:-no answer})"; return 1; }
    code="${res%% *}" next="${res#* }"
    case "$code" in
      301|302|303|307|308) [[ -n "$next" ]] || { PATCH_ERR=download_failed; PATCH_MSG="HTTP $code without a location"; return 1; }; u="$next" ;;
      200)
        local size; size="$(stat -f %z "$out" 2>/dev/null || stat -c %s "$out")"
        (( size > 0 && size <= max )) || { PATCH_ERR=too_large; PATCH_MSG="download is $size bytes (limit $max)"; return 1; }
        return 0 ;;
      *) PATCH_ERR=download_failed; PATCH_MSG="HTTP $code from ${${u#https://}%%/*}"; return 1 ;;
    esac
  done
  PATCH_ERR=download_failed; PATCH_MSG="too many redirects"; return 1
}

# patch_verify_pkg <pkg> <team id>
patch_verify_pkg() {
  local out team
  out="$("$PKGUTIL" --check-signature "$1" 2>&1)" || { PATCH_ERR=signature_invalid; PATCH_MSG="pkgutil: package is not signed or the signature is invalid"; return 1; }
  print -r -- "$out" | grep -q "Status: signed by a developer certificate issued by Apple for distribution" ||
    { PATCH_ERR=signature_invalid; PATCH_MSG="pkgutil: not signed with a Developer ID certificate"; return 1; }
  team="$(print -r -- "$out" | sed -n 's/^ *1\. Developer ID Installer: .*(\([A-Z0-9]\{10\}\))$/\1/p' | head -n 1)"
  [[ "$team" == "$2" ]] || { PATCH_ERR=signer_mismatch; PATCH_MSG="signed by Team ID '${team:-none}', expected $2"; return 1; }
  "$SPCTL" --assess --type install -vv "$1" >>"$LOG" 2>&1 || { PATCH_ERR=signature_invalid; PATCH_MSG="Gatekeeper rejected the package (not notarized?)"; return 1; }
  return 0
}

# patch_verify_app <app bundle> <team id> <bundle id>
patch_verify_app() {
  local team bid
  "$CODESIGN" --verify --deep --strict "$1" >>"$LOG" 2>&1 || { PATCH_ERR=signature_invalid; PATCH_MSG="codesign: the app's signature is invalid"; return 1; }
  team="$("$CODESIGN" -dv --verbose=2 "$1" 2>&1 | sed -n 's/^TeamIdentifier=//p' | head -n 1)"
  [[ "$team" == "$2" ]] || { PATCH_ERR=signer_mismatch; PATCH_MSG="signed by Team ID '${team:-none}', expected $2"; return 1; }
  bid="$(plist_value "$1/Contents/Info.plist" CFBundleIdentifier)"
  [[ "$bid" == "$3" ]] || { PATCH_ERR=bad_package; PATCH_MSG="the download holds $bid, not $3"; return 1; }
  "$SPCTL" --assess --type execute -vv "$1" >>"$LOG" 2>&1 || { PATCH_ERR=signature_invalid; PATCH_MSG="Gatekeeper rejected the app"; return 1; }
  return 0
}

# patch_needs_version_check: the PR_* app's URL pattern lets the server pick
# one of several files without the version in the URL (a regex class or
# group, no {version}); then the installer's own version must be read and be
# at least the target (same rule as the Windows agent).
patch_needs_version_check() {
  [[ "$PR_URL" == *'{version}'* ]] && return 1
  local plain="${PR_URL//\\?/}"
  plain="${plain#^}"; plain="${plain%\$}"
  [[ "$plain" == *[\[\(\*\+\?\|]* || "$plain" =~ '\{[0-9]' ]]
}

# patch_pkg_version <pkg> <bundle id> <work dir>: the version of the app the
# package installs, from its PackageInfo / Distribution <bundle> entries
# (pkgutil --expand only unpacks the archive's table of contents and
# metadata; the payload stays compressed). Prints nothing when unknown.
patch_pkg_version() {
  local dir="$3/expanded" f
  rm -rf "$dir"
  "$PKGUTIL" --expand "$1" "$dir" >>"$LOG" 2>&1 || return 0
  for f in "$dir"/PackageInfo(N.) "$dir"/Distribution(N.) "$dir"/*/PackageInfo(N.); do
    grep -o '<bundle [^>]*>' "$f" 2>/dev/null | grep -F "id=\"$2\"" |
      sed -n 's/.*CFBundleShortVersionString="\([^"]*\)".*/\1/p'
  done | head -n 1
  rm -rf "$dir"
}

# patch_version_guard <new version> <installed> <target> <required 1|0>:
# refuses a downgrade before anything is installed (Shield). The new version
# must be newer than the installed one; with required (no version in the
# URL) it must be known and at least the target.
patch_version_guard() {
  local v="$1" before="$2" target="$3" req="$4"
  if [[ -z "$v" ]]; then
    [[ "$req" == 1 ]] && { PATCH_ERR=version_downgrade_refused; PATCH_MSG="the installer's version cannot be read and this app's URL does not pin it"; return 1; }
    log "patch: the installer's version is not listed; it is checked after the install"
    return 0
  fi
  if [[ "$req" == 1 && "$(ver_cmp "$v" "$target")" == -1 ]]; then
    PATCH_ERR=version_downgrade_refused; PATCH_MSG="the installer is version $v, older than the job's $target"; return 1
  fi
  if [[ -n "$before" && "$(ver_cmp "$v" "$before")" != 1 ]]; then
    PATCH_ERR=version_downgrade_refused; PATCH_MSG="the installer is version $v, not newer than the installed $before"; return 1
  fi
  return 0
}

# patch_verify_dmg <dmg> <team id>: a signed disk image must be signed by the
# app's Team ID and accepted by Gatekeeper BEFORE it is attached as root. An
# unsigned image (many vendors do not sign theirs) is only attached
# read-only, without browsing or auto-open, and its content is verified.
patch_verify_dmg() {
  local out team
  out="$("$CODESIGN" -dv --verbose=2 "$1" 2>&1)"
  if print -r -- "$out" | grep -q "not signed at all"; then
    log "patch: the disk image is not signed; its app / package is verified after mounting it read-only"
    return 0
  fi
  "$CODESIGN" --verify "$1" >>"$LOG" 2>&1 || { PATCH_ERR=signature_invalid; PATCH_MSG="codesign: the disk image's signature is invalid"; return 1; }
  team="$(print -r -- "$out" | sed -n 's/^TeamIdentifier=//p' | head -n 1)"
  [[ "$team" == "$2" ]] || { PATCH_ERR=signer_mismatch; PATCH_MSG="disk image signed by Team ID '${team:-none}', expected $2"; return 1; }
  "$SPCTL" --assess --type open --context context:primary-signature -vv "$1" >>"$LOG" 2>&1 ||
    { PATCH_ERR=signature_invalid; PATCH_MSG="Gatekeeper rejected the disk image"; return 1; }
  return 0
}

# patch_pids <processes> [user]: PIDs of the app's processes (of one user).
patch_pids() {
  local p
  for p in ${(s:,:)1}; do
    if [[ -n "${2:-}" ]]; then pgrep -x -u "$2" -- "$p" 2>/dev/null; else pgrep -x -- "$p" 2>/dev/null; fi
  done | sort -u
}

# patch_other_pids <processes> <console user>: PIDs of the app that are NOT
# the console user's (another user's session via fast user switching, or
# anyone when nobody is at the console). The app is never closed there.
patch_other_pids() {
  local -a all mine
  all=(${(f)"$(patch_pids "$1")"})
  [[ -n "$2" ]] && mine=(${(f)"$(patch_pids "$1" "$2")"})
  print -rl -- ${all:|mine}
}

# patch_busy <id> <can defer 1|0> <pids>: postpones the job (returns 2) when
# it can wait; else fails busy_other_sessions (returns 1). Never closes them.
patch_busy() {
  local why="the app is open in another user's session (PIDs ${(j:, :)${(f)3}}); it is only closed for the user who was asked"
  if [[ "$2" == 1 && "$(patch_report "$1" deferred message "busy_other_sessions: $why")" == 200 ]]; then
    log "patch $1: postponed, $why"; return 2
  fi
  PATCH_ERR=busy_other_sessions; PATCH_MSG="$why"; return 1
}

# patch_consent <title> <body> <can defer 1|0>: asks the signed-in user;
# prints install or defer.
patch_consent() {
  local rc later="Later" wait="$PATCH_PROMPT_WAIT"
  [[ "$3" == 1 ]] || { later="In 5 minutes"; wait=300; }
  [[ -n "$(console_user)" ]] || { print install; return; }
  as_user "$OSASCRIPT" -l JavaScript -e "$POPUP_SHOW_JS" "$1" "$2" "Update now" "$later" "$wait" "" >/dev/null 2>>"$LOG"
  rc=$?
  log "patch prompt answered $rc"
  if (( rc == POPUP_EXIT_PRIMARY )); then print install; return; fi
  if [[ "$3" == 1 ]]; then print defer; return; fi
  (( rc == POPUP_EXIT_LATER )) && sleep 300   # "In 5 minutes"
  print install
}

# patch_close <bundle id> <processes> <force 1|0> <user>: asks the app to
# quit in the console user's session (it may ask to save), waits up to 2
# minutes; force ends what is left of THAT user's processes only.
patch_close() {
  local i
  as_user "$OSASCRIPT" -e "tell application id \"$1\" to quit" >>"$LOG" 2>&1
  [[ -n "$4" ]] || return 1
  for (( i = 0; i < 40; i++ )); do [[ -z "$(patch_pids "$2" "$4")" ]] && return 0; sleep "${PATCH_CLOSE_POLL:-3}"; done
  [[ "$3" == 1 ]] || return 1
  local p; for p in ${(s:,:)2}; do pkill -x -u "$4" -- "$p" 2>/dev/null; done
  sleep "${PATCH_CLOSE_POLL:-3}"
  [[ -z "$(patch_pids "$2" "$4")" ]]
}

# patch_job <fields...> (PATCH_JOB_JS order). Returns 0 when the app changed.
patch_job() {
  local id="$1" name="$2" mode="$3" target="$4" url="$5" sha="$6" max="$7" itype="$8" team="$9"
  local bid="${10}" app="${11}" close="${12}" defer="${13}" ptitle="${14}" pbody="${15}" procs="${16}" appid="${17:-}"
  local work before after src code mnt="" stage newver
  local PR_TYPE PR_TEAM PR_BID PR_APP PR_PROCS PR_CLOSE PR_URL PR_HOSTS PR_SHA PR_MAXMB
  PATCH_ERR="" PATCH_MSG="" PATCH_JOB_HOSTS=""
  _fail() { PATCH_ERR="${PATCH_ERR:-$1}"; PATCH_MSG="${PATCH_MSG:-$2}"; return 1; }
  {
    [[ "$id" =~ '^[A-Za-z0-9_-]{1,100}$' ]] || { log "patch: bad job id"; return 1; }
    # This agent's rules decide what runs (PATCH_RULES), whatever the job says.
    patch_rule "$appid" || { _fail bad_job "this agent has no rules for the app '$appid' (a newer agent may be needed)"; return 1; }
    [[ "$itype" == "$PR_TYPE" && "$team" == "$PR_TEAM" && "$bid" == "$PR_BID" && "$app" == "$PR_APP" ]] ||
      log "patch $id: the server's installer / signer / app fields differ from this agent's rules for $appid; using the agent's"
    itype="$PR_TYPE" team="$PR_TEAM" bid="$PR_BID" app="$PR_APP" procs="$PR_PROCS" close="$PR_CLOSE"
    patch_url_ok "$url" "$target" || { _fail bad_job "the download URL is not this app's download"; return 1; }
    [[ "$PR_SHA" != 1 || -n "$sha" ]] || { _fail bad_job "the vendor's SHA-256 is required for this app"; return 1; }
    [[ "$max" =~ '^[0-9]{1,10}$' ]] && (( max > 0 && max <= PR_MAXMB * 1048576 )) || { _fail bad_job "max_bytes"; return 1; }
    PATCH_JOB_HOSTS="$PR_HOSTS"
    [[ "$target" =~ '^[0-9][0-9A-Za-z.+_-]{0,63}$' ]] || { _fail bad_job "target version"; return 1; }
    [[ "$itype" == (pkg|dmg|zip) ]] || { _fail bad_job "installer type $itype"; return 1; }
    [[ "$team" =~ '^[A-Z0-9]{10}$' ]] || { _fail bad_job "team id"; return 1; }
    [[ "$bid" =~ '^[A-Za-z0-9][A-Za-z0-9.-]{1,155}$' ]] || { _fail bad_job "bundle id"; return 1; }
    [[ "$app" =~ '^/Applications/[A-Za-z0-9][A-Za-z0-9 ._+-]{0,80}\.app$' && "$app" != *..* ]] || { _fail bad_job "app path"; return 1; }
    [[ -z "$sha" || "$sha" =~ '^[0-9a-f]{64}$' ]] || { _fail bad_job "sha256"; return 1; }
    [[ "$max" =~ '^[0-9]{1,10}$' ]] && (( max > 0 && max <= 4294967296 )) || { _fail bad_job "max_bytes"; return 1; }
    [[ -z "$procs" || "$procs" =~ '^[A-Za-z0-9][A-Za-z0-9 ._+,-]{0,300}$' ]] || { _fail bad_job "processes"; return 1; }
    patch_host_ok "$url" || { _fail bad_job "download host"; return 1; }
    patch_progress "$id" checking 0 || return 1
    [[ -d "$ROOT$app" ]] || { _fail not_installed "$app is not installed"; return 1; }
    [[ "$(plist_value "$ROOT$app/Contents/Info.plist" CFBundleIdentifier)" == "$bid" ]] || { _fail not_installed "$app is not $bid"; return 1; }
    before="$(plist_value "$ROOT$app/Contents/Info.plist" CFBundleShortVersionString)"
    if [[ -n "$before" && "$(ver_cmp "$before" "$target")" -ge 0 ]]; then
      patch_report "$id" succeeded installed_version "$before" message "already up to date" >/dev/null
      return 2
    fi
    rm -rf "$PATCHDIR"; mkdir -p "$PATCHDIR" && chmod 700 "$PATCHDIR"
    work="$PATCHDIR/$id"; mkdir -m 700 "$work" || { _fail agent_error "cannot create the work folder"; return 1; }
    patch_progress "$id" downloading 5 || return 1
    patch_download "$url" "$max" "$work/download.$itype" || return 1
    patch_progress "$id" verifying 80 || return 1
    if [[ -n "$sha" && "$(sha256_of "$work/download.$itype")" != "$sha" ]]; then _fail hash_mismatch "SHA-256 does not match the vendor's"; return 1; fi
    src=""
    case "$itype" in
      pkg) src="$work/download.pkg"; patch_verify_pkg "$src" "$team" || return 1 ;;
      dmg)
        patch_verify_dmg "$work/download.dmg" "$team" || return 1
        mnt="$work/mnt"; mkdir -m 700 "$mnt"
        "$HDIUTIL" attach -nobrowse -readonly -noautoopen -mountpoint "$mnt" "$work/download.dmg" >>"$LOG" 2>&1 || { _fail bad_package "hdiutil could not open the disk image"; return 1; }
        local -a found; found=("$mnt"/*.app(N/) "$mnt"/*.pkg(N.))   # no symlinks (/ and . do not follow them)
        (( ${#found} == 1 )) || { _fail bad_package "the disk image holds ${#found} apps/packages, expected one"; return 1; }
        if [[ "${found[1]}" == *.pkg ]]; then
          src="$work/inner.pkg"; cp "${found[1]}" "$src"; itype=pkg
          patch_verify_pkg "$src" "$team" || return 1
        else
          stage="$work/stage/${app:t}"; mkdir -m 700 "$work/stage"
          ditto "${found[1]}" "$stage" || { _fail bad_package "could not copy the app"; return 1; }
          patch_verify_app "$stage" "$team" "$bid" || return 1
          src="$stage"
        fi ;;
      zip)
        mkdir -m 700 "$work/unzip"
        # No absolute paths or .. in the archive (ditto would write outside the folder).
        local entries; entries="$("$UNZIP" -Z1 "$work/download.zip" 2>>"$LOG")" || { _fail bad_package "could not list the zip"; return 1; }
        print -r -- "$entries" | grep -Eq '(^/|(^|/)\.\.(/|$))' && { _fail bad_package "the zip holds paths outside its folder"; return 1; }
        ditto -x -k "$work/download.zip" "$work/unzip" >>"$LOG" 2>&1 || { _fail bad_package "could not unzip"; return 1; }
        local -a apps; apps=("$work/unzip"/*.app(N/))
        (( ${#apps} == 1 )) || { _fail bad_package "the zip holds ${#apps} apps, expected one"; return 1; }
        patch_verify_app "${apps[1]}" "$team" "$bid" || return 1
        src="${apps[1]}" ;;
    esac
    # Downgrade guard before anything is installed (Shield): an app bundle
    # must be newer than the installed one; a package's app version (from its
    # PackageInfo / Distribution) too, when the package lists it. Where the
    # URL does not pin the version, the version must be known and >= target.
    local vreq=0; patch_needs_version_check && vreq=1
    if [[ "$itype" == pkg ]]; then
      newver="$(patch_pkg_version "$src" "$bid" "$work")"
      patch_version_guard "$newver" "$before" "$target" "$vreq" || return 1
    else
      newver="$(plist_value "$src/Contents/Info.plist" CFBundleShortVersionString)"
      [[ -n "$newver" ]] || { _fail version_downgrade_refused "the download's app has no version"; return 1; }
      patch_version_guard "$newver" "$before" "$target" "$vreq" || return 1
    fi
    log "patch $id: $name $target downloaded and verified (Team ID $team)"
    if [[ "$close" == prompt ]] && patch_running "$procs"; then
      # Only the console user sees the prompt, so only their copy is closed.
      local cuser others; cuser="$(console_user)"
      others="$(patch_other_pids "$procs" "$cuser")"
      if [[ -n "$others" ]]; then patch_busy "$id" "$defer" "$others"; return $?; fi
      patch_progress "$id" waiting_for_user 85 || return 1
      if [[ "$(patch_consent "$ptitle" "$pbody" "$defer")" == defer ]]; then
        code="$(patch_report "$id" deferred)"
        if [[ "$code" == 200 ]]; then log "patch $id: postponed by the user"; return 2; fi
        defer=0   # no postponement left: install now
      fi
      patch_progress "$id" closing_app 88 || return 1
      if ! patch_close "$bid" "$procs" "$([[ "$defer" == 1 ]] && print 0 || print 1)" "$cuser"; then
        if [[ "$defer" == 1 && "$(patch_report "$id" deferred message "the app is still open")" == 200 ]]; then return 2; fi
        patch_close "$bid" "$procs" 1 "$cuser" || { _fail app_running "the app could not be closed"; return 1; }
      fi
      # Opened in another session meanwhile?
      others="$(patch_other_pids "$procs" "$cuser")"
      if [[ -n "$others" ]]; then patch_busy "$id" "$defer" "$others"; return $?; fi
    fi
    patch_progress "$id" installing 90 || return 1
    if [[ "$itype" == pkg ]]; then
      "$INSTALLER" -pkg "$src" -target / >>"$LOG" 2>&1 || { _fail installer_failed "installer -pkg failed (see the agent log)"; return 1; }
    else
      # Replace the bundle; keep the old one until the new one is in place.
      # The new bundle gets the old one's owner (so the app's own updater
      # keeps working as before) and no group / other write access.
      local owner; owner="$(stat -f %Su:%Sg "$ROOT$app" 2>/dev/null || stat -c %U:%G "$ROOT$app")"
      mv "$ROOT$app" "$work/old.app" || { _fail installer_failed "could not move the old app aside"; return 1; }
      if ! ditto "$src" "$ROOT$app"; then
        rm -rf "$ROOT$app"; mv "$work/old.app" "$ROOT$app"
        _fail installer_failed "could not copy the new app (the old one was put back)"; return 1
      fi
      [[ -n "$owner" ]] && chown -R "$owner" "$ROOT$app" 2>/dev/null; chmod -R go-w "$ROOT$app" 2>/dev/null
    fi
    patch_progress "$id" checking 98 || return 1
    after="$(plist_value "$ROOT$app/Contents/Info.plist" CFBundleShortVersionString)"
    [[ -n "$after" ]] || { _fail version_check_failed "no version after the install"; return 1; }
    patch_report "$id" succeeded installed_version "$after" message "updated from $before" >/dev/null
    log "patch $id: $name $before -> $after"
    return 0
  } always {
    [[ -n "$mnt" && -d "$mnt" ]] && "$HDIUTIL" detach "$mnt" -force >/dev/null 2>&1
    [[ -n "$work" ]] && rm -rf "$work"
  }
}

# patches: works through this Mac's patch jobs (one at a time). Sends a fresh
# inventory when an app changed.
patches() {
  [[ -f "$DIR/agent.p12" ]] || return 0
  [[ "$(conf_get patching)" == off || -n "${NO_PATCHES:-}" ]] && return 0
  if ! mkdir "$DIR/.patchlock" 2>/dev/null; then
    if [[ -n "$(find "$DIR/.patchlock" -maxdepth 0 -mmin +180 2>/dev/null)" ]]; then rm -rf "$DIR/.patchlock"; mkdir "$DIR/.patchlock" || return 0
    else return 0; fi
  fi
  local i tmp code out rc changed=0 last=""
  local -a fields
  for (( i = 0; i < PATCH_MAX_JOBS; i++ )); do
    tmp="$(mktemp -d "$DIR/.patch.XXXXXX")"
    code="$(api GET /patch-jobs/next - "$tmp/j.json" mtls)"
    if [[ "$code" != 200 ]]; then
      [[ "$code" == 204 || "$code" == 501 ]] || log "patch jobs: HTTP $code"
      rm -rf "$tmp"; break
    fi
    out="$("$OSASCRIPT" -l JavaScript -e "$PATCH_JOB_JS" "$tmp/j.json" 2>>"$LOG")"
    rm -rf "$tmp"
    fields=("${(@ps:\x1f:)out}")
    (( ${#fields} == 17 )) || { log "patch jobs: could not read the job"; break; }
    [[ "${fields[1]}" == "$last" ]] && break   # postponed or unchanged: next run
    last="${fields[1]}"
    log "patch ${fields[1]}: ${fields[2]} to ${fields[4]} (${fields[3]})"
    patch_job "${fields[@]}"
    rc=$?
    if (( rc == 0 )); then changed=1
    elif (( rc == 1 )); then
      log "patch ${fields[1]}: ${PATCH_ERR:-agent_error}: $PATCH_MSG"
      [[ "$PATCH_ERR" == canceled || -z "$PATCH_ERR" ]] || patch_report "${fields[1]}" failed error_code "$PATCH_ERR" message "$PATCH_MSG" >/dev/null
    fi
  done
  rm -rf "$DIR/.patchlock"
  (( changed )) && { state_set checkin_at 0; log "app updated: inventory at the next check-in"; }
  return 0
}

# cmd_run [tick]: check in (always for run; when due for tick), then popups,
# then app patch jobs.
cmd_run() {
  local mode="${1:-run}"
  [[ $EUID -eq 0 || -n "$ROOT" ]] || die "run as root"
  [[ -f "$DIR/agent.conf" ]] || die "not installed"
  mkdir -p "$DIR" && chmod 700 "$DIR"
  # One run at a time.
  if ! mkdir "$DIR/.lock" 2>/dev/null; then
    if [[ -n "$(find "$DIR/.lock" -maxdepth 0 -mmin +60 2>/dev/null)" ]]; then rm -rf "$DIR/.lock"; mkdir "$DIR/.lock"
    else log "another run is in progress"; return 0; fi
  fi
  LOCKED=1
  [[ -f "$DIR/agent.p12" ]] || enroll
  local rc=0 last interval
  last="$(state_get checkin_at)"; interval="$(conf_get interval)"
  if [[ "$mode" == run || -z "$last" ]] || (( $(date +%s) - last >= ${interval:-3600} - 30 )); then
    checkin
    rc=$?
  fi
  rm -rf "$DIR/.lock"
  LOCKED=0
  popups
  patches
  return $rc
}

# --- install / uninstall ---------------------------------------------------------

cmd_install() {
  local server="" token="" ca_sha="" interval=3600 poll=120 enrolled="" patching=on
  while (( $# )); do
    case "$1" in
      --server) server="${2%/}"; shift 2 ;;
      --token) token="$2"; shift 2 ;;
      --ca-sha256) ca_sha="${(L)2}"; shift 2 ;;
      --interval) interval="$2"; shift 2 ;;
      --poll) poll="$2"; shift 2 ;;
      --no-patching) patching=off; shift ;;
      *) die "unknown option $1" ;;
    esac
  done
  [[ -z "$server" && -n "${ORDINODE_SERVER:-}" ]] && server="${ORDINODE_SERVER%/}"
  [[ $EUID -eq 0 || -n "$ROOT" ]] || die "run as root (sudo)"
  # Token: --token (Jamf / MDM policies), $ORDINODE_TOKEN, or a hidden
  # prompt so it never lands in shell history or the process list.
  [[ -z "$token" ]] && token="${ORDINODE_TOKEN:-}"
  [[ -f "$DIR/agent.p12" && "$(conf_get server)" == "$server" ]] && enrolled=1
  # A Jamf policy may run again (recurring, re-runs, new script versions):
  # on a Mac already enrolled with this server and a certificate that has
  # not expired, its token is ignored and the install only upgrades the
  # script, so repeated runs neither use up enrollments nor replace a
  # working identity with a token that may have expired. On the command
  # line an explicit token still enrolls again (that is how an admin moves
  # or repairs a Mac on purpose).
  if [[ -n "$JAMF_MODE" && -n "$token" && -n "$enrolled" ]]; then
    if [[ ! -f "$DIR/agent.crt" ]] || openssl x509 -in "$DIR/agent.crt" -noout -checkend 0 >/dev/null 2>&1; then
      log "already enrolled; upgrading (server $server; the token from Jamf is not used)"
      token=""
    else
      log "the agent certificate has expired; enrolling again with the token from Jamf"
    fi
  fi
  if [[ -z "$token" && -z "$enrolled" && -r /dev/tty ]]; then
    print -n -u2 "Paste the enrollment token from the Ordinode console (hidden): "
    read -rs token < /dev/tty
    print -u2 ""
  fi
  [[ "$server" == https://* || ( -n "${ORDINODE_ALLOW_HTTP:-}" && "$server" == http://* ) ]] || die "--server must be an https:// URL"
  if [[ -n "$token" || -z "$enrolled" ]]; then
    [[ "$token" =~ '^[A-Za-z0-9_:.\-]{16,200}$' ]] || die "--token is missing or invalid"
  fi
  [[ "$interval" =~ '^[0-9]+$' ]] && (( interval >= 300 && interval <= 86400 )) || die "--interval must be 300..86400 seconds"
  [[ "$poll" =~ '^[0-9]+$' ]] && (( poll >= 30 && poll <= interval )) || die "--poll must be 30 seconds..--interval"
  mkdir -p "$DIR" "$LOGDIR" "${PLIST:h}" && chmod 700 "$DIR"
  # Pin the server's CA when the console gave its fingerprint (servers with
  # their own Ordinode certificate): download it, check the fingerprint.
  if [[ -n "$ca_sha" ]]; then
    curl -sSk --proto '=https' --max-time 60 -o "$DIR/server-ca.pem.new" "$server/agent/download/ca.pem" || die "could not download the server CA"
    [[ "$(sha256_of "$DIR/server-ca.pem.new")" == "$ca_sha" ]] || { rm -f "$DIR/server-ca.pem.new"; die "the server CA does not match --ca-sha256 (wrong server?)"; }
    mv -f "$DIR/server-ca.pem.new" "$DIR/server-ca.pem"
  fi
  print -r -- "server=$server" > "$DIR/agent.conf"
  print -r -- "interval=$interval" >> "$DIR/agent.conf"
  print -r -- "poll=$poll" >> "$DIR/agent.conf"
  print -r -- "patching=$patching" >> "$DIR/agent.conf"
  chmod 600 "$DIR/agent.conf"
  if [[ -n "$token" ]]; then
    # A new token enrolls again (the server replaces this Mac's previous agent).
    print -rn -- "$token" > "$DIR/enrollment-token"
    chmod 600 "$DIR/enrollment-token"
    rm -f "$DIR/agent.p12" "$DIR/agent.p12.pass" "$DIR/agent.crt"
  fi
  if [[ "$SCRIPT_PATH" != "${SELF_DST:A}" ]]; then cp -f "$SCRIPT_PATH" "$SELF_DST"; fi
  chmod 700 "$SELF_DST"
  cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array><string>/bin/zsh</string><string>--no-rcs</string><string>/Library/Application Support/Ordinode/ordinode-agent.sh</string><string>tick</string></array>
  <key>StartInterval</key><integer>$poll</integer>
  <key>AbandonProcessGroup</key><true/>
  <key>RunAtLoad</key><true/>
  <key>LowPriorityIO</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>/Library/Logs/Ordinode/agent.out</string>
  <key>StandardErrorPath</key><string>/Library/Logs/Ordinode/agent.out</string>
</dict>
</plist>
EOF
  chmod 644 "$PLIST"
  log "installed agent $AGENT_VERSION for $server (reports every $interval s, popups every $poll s)"
  # First check-in now (prints the result), then let launchd take over
  # (patch jobs wait for the first tick, so the install returns quickly).
  NO_PATCHES=1 cmd_run || true
  if [[ -z "$ROOT" ]]; then
    launchctl bootout system "$PLIST" >/dev/null 2>&1 || true
    launchctl bootstrap system "$PLIST" || die "launchctl could not load $PLIST"
  fi
  print -r -- "Ordinode Agent installed. Agent: $(state_get agent_id). Log: $LOG"
}

cmd_uninstall() {
  [[ $EUID -eq 0 || -n "$ROOT" ]] || die "run as root (sudo)"
  [[ -z "$ROOT" ]] && launchctl bootout system "$PLIST" >/dev/null 2>&1
  rm -f "$PLIST"
  rm -rf "$DIR"
  print -r -- "Ordinode Agent removed (log kept in $LOGDIR). Revoke the agent in the Ordinode console if the Mac is retired."
}

cmd_status() {
  print -r -- "Agent version: $AGENT_VERSION"
  print -r -- "Server:        $(conf_get server)"
  print -r -- "Agent ID:      $(state_get agent_id)"
  print -r -- "Enrolled:      $([[ -f "$DIR/agent.p12" ]] && print yes || print no)"
  [[ -f "$DIR/agent.crt" ]] && print -r -- "Certificate:   $(openssl x509 -in "$DIR/agent.crt" -noout -enddate 2>/dev/null)"
  print -r -- "Last log lines:"
  tail -n 5 "$LOG" 2>/dev/null
}

# Jamf Pro runs a policy script as: <script> <mount point> <computer name>
# <user name> [parameter 4..11]. The mount point ("/") tells it apart from
# a command line. Parameter 4 is the server URL, 5 the enrollment token, 6
# the server CA fingerprint (optional); empty ones fall back to
# $ORDINODE_SERVER / $ORDINODE_TOKEN. Parameter 4 may also hold a whole
# command line ("install --server URL --token TOKEN", quotes allowed), as
# documented before. Jamf calls only install (or upgrade); the token is
# passed on, never logged, and ignored when the Mac is already enrolled
# with the same server (see cmd_install).
# Tests source the script for its functions only (agents/macos/test-patch.sh).
[[ -n "${ORDINODE_LIB_ONLY:-}" ]] && return 0

JAMF_MODE=""
if [[ "${1:-}" == /* ]] && (( $# >= 3 )); then
  JAMF_MODE=1
  jamf_p4="${4:-}" jamf_p5="${5:-}" jamf_p6="${6:-}"
  if [[ "$jamf_p4" == install || "$jamf_p4" == install\ * ]]; then
    set -- "${(Q@)${(z)jamf_p4}}"
  else
    set -- install
    [[ -n "$jamf_p4" ]] && set -- "$@" --server "$jamf_p4"
    [[ -n "$jamf_p5" ]] && set -- "$@" --token "$jamf_p5"
    [[ -n "$jamf_p6" ]] && set -- "$@" --ca-sha256 "$jamf_p6"
  fi
  unset jamf_p4 jamf_p5 jamf_p6
fi

case "${1:-}" in
  install) shift; cmd_install "$@" ;;
  run) cmd_run run ;;
  tick) cmd_run tick ;;
  status) cmd_status ;;
  uninstall) cmd_uninstall ;;
  *) print -r -- "usage: ordinode-agent.sh install --server URL (or \$ORDINODE_SERVER) [--token TOKEN] [--ca-sha256 HEX] [--interval SECONDS] [--poll SECONDS] [--no-patching] | run | tick | status | uninstall"; exit 2 ;;
esac
