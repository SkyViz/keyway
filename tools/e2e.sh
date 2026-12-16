#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Process-level end-to-end check: the real programs, as separate processes, on 127.0.0.1 only.
# server (control + relay + console) <- connector (site "home") ; alice and bob as users.
# The "resource" is the server's own console port, reached THROUGH the tunnel with curl.
# Usage: tools/build.sh && tools/e2e.sh        (ports 17443-17446, 17490; override with KW_BASE=27443)
set -u   # no pipefail: several checks pipe an expected non-zero exit (a refusal) into grep
SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")   # the expected-count check reads this file after the cd
cd "$(dirname "$0")/.."
B=${KW_BASE:-17443}
CTL=127.0.0.1:$B; RLY=127.0.0.1:$((B+1)); CON=127.0.0.1:$((B+2)); API=127.0.0.1:$((B+3)); FWD=$((B+47))
W=$(mktemp -d "${TMPDIR:-/tmp}/keyway-e2e.XXXXXX")
D=$(cygpath -w "$W" 2>/dev/null || echo "$W")
wpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf "%s" "$1"; fi; }   # Windows paths for the .NET tools under Git Bash; as-is elsewhere
if [ -n "${KW_PKG:-}" ]; then KS="$KW_PKG/keyway-server"; KC="$KW_PKG/keyway-connector"; K="$KW_PKG/keyway"   # test an unpacked package
else KS="dotnet bin/keyway-server.dll"; KC="dotnet bin/keyway-connector.dll"; K="dotnet bin/keyway.dll"; fi
PIDS=(); fail=0
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; }
trap cleanup EXIT
passed=0
ok()  { echo "  ok   $*"; passed=$((passed+1)); }
bad() { echo "  FAIL $*"; fail=1; }
step() { echo "== $*"; }

step "init + serve"
$KS init --data "$D/srv" --listen $CTL --relay-listen $RLY --console-listen $CON > "$W/init.txt" || { cat "$W/init.txt"; exit 1; }
grep -q "console token" "$W/init.txt" && ok "server initialized ($(grep 'root key' "$W/init.txt" | awk '{print $4}'))" || bad "server not initialized"
$KS serve --data "$D/srv" --api $API > "$W/server.log" 2>&1 & PIDS+=($!)
for i in $(seq 50); do curl -s "http://$CON/api/health" >/dev/null && break; sleep 0.2; done
curl -s "http://$CON/api/health" | grep -q kw-pq-hybrid-v1 && ok "server up, console health reports kw-pq-hybrid-v1" || bad "server not up"

step "console files (vote 7)"
CF=0; CFN=0
# The list comes from index.html itself (every href/src), so it can't drift from the page; ConsoleWebTests checks it
# against ConsoleHttp.StaticFiles.
for f in / $(grep -o '\(href\|src\)="/[^"]*"' web/index.html | sed 's/.*="\(.*\)"/\1/' | sort -u | grep -v '^/source$'); do
  CFN=$((CFN+1))
  H=$(curl -s -D - -o /dev/null "http://$CON$f" | tr -d '\r')
  case "$f" in /) want="text/html";; *.css) want="text/css";; *) want="text/javascript";; esac
  echo "$H" | grep -q "^HTTP/1.1 200" && echo "$H" | grep -qi "^Content-Type: $want" && echo "$H" | grep -q "require-trusted-types-for 'script'" \
    && echo "$H" | grep -q "default-src 'self'" && CF=$((CF+1)) || echo "  console file $f: $(echo "$H" | head -3 | tr '\n' ' ')"
done
[ "$CF" = "$CFN" ] && [ "$CFN" -ge 10 ] && ok "console: all $CFN files served with their type, CSP and Trusted Types" || bad "failed: console files ($CF of $CFN)"
curl -s -o /dev/null -w "%{http_code}" "http://$CON/js/" | grep -q 404 && curl -s --path-as-is -o /dev/null -w "%{http_code}" "http://$CON/js/../server.json" | grep -q 404 \
  && ok "console: no directory listing or path outside the list" || bad "failed: console serves something off its list"

step "source offer (vote 8, AGPL-3.0 section 13)"
SJ=$(curl -s "http://$CON/source.json")
if [ -n "${KW_PKG:-}" ]; then
  curl -s -o "$W/src.tgz" "http://$CON/source"; GOT=$(sha256sum "$W/src.tgz" | cut -d' ' -f1); WHY=""
  echo "$SJ" | grep -q "\"sha256\":\"$GOT\"" && cmp -s "$W/src.tgz" "$KW_PKG"/source/keyway-*-source.tar.gz || WHY="$WHY /source or /source.json differs from the bundled archive;"
  [ -f dist/SHA256SUMS ] && grep -qE "^$GOT [ *]keyway-.*-source.tar.gz$" dist/SHA256SUMS || WHY="$WHY not in dist/SHA256SUMS;"
  diff <(tar -tzf "$W/src.tgz" | sed 's,^[^/]*/,,' | sort) <(git ls-files | while IFS= read -r f; do [ -f "$f" ] && echo "$f"; done | sort) > "$W/src.diff" || WHY="$WHY file list differs from git ls-files;"
  [ -z "$WHY" ] && ok "package: /source serves the bundled archive, its sha256 is in /source.json and SHA256SUMS, and it holds exactly the tracked files" || bad "failed: package source offer:$WHY"   # alt: dev check below
else
  R=$(curl -s -o /dev/null -w "%{http_code}" "http://$CON/source")
  [ "$R" = 404 ] && echo "$SJ" | grep -q '"available":false' && curl -s "http://$CON/source" | grep -q "no bundled source archive" \
    && ok "dev build: /source says plainly there is no bundled archive" || bad "failed: dev /source: $R $SJ"
fi

step "policy"
cat > "$W/policy.json" <<EOF
{ "version": 1,
  "groups": { "staff": { "users": ["alice"] } },
  "sites": { "home": {} },
  "resources": { "console-http": { "site": "home", "address": "$CON", "protocol": "http" },
                 "vm-ssh": { "site": "home", "address": "127.0.0.1:22", "protocol": "ssh" } },
  "rules": [ { "name": "staff-console", "who": ["group:staff"], "to": ["resource:console-http", "resource:vm-ssh"], "record": true } ],
  "crypto": { "requirePq": true } }
EOF
$KS policy check "$W/policy.json" && $KS policy set "$(wpath "$W/policy.json")" --data "$D/srv" >/dev/null && ok "policy checked and set" || bad "failed: policy checked and set"
echo '{ "version": 1, "crypto": { "requirePq": false } }' > "$W/bad.json"
$KS policy check "$W/bad.json" 2>&1 | grep -q "requirePq must be true" && ok "policy that disables post-quantum is rejected" || bad "failed: policy that disables post-quantum is rejected"

step "connector"
TOK=$($KS token create --kind connector --site home --data "$D/srv" 2>/dev/null)
$KC enroll --server $CTL --token "$TOK" --name home-gw --home "$D/conn" && ok "connector enrolled" || bad "failed: connector enrolled"
$KC run --home "$D/conn" > "$W/connector.log" 2>&1 & CPID=$!; PIDS+=($!)
for i in $(seq 50); do grep -q "connected to control" "$W/connector.log" && break; sleep 0.2; done
grep -q "connected to control" "$W/connector.log" && ok "connector connected (outbound only)" || bad "connector not connected"

step "users"
$K enroll --server $CTL --token "$($KS token create --kind user --user alice --data "$D/srv" 2>/dev/null)" --name alice-pc --home "$D/alice" >/dev/null && ok "alice enrolled" || bad "failed: alice enrolled"
$K enroll --server $CTL --token "$($KS token create --kind user --user bob --data "$D/srv" 2>/dev/null)" --name bob-pc --home "$D/bob" >/dev/null && ok "bob enrolled" || bad "failed: bob enrolled"
$K ls --home "$D/alice" | grep -q "console-http" && ok "alice: ls shows console-http" || bad "failed: alice: ls shows console-http"
[ "$($K ls --home "$D/bob")" = "Nothing is shared with you yet." ] && ok "bob: ls shows nothing" || bad "failed: bob: ls shows nothing"

step "web roles (vote 9): keyway account links, user panel, admin only on the console"
# link TOKEN for a device on a listener: `keyway account` prints the link; the token is after #t= (never sent in a URL)
link() { $K account --console --no-open --home "$D/$1" | grep -o '#t=kwl1\.[A-Za-z0-9_-]*' | sed 's/^#t=//'; }
wpost() { curl -s -o "$W/wbody" -w "%{http_code}" -c "$W/jar-$1" -b "$W/jar-$1" -H "X-Keyway: 1" -H "Content-Type: application/json" -d "$4" "http://$2$3"; }
$KS admins set bob --data "$D/srv" >/dev/null
T=$(link alice)
[ "$(wpost alice $CON /api/login/peek "{\"t\":\"$T\"}")" = 200 ] && grep -q '"user":"alice"' "$W/wbody" \
  && [ "$(wpost alice $CON /api/login/once "{\"t\":\"$T\",\"code\":\"\"}")" = 200 ] \
  && [ "$(wpost alice $CON /api/rpc '{"m":"me.summary"}')" = 200 ] && grep -q '"user":"alice"' "$W/wbody" \
  && [ "$(wpost alice $CON /api/rpc '{"m":"status"}')" = 403 ] && [ "$(wpost alice $CON /api/rpc '{"m":"nodes.list"}')" = 403 ] \
  && ok "alice signs in with a keyway account link: My account works, admin calls are 403" || bad "user sign-in or role check ($(cat "$W/wbody"))"
[ "$(wpost eve $CON /api/login/once "{\"t\":\"$T\",\"code\":\"\"}")" = 401 ] && ok "a sign-in link works once" || bad "link reused"
T=$(link bob); T2=$(link bob)
[ "$(wpost bob $CON /api/login/once "{\"t\":\"$T\",\"code\":\"\"}")" = 200 ] && [ "$(wpost bob $CON /api/rpc '{"m":"status"}')" = 200 ] \
  && [ "$(wpost bobapi $API /api/login/once "{\"t\":\"$T2\",\"code\":\"\"}")" = 200 ] && [ "$(wpost bobapi $API /api/rpc '{"m":"status"}')" = 403 ] \
  && grep -q '"role":"user"' <(wpost bobapi $API /api/rpc '{"m":"session.caps"}' >/dev/null; cat "$W/wbody") \
  && ok "admin bob: full admin on the console, only the user panel on the API listener" || bad "admin listener ceiling ($(cat "$W/wbody"))"
$KS admins set "" --data "$D/srv" >/dev/null

step "tunnel"
$K open console-http --port $FWD --home "$D/alice" > "$W/alice-open.log" 2>&1 & PIDS+=($!)
for i in $(seq 50); do grep -q Forwarding "$W/alice-open.log" && break; sleep 0.2; done
R=$(curl -s --max-time 10 "http://127.0.0.1:$FWD/api/health")
echo "$R" | grep -q '"ok":true' && ok "alice reaches the resource through the PQ tunnel: $R" || bad "tunnel: '$R' $(cat "$W/alice-open.log")"
$K open console-http --port $((FWD+1)) --home "$D/bob" > "$W/bob-open.log" 2>&1 & PIDS+=($!)
sleep 2; curl -s --max-time 5 "http://127.0.0.1:$((FWD+1))/api/health" >/dev/null
sleep 1; grep -q "No rule gives you access" "$W/bob-open.log" && ok "bob refused with a clear reason: $(grep refused "$W/bob-open.log" | head -1)" || bad "bob not refused: $(cat "$W/bob-open.log")"
$K ssh-config --home "$D/alice" | grep -q "ProxyCommand" && ok "ssh-config generated" || bad "failed: ssh-config generated"

step "keyway up, ping, netcheck, sessions"
UP=$((FWD+5))
$K up --port $UP --home "$D/alice" > "$W/alice-up.log" 2>&1 & PIDS+=($!)
for i in $(seq 50); do grep -q "Keyway is up" "$W/alice-up.log" && break; sleep 0.2; done
R=$(curl -s --max-time 15 --proxy socks5h://127.0.0.1:$UP "http://console-http.keyway/api/health")
echo "$R" | grep -q '"ok":true' && ok "keyway up: curl --proxy socks5h reaches console-http.keyway" || bad "keyway up socks: '$R' $(cat "$W/alice-up.log")"
R=$(curl -s --max-time 15 --proxytunnel --proxy http://127.0.0.1:$UP "http://console-http.keyway/api/health")
echo "$R" | grep -q '"ok":true' && ok "keyway up: HTTP CONNECT reaches it too" || bad "keyway up connect: '$R'"
curl -s --max-time 10 --proxy socks5h://127.0.0.1:$UP "http://example.com/" >/dev/null 2>&1 && bad "keyway up dialled the internet" || ok "keyway up refuses non-Keyway names (never dials them)"
$K status --home "$D/alice" | grep -q "local auth: owner" && ok "status shows the local-auth mode: $($K status --home "$D/alice" | grep 'local proxy')" || bad "status: $($K status --home "$D/alice")"
$K ping console-http --count 2 --home "$D/alice" | grep -q "2/2 sessions" && ok "keyway ping opened 2 audited sessions" || bad "ping"
$K status --home "$D/alice" | grep -q "^server source (AGPL-3.0): " && ok "keyway status shows the server's AGPL-3.0 source offer" || bad "failed: status has no source line"
$K netcheck --home "$D/alice" | grep -q "relay .*TCP" && ok "keyway netcheck reaches control and relay" || bad "netcheck: $($K netcheck --home "$D/alice" 2>&1)"
$KS audit list --limit 50 --data "$D/srv" | grep -q '"purpose": "ping"' && ok "pings are in the audit log" || bad "ping not audited"
$KS sessions --data "$D/srv" >/dev/null && ok "sessions list works" || bad "failed: sessions list works"

step "admin"
$KS audit list --limit 100 --data "$D/srv" | grep -q '"result": "denied"' && ok "denial is in the audit log" || bad "failed: denial is in the audit log"
$KS audit verify --data "$D/srv" | grep -q intact && ok "audit chain and signatures verified (online)" || bad "failed: audit chain and signatures verified (online)"
$KS nodes --data "$D/srv" | grep -q '"online": true' && ok "nodes list shows online devices" || bad "failed: nodes list shows online devices"
RECOK=""; for i in $(seq 25); do   # any of the recordings (one per session) holds the console request
  for REC in "$W/conn/recordings/"*.kwrec; do [ -f "$REC" ] && $KS recording show "$(wpath "$REC")" --data "$D/srv" 2>/dev/null | grep -q "api/health" && RECOK=1 && break; done
  [ -n "$RECOK" ] && break; sleep 0.4; done
[ -n "$RECOK" ] && ok "session recording decrypts with the org key and shows the request" || bad "no recording shows the console request"
if command -v cygpath >/dev/null 2>&1; then
  grep -q "BEGIN\|mldsaSeed" "$W/srv/server.key" "$W/alice/device.key" && bad "plaintext key on disk" || ok "keys on disk are DPAPI-protected"
else   # Linux, macOS, BSD: owner-only files (0600) in owner-only folders
  M=$(stat -c %a "$W/srv/server.key" "$W/alice/device.key" 2>/dev/null || stat -f %Lp "$W/srv/server.key" "$W/alice/device.key")
  [ "$(echo $M)" = "600 600" ] && ok "key files are owner-only (0600)" || bad "key file modes: $M"   # alt: one of the two key-at-rest checks runs
fi

step "revoke"
BOB=$(grep -o '"nodeId": *"[^"]*"' "$D/bob/node.json" | sed 's/.*"\(n_[^"]*\)"/\1/')
$KS nodes revoke "$BOB" --data "$D/srv" >/dev/null && $K ls --home "$D/bob" 2>&1 | grep -q "revoked" && ok "revoked device refused at the handshake" || bad "failed: revoked device refused at the handshake"
CONN=$(grep -o '"nodeId": *"[^"]*"' "$D/conn/node.json" | sed 's/.*"\(n_[^"]*\)"/\1/')
$KS nodes revoke "$CONN" --data "$D/srv" >/dev/null
for i in $(seq 75); do kill -0 $CPID 2>/dev/null || break; sleep 0.2; done
kill -0 $CPID 2>/dev/null && { kill $CPID; RC=still-running; } || { wait $CPID; RC=$?; }
[ $RC = 3 ] && ok "revoked connector stopped with exit code 3" || bad "connector exit code $RC"
$KC run --home "$D/conn" >/dev/null 2>&1; RC=$?
[ $RC = 3 ] && ok "a restart (as a service manager would) exits 3 at once, no reconnect loop" || bad "restart exit code $RC"

step "HA: standby takes over when the active server dies"
SB=127.0.0.1:$((B+10)); SBR=127.0.0.1:$((B+11)); SBC=127.0.0.1:$((B+12))
$KS serve --data "$D/srv" --standby --listen $SB --relay-listen $SBR --console-listen $SBC > "$W/standby.log" 2>&1 & SBPID=$!; PIDS+=($SBPID)
sleep 2
curl -s "http://$SBC/api/health" >/dev/null && bad "standby listening while the active server runs" || ok "standby waits (no listener) while the active server holds the lock"
kill -9 ${PIDS[0]} 2>/dev/null; kill ${PIDS[0]} 2>/dev/null
for i in $(seq 50); do curl -s "http://$SBC/api/health" >/dev/null && break; sleep 0.2; done
curl -s "http://$SBC/api/health" | grep -q kw-pq-hybrid-v1 && ok "standby took over after the active process was killed" || bad "standby did not take over"
$KS nodes list --data "$D/srv" --server $SB 2>&1 | grep -q "alice" && ok "the standby serves the same devices (shared data folder)" || bad "standby state"

step "HA: a stalled active server fences itself; the fenced node rejoins as standby (R1)"
SC=127.0.0.1:$((B+13)); SCR=127.0.0.1:$((B+14)); SCC=127.0.0.1:$((B+15))
SD=127.0.0.1:$((B+16)); SDR=127.0.0.1:$((B+17)); SDC=127.0.0.1:$((B+18))
# Test hooks: KEYWAY_TEST_HOOKS=1 lets the file data/test-stall fail the probes, and shortens the fence to 6 s.
KEYWAY_TEST_HOOKS=1 KEYWAY_TEST_FENCE_SECONDS=6 $KS serve --data "$D/srv" --standby --listen $SC --relay-listen $SCR --console-listen $SCC > "$W/fence-c.log" 2>&1 & CPID2=$!; PIDS+=($CPID2)
sleep 1
kill -9 $SBPID 2>/dev/null   # the current active server (the first standby) dies
for i in $(seq 50); do curl -s "http://$SCC/api/health" >/dev/null && break; sleep 0.2; done
curl -s "http://$SCC/api/health" | grep -q kw-pq-hybrid-v1 && ok "node C took over and runs its watchdog" || bad "node C did not take over"
$KS serve --data "$D/srv" --standby --listen $SD --relay-listen $SDR --console-listen $SDC > "$W/fence-d.log" 2>&1 & PIDS+=($!)
sleep 1
touch "$D/srv/test-stall"
for i in $(seq 100); do kill -0 $CPID2 2>/dev/null || break; sleep 0.2; done
kill -0 $CPID2 2>/dev/null && bad "the stalled server did not fence itself" || ok "the stalled server fenced itself (killed, no dump)"
grep -q "FENCE:" "$W/fence-c.log" && ok "the fence is logged with its reason" || bad "no FENCE line in the log"
rm -f "$D/srv/test-stall"
for i in $(seq 50); do curl -s "http://$SDC/api/health" >/dev/null && break; sleep 0.2; done
curl -s "http://$SDC/api/health" | grep -q kw-pq-hybrid-v1 && ok "the standby took over from the fenced server" || bad "no takeover after the fence"
$KS serve --data "$D/srv" --standby --listen $SC --relay-listen $SCR --console-listen $SCC > "$W/fence-c2.log" 2>&1 & PIDS+=($!)
sleep 2
curl -s "http://$SCC/api/health" >/dev/null && bad "the fenced node came back active" || ok "the fenced node rejoined as standby (what service install --ha runs)"
$KS audit list --data "$D/srv" --server $SD 2>&1 | grep -q "ha.takeover" && ok "the takeover is audited" || bad "no ha.takeover audit entry"

cleanup; trap - EXIT
$KS audit verify --offline --data "$D/srv" | grep -q intact && ok "audit verified offline after shutdown" || bad "failed: audit verified offline after shutdown"
# P4: every check line calls ok exactly once when it passes, so a skipped check shows up as a missing ok.
EXPECTED=$(grep -E "(^|[&|] )ok \"" "$SELF" | grep -vc "# alt:")   # per-OS alternatives count once
[ $passed = $EXPECTED ] || bad "only $passed of $EXPECTED checks reported ok"
echo; [ $fail = 0 ] && echo "E2E PASSED: $passed/$EXPECTED checks (work dir $W)" || { echo "E2E FAILED (logs in $W)"; exit 1; }
