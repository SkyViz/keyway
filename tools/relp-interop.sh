#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# RELP interop check (STATUS.md follow-up for R4): the real keyway-server exports its audit log to a real rsyslog
# imrelp, as separate processes on 127.0.0.1 only. Linux only; needs rsyslogd with the imrelp module (Debian/Ubuntu
# package rsyslog-relp) and openssl. The CI ubuntu job runs it after tools/build.sh.
#
# What it checks:
#   1. relp://: every audit entry arrives once, as RFC 5424 (facility 13, app keyway, msgid = action, JSON body).
#   2. Collector down: entries written while rsyslog is stopped are all delivered after it restarts (at-least-once,
#      the export resends from its cursor), and `status` counted the failures meanwhile.
#   3. relps:// to a certificate signed by the trusted test CA works (.NET reads the trust store from SSL_CERT_FILE).
#   4. relps:// to a certificate for another name, and to one from an untrusted CA, delivers nothing (no plaintext
#      fallback); after switching back to the good collector the held entries arrive.
# rsyslogd runs unprivileged with its own config in a temp folder. On Ubuntu its AppArmor profile only lets it read
# /etc/rsyslog*: unload that profile first (the CI job does), or run this where rsyslogd is not confined.
#
# Usage: tools/build.sh && tools/relp-interop.sh   (ports 17543-17545 and 17560-17565; override with KW_BASE, KW_RELP_BASE)
set -u
SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
cd "$(dirname "$0")/.."
B=${KW_BASE:-17543}; R=${KW_RELP_BASE:-17560}
CTL=127.0.0.1:$B; RLY=127.0.0.1:$((B+1)); CON=127.0.0.1:$((B+2))
P_PLAIN=$R; P_TLS=$((R+1)); P_NAME=$((R+2)); P_CA=$((R+3)); P_CRL=$((R+5))
RSYSLOGD=${RSYSLOGD:-$(command -v rsyslogd || echo /usr/sbin/rsyslogd)}
KS="dotnet bin/keyway-server.dll"
W=$(mktemp -d "${TMPDIR:-/tmp}/keyway-relp.XXXXXX")
SPID=""; RPID=""; HPID=""; fail=0; passed=0
cleanup()
{
  [ -n "$HPID" ] && kill "$HPID" 2>/dev/null
  [ -n "$RPID" ] && kill "$RPID" 2>/dev/null
  [ -n "$SPID" ] && kill "$SPID" 2>/dev/null
  wait 2>/dev/null
  if [ "$fail" = 0 ] && [ -z "${KW_KEEP:-}" ]; then rm -rf "$W"; else echo "work dir kept: $W (holds generated test keys; delete it when done)"; fi
}
trap cleanup EXIT
ok()  { echo "  ok   $*"; passed=$((passed+1)); }
bad() { echo "  FAIL $*"; fail=1; }
step() { echo "== $*"; }
die() { echo "  FAIL $*"; fail=1; exit 1; }

[ -x "$RSYSLOGD" ] || die "rsyslogd not found (install rsyslog and rsyslog-relp)"
command -v openssl >/dev/null || die "openssl not found"
command -v python3 >/dev/null || die "python3 not found"
[ -f bin/keyway-server.dll ] || die "bin/keyway-server.dll missing: run tools/build.sh first"

step "test certificates (temp folder only)"
mkdir -p "$W/rs" "$W/pki"
cd "$W/pki"
ca() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.pem" -days 2 -subj "/CN=$1" \
         -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null; }
# .NET checks revocation for relps:// (like tls://) and refuses a certificate whose status it cannot learn
# (RevocationStatusUnknown), so every leaf names a CRL that a local web server publishes.
leaf() # name ca san
{
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$1" 2>/dev/null &&
  printf "subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\ncrlDistributionPoints=URI:http://127.0.0.1:%s/%s.crl\n" "$3" "$P_CRL" "$2" > "$1.ext" &&
  openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -CAcreateserial -out "$1.pem" -days 2 -extfile "$1.ext" 2>/dev/null
}
crl() # ca: an empty CRL, DER, in pub/ (the only folder the web server shows; the keys stay outside it)
{
  printf "[ca]\ndefault_ca=d\n[d]\ndatabase=%s.idx\ncrlnumber=%s.crlnum\ndefault_md=sha256\ndefault_crl_days=2\n" "$1" "$1" > "$1.cnf" &&
  : > "$1.idx" && echo 01 > "$1.crlnum" &&
  openssl ca -config "$1.cnf" -gencrl -keyfile "$1.key" -cert "$1.pem" -out "$1.crl.pem" 2>/dev/null &&
  openssl crl -in "$1.crl.pem" -outform DER -out "pub/$1.crl" 2>/dev/null
}
mkdir -p pub
ca test-ca && ca other-ca && leaf good test-ca "IP:127.0.0.1" && leaf wrongname test-ca "DNS:wrong.example" && leaf otherca other-ca "IP:127.0.0.1" \
  && crl test-ca && crl other-ca \
  && ok "test CA, a good certificate, one for another name, one from an untrusted CA, and their CRLs" || die "openssl could not make the test certificates"
cd - >/dev/null
python3 -m http.server "$P_CRL" --bind 127.0.0.1 --directory "$W/pki/pub" > "$W/crl-http.log" 2>&1 & HPID=$!

step "rsyslog with imrelp"
cat > "$W/rsyslog.conf" <<EOF
global(workDirectory="$W/rs")
module(load="imrelp" tls.tlslib="openssl")
template(name="kw" type="string" string="%syslogfacility% %syslogseverity% %app-name% %msgid% %msg%\n")
ruleset(name="plain")     { action(type="omfile" file="$W/got-plain.log" template="kw") }
ruleset(name="tls")       { action(type="omfile" file="$W/got-tls.log" template="kw") }
ruleset(name="wrongname") { action(type="omfile" file="$W/got-wrongname.log" template="kw") }
ruleset(name="otherca")   { action(type="omfile" file="$W/got-otherca.log" template="kw") }
input(type="imrelp" address="127.0.0.1" port="$P_PLAIN" ruleset="plain")
input(type="imrelp" address="127.0.0.1" port="$P_TLS" ruleset="tls" tls="on"
      tls.cacert="$W/pki/test-ca.pem" tls.mycert="$W/pki/good.pem" tls.myprivkey="$W/pki/good.key")
input(type="imrelp" address="127.0.0.1" port="$P_NAME" ruleset="wrongname" tls="on"
      tls.cacert="$W/pki/test-ca.pem" tls.mycert="$W/pki/wrongname.pem" tls.myprivkey="$W/pki/wrongname.key")
input(type="imrelp" address="127.0.0.1" port="$P_CA" ruleset="otherca" tls="on"
      tls.cacert="$W/pki/other-ca.pem" tls.mycert="$W/pki/otherca.pem" tls.myprivkey="$W/pki/otherca.key")
EOF
"$RSYSLOGD" -v | head -1
"$RSYSLOGD" -N1 -f "$W/rsyslog.conf" > "$W/rsyslog-check.txt" 2>&1 && ok "rsyslogd accepts the config (-N1)" \
  || { cat "$W/rsyslog-check.txt"; die "rsyslogd rejects the config (missing rsyslog-relp, or AppArmor confining rsyslogd?)"; }
# Asks the kernel instead of connecting: a probe connection would show up in rsyslog's log as a broken session.
listening() { ss -ltnH 2>/dev/null | awk '{print $4}' | grep -qx "127.0.0.1:$1"; }
start_rsyslog()
{
  "$RSYSLOGD" -n -f "$W/rsyslog.conf" -i "$W/rs/rsyslogd.pid" >> "$W/rsyslog.log" 2>&1 & RPID=$!
  for i in $(seq 50); do listening $P_PLAIN && listening $P_TLS && return 0; sleep 0.2; done
  return 1
}
stop_rsyslog() { kill "$RPID" 2>/dev/null; wait "$RPID" 2>/dev/null; RPID=""; }
start_rsyslog && ok "rsyslogd up, imrelp listening on 127.0.0.1:$P_PLAIN-$P_CA" || { cat "$W/rsyslog.log"; die "rsyslogd did not start"; }

step "keyway-server"
$KS init --data "$W/srv" --listen $CTL --relay-listen $RLY --console-listen $CON > "$W/init.txt" 2>&1 || { cat "$W/init.txt"; die "server init failed"; }
SSL_CERT_FILE="$W/pki/test-ca.pem" $KS serve --data "$W/srv" --verbose > "$W/server.log" 2>&1 & SPID=$!
for i in $(seq 50); do curl -s "http://$CON/api/health" >/dev/null && break; sleep 0.2; done
curl -s "http://$CON/api/health" | grep -q kw-pq-hybrid-v1 && ok "server up (trust store for relps: the test CA only)" || { cat "$W/server.log"; die "server not up"; }

siem() # URL: set a policy whose only change is the SIEM target
{
  printf '{ "version": 1, "siem": { "syslog": "%s" } }\n' "$1" > "$W/policy.json"
  $KS policy set "$W/policy.json" --data "$W/srv" > /dev/null
}
tokens() # FIRST COUNT: one audited token.create each, users u<n>
{
  for i in $(seq "$1" $(( $1 + $2 - 1 ))); do $KS token create --kind user --user "u$i" --data "$W/srv" > /dev/null 2>&1 || return 1; done
}
# Counts distinct token.create entries in collector files; checks every line is RFC 5424 from keyway with a JSON body.
cat > "$W/count.py" <<'PY'
import json, sys
seen, bad = set(), []
for path in sys.argv[1:]:
    try: lines = open(path, encoding="utf-8").read().splitlines()
    except FileNotFoundError: continue
    for line in lines:
        parts = line.split(" ", 4)
        if len(parts) < 5: bad.append(line); continue
        fac, sev, app, msgid, msg = parts
        try: body = json.loads(msg.lstrip())
        except ValueError: bad.append(line); continue
        if fac != "13" or sev not in ("4", "5") or app != "keyway" or msgid != body.get("action") or body.get("tenant") != "default":
            bad.append(line); continue
        if msgid == "token.create": seen.add(json.dumps(body, sort_keys=True))
for b in bad[:3]: print("bad line: " + b[:200], file=sys.stderr)
print(len(seen) if not bad else -1)
PY
count() { python3 "$W/count.py" "$@"; }
wait_count() # WANT SECONDS FILE...
{
  local want=$1 secs=$2; shift 2
  for i in $(seq $((secs * 5))); do [ "$(count "$@")" = "$want" ] && return 0; sleep 0.2; done
  return 1
}
failures() { $KS status --data "$W/srv" 2>/dev/null | python3 -c 'import json,sys; print(((json.load(sys.stdin).get("margins") or {}).get("siem") or {}).get("failures", -1))'; }

step "relp:// to rsyslog imrelp"
siem "relp://127.0.0.1:$P_PLAIN" && ok "policy: siem.syslog = relp://127.0.0.1:$P_PLAIN" || bad "failed: policy with relp://"
tokens 1 10 && wait_count 10 30 "$W/got-plain.log" \
  && ok "10 entries arrived, each RFC 5424 (facility 13, app keyway, msgid = action) with the JSON body" \
  || bad "failed: relp delivery ($(count "$W/got-plain.log") of 10)"

step "collector down, then back (at-least-once)"
F0=$(failures)
stop_rsyslog
tokens 11 5 || bad "failed: token create while the collector is down"
for i in $(seq 75); do [ "$(failures)" -gt "$F0" ] 2>/dev/null && break; sleep 0.2; done
[ "$(failures)" -gt "$F0" ] 2>/dev/null && ok "status counts export failures while rsyslog is down ($F0 -> $(failures))" || bad "failed: no export failure counted"
[ "$(count "$W/got-plain.log")" = 10 ] && ok "nothing new delivered while down" || bad "failed: entries appeared while the collector was down"
start_rsyslog || { cat "$W/rsyslog.log"; die "rsyslogd did not restart"; }
wait_count 15 60 "$W/got-plain.log" && ok "after restart all 15 entries are there, none lost" \
  || bad "failed: after restart $(count "$W/got-plain.log") of 15"

step "relps:// (TLS, verified like tls://)"
siem "relps://127.0.0.1:$P_TLS" && tokens 16 5 && wait_count 5 30 "$W/got-tls.log" \
  && ok "relps to a certificate from the trusted CA: 5 entries arrived" || bad "failed: relps delivery ($(count "$W/got-tls.log") of 5)"
F1=$(failures)
siem "relps://127.0.0.1:$P_NAME" && tokens 21 1
for i in $(seq 200); do [ "$(failures)" -gt "$F1" ] 2>/dev/null && break; sleep 0.2; done
[ "$(failures)" -gt "$F1" ] 2>/dev/null && [ ! -s "$W/got-wrongname.log" ] \
  && grep -q "NameMismatch" "$W/server.log" \
  && ok "certificate for another name: refused (NameMismatch in the server log), nothing delivered" || bad "failed: wrong-name collector (failures $F1 -> $(failures), $(wc -l < "$W/got-wrongname.log" 2>/dev/null || echo 0) lines)"
F2=$(failures)
siem "relps://127.0.0.1:$P_CA" && tokens 22 1
for i in $(seq 200); do [ "$(failures)" -gt "$F2" ] 2>/dev/null && break; sleep 0.2; done
[ "$(failures)" -gt "$F2" ] 2>/dev/null && [ ! -s "$W/got-otherca.log" ] \
  && grep -qE "UntrustedRoot|PartialChain|ChainErrors|certificate chain" "$W/server.log" \
  && ok "certificate from an untrusted CA: refused (chain error in the server log), nothing delivered" || bad "failed: untrusted-CA collector (failures $F2 -> $(failures), $(wc -l < "$W/got-otherca.log" 2>/dev/null || echo 0) lines)"
siem "relps://127.0.0.1:$P_TLS" && wait_count 7 60 "$W/got-tls.log" \
  && ok "back to the good collector: the 2 held entries arrived" || bad "failed: held entries ($(count "$W/got-tls.log") of 7)"

[ "$(count "$W/got-plain.log" "$W/got-tls.log")" = 22 ] && ok "22 token.create entries in total across both collectors" \
  || bad "failed: total $(count "$W/got-plain.log" "$W/got-tls.log") of 22"
# Errors are expected only on the two collectors Keyway must refuse. On the good ones, Keyway ends each session with
# RELP close (and TLS close_notify), so rsyslog has nothing to complain about.
UNEXPECTED=$(grep -iE 'error|fail' "$W/rsyslog.log" | grep -vE "imrelp\[($P_NAME|$P_CA)\]")
[ -z "$UNEXPECTED" ] && ok "rsyslog logged errors only for the two refused collectors (ports $P_NAME, $P_CA)" \
  || { echo "$UNEXPECTED" | head -5; bad "failed: rsyslog errors on the good collectors"; }

EXPECTED=$(grep -cE "(^|[&|] )ok \"" "$SELF")
if [ "$fail" != 0 ]; then
  echo "-- server.log (last 30) --"; tail -30 "$W/server.log"; echo "-- rsyslog.log (first 60) --"; head -60 "$W/rsyslog.log"
  echo "RELP INTEROP FAILED ($passed passed)"; exit 1
fi
[ "$passed" = "$EXPECTED" ] || { echo "RELP INTEROP FAILED: $passed checks ran, $EXPECTED expected"; fail=1; exit 1; }
echo "RELP INTEROP PASSED: $passed/$EXPECTED checks against $("$RSYSLOGD" -v | head -1 | awk "{print \$1, \$2}")"
