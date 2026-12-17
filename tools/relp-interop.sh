#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SIEM interop check (STATUS.md follow-ups R4 and vote 16): the real keyway-server exports its audit log to a real rsyslog
# (imrelp, imudp, imtcp), as separate processes on 127.0.0.1 only. Linux only; needs rsyslogd with imrelp and both TLS
# drivers (Debian/Ubuntu packages rsyslog-relp, rsyslog-gnutls, rsyslog-openssl) and openssl. The CI ubuntu job runs it
# after tools/build.sh.
#
# What it checks:
#   1. relp://: every audit entry arrives once, as RFC 5424 (facility 13, app keyway, msgid = action, JSON body).
#   2. Collector down: entries written while rsyslog is stopped are all delivered after it restarts (at-least-once,
#      the export resends from its cursor), and `status` counted the failures meanwhile.
#   3. relps:// to a certificate signed by the trusted test CA works (.NET reads the trust store from SSL_CERT_FILE).
#   4. relps:// to a certificate for another name, and to one from an untrusted CA, delivers nothing (no plaintext
#      fallback); after switching back to the good collector the held entries arrive.
#   5. Vote 13: the organization's client certificate against imrelp fingerprint auth on the default GnuTLS and on the
#      OpenSSL backend: accepted when pinned, refused with no certificate or another pin, and a staged rotation.
#   6. Vote 16: plain syslog against rsyslog imudp and imtcp. udp:// trims an entry over 2 KB to one valid record; tcp://
#      keeps it whole (octet counting); an imtcp restart loses at most the batch in flight. tls:// to imtcp on GnuTLS
#      and OpenSSL: the collector's name and CA are checked, and the generated client certificate works with
#      x509/fingerprint (the pin the CLI prints for tls://) and x509/name, with refusals and a staged rotation. OpenSSL
#      imtcp (rsyslog 8.2512) checks the chain but not reliably permittedPeer: recorded as info, with s_client evidence.
# rsyslogd runs unprivileged with its own config in a temp folder. On Ubuntu its AppArmor profile only lets it read
# /etc/rsyslog*: unload that profile first (the CI job does), or run this where rsyslogd is not confined.
#
# Usage: tools/build.sh && tools/relp-interop.sh   (ports 17543-17545 and 17560-17582; override with KW_BASE, KW_RELP_BASE)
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

step "client certificate (vote 13): imrelp fingerprint auth on GnuTLS and OpenSSL"
# Each backend is a module setting, so each runs in its own rsyslogd. The pinned line is the one the CLI prints.
PEER=$($KS siem client-cert --data "$W/srv" 2>&1 | grep -o 'tls.permittedPeer=\[.*\]')
[ -n "$PEER" ] && ok "siem client-cert made the certificate and printed: $PEER" || die "siem client-cert printed no permittedPeer line"
OTHER="tls.permittedPeer=[\"SHA1:$(openssl x509 -in "$W/pki/good.pem" -noout -fingerprint -sha1 | cut -d= -f2)\"]"
SHA256="tls.permittedPeer=[\"SHA256:$(openssl x509 -in "$W/srv/tenants/default/siem-client.pem" -noout -fingerprint -sha256 | cut -d= -f2)\"]"
mkdir -p "$W/rs2" "$W/rs3"
rsconf() # FILE WORKDIR LIB GOODPORT GOODPEER BADPORT BADPEER TAG [CACERT]
{
  { printf 'global(workDirectory="%s")\n' "$2"
    [ "$3" = gnutls ] && echo 'module(load="imrelp")' || echo 'module(load="imrelp" tls.tlslib="openssl")'
    echo 'template(name="kw" type="string" string="%syslogfacility% %syslogseverity% %app-name% %msgid% %msg%\n")'
    printf 'ruleset(name="good") { action(type="omfile" file="%s/got-%s.log" template="kw") }\n' "$W" "$8"
    printf 'ruleset(name="bad")  { action(type="omfile" file="%s/got-%s-bad.log" template="kw") }\n' "$W" "$8"
    for p in "$4|$5|good" "$6|$7|bad"; do
      IFS='|' read -r port peer rs <<< "$p"
      printf 'input(type="imrelp" address="127.0.0.1" port="%s" ruleset="%s" tls="on" tls.authmode="fingerprint" %s\n' "$port" "$rs" "$peer"
      printf '      tls.cacert="%s" tls.mycert="%s/pki/good.pem" tls.myprivkey="%s/pki/good.key")\n' "${9:-$W/pki/test-ca.pem}" "$W" "$W"
    done; } > "$1"
}
RPID2=""; RPID3=""
start_rs() # CONF LOG PIDFILE PORT -> echoes the pid
{
  "$RSYSLOGD" -n -f "$1" -i "$3" >> "$2" 2>&1 & local pid=$!
  for i in $(seq 50); do listening "$4" && { echo $pid; return 0; }; sleep 0.2; done
  kill $pid 2>/dev/null; return 1
}
P_FP=$((R+6)); P_FPBAD=$((R+7)); P_OFP=$((R+8)); P_O256=$((R+9))
rsconf "$W/rs2.conf" "$W/rs2" gnutls $P_FP "$PEER" $P_FPBAD "$OTHER" fp
# librelp's OpenSSL code checks the chain even in fingerprint mode and refuses a self-signed peer ("err 18"), so the
# OpenSSL collector also lists Keyway's certificate in its CA file (what OPERATIONS.md says to do). GnuTLS needs no such step.
{ cat "$W/pki/test-ca.pem"; $KS siem client-cert --pem --data "$W/srv"; } > "$W/pki/ofp-ca.pem"
grep -q "BEGIN CERTIFICATE" "$W/pki/ofp-ca.pem" && [ "$(grep -c "BEGIN CERTIFICATE" "$W/pki/ofp-ca.pem")" = 2 ] && ok "siem client-cert --pem printed only the certificate, appended to the OpenSSL collector's CA file" || bad "failed: --pem output"
rsconf "$W/rs3.conf" "$W/rs3" openssl $P_OFP "$PEER" $P_O256 "$SHA256" ofp "$W/pki/ofp-ca.pem"
"$RSYSLOGD" -N1 -f "$W/rs2.conf" > "$W/rs2-check.txt" 2>&1 && "$RSYSLOGD" -N1 -f "$W/rs3.conf" >> "$W/rs2-check.txt" 2>&1 || { cat "$W/rs2-check.txt"; die "rsyslogd rejects the fingerprint configs"; }
RPID2=$(start_rs "$W/rs2.conf" "$W/rsyslog2.log" "$W/rs2/pid" $P_FP) && RPID3=$(start_rs "$W/rs3.conf" "$W/rsyslog3.log" "$W/rs3/pid" $P_OFP) \
  && ok "two more rsyslogd: default GnuTLS imrelp (ports $P_FP, $P_FPBAD) and OpenSSL imrelp (ports $P_OFP, $P_O256), fingerprint auth" \
  || { cat "$W/rsyslog2.log" "$W/rsyslog3.log"; die "the fingerprint rsyslogd did not start"; }
trap 'kill $RPID2 $RPID3 2>/dev/null; cleanup' EXIT
siemc() # URL: relps with the organization's client certificate
{
  printf '{ "version": 1, "siem": { "syslog": "%s", "clientCert": "generated" } }\n' "$1" > "$W/policy.json"
  $KS policy set "$W/policy.json" --data "$W/srv" > /dev/null
}
mark() { wc -l < "$1" 2>/dev/null || echo 0; }
refused() # PORT LOG WHAT MARK: Keyway counts a failure, and rsyslog logged why for that port after MARK (this attempt only)
{
  local f0=$(failures)
  tokens 900 1 >/dev/null
  for i in $(seq 200); do [ "$(failures)" -gt "$f0" ] 2>/dev/null && tail -n +"$(( $4 + 1 ))" "$2" | grep "$1" | grep -qiE "$3" && break; sleep 0.2; done
  [ "$(failures)" -gt "$f0" ] 2>/dev/null && tail -n +"$(( $4 + 1 ))" "$2" | grep "$1" | grep -qiE "$3"
}
siemc "relps://127.0.0.1:$P_FP" && tokens 31 4 && wait_count 4 30 "$W/got-fp.log" \
  && ok "default GnuTLS imrelp with fingerprint auth: our certificate accepted, 4 entries arrived" || bad "failed: GnuTLS fingerprint delivery ($(count "$W/got-fp.log") of 4)"
M=$(mark "$W/rsyslog2.log"); siem "relps://127.0.0.1:$P_FPBAD"
refused $P_FPBAD "$W/rsyslog2.log" "certificate|no peer|did not provide" "$M" && [ ! -s "$W/got-fp-bad.log" ] \
  && ok "no client certificate: GnuTLS imrelp refuses the session (logged), nothing delivered" || bad "failed: session without a client certificate was not refused"
M=$(mark "$W/rsyslog2.log"); siemc "relps://127.0.0.1:$P_FPBAD"
refused $P_FPBAD "$W/rsyslog2.log" "fingerprint|permit" "$M" && [ ! -s "$W/got-fp-bad.log" ] \
  && ok "another pinned fingerprint: refused (fingerprint error in rsyslog's log), nothing delivered" || bad "failed: wrong fingerprint was not refused"
siemc "relps://127.0.0.1:$P_OFP" && wait_count 6 60 "$W/got-fp.log" "$W/got-ofp.log" \
  && ok "OpenSSL imrelp with fingerprint auth: accepted, and the 2 held entries arrived" || bad "failed: OpenSSL fingerprint delivery ($(count "$W/got-fp.log" "$W/got-ofp.log") of 6)"
# SHA-256 pins: librelp's source compares SHA-1 only; report what this version does without failing on it.
siemc "relps://127.0.0.1:$P_O256" && tokens 950 1 >/dev/null; sleep 6
[ -s "$W/got-ofp-bad.log" ] && echo "  info SHA256 permittedPeer accepted by this librelp" || echo "  info SHA256 permittedPeer not accepted by this librelp (the CLI prints SHA1 only)"

step "staged rotation: both fingerprints pinned, then activate, no gap"
siem "relp://127.0.0.1:$P_PLAIN"   # park the export on the plain collector while rs2 restarts (ends the TLS session cleanly)
# The SHA-256 probe's entry (u950) is held if that pin was refused: let it land on the plain collector first, so the
# counts below see only this step's entries.
for i in $(seq 150); do cat "$W"/got-*.log 2>/dev/null | grep -qE 'u950([^0-9]|$)' && break; sleep 0.2; done
ROT=$($KS siem client-cert rotate --data "$W/srv" 2>&1)
BOTH=$(echo "$ROT" | grep -o 'tls.permittedPeer=\[.*\]')
echo "$ROT" | grep -q "Staged" && [ "$(echo "$BOTH" | grep -o SHA1 | wc -l)" = 2 ] && ok "rotate staged a second certificate and printed both: $BOTH" || bad "failed: rotate output ($ROT)"
kill "$RPID2" 2>/dev/null; for i in $(seq 50); do listening $P_FP || break; sleep 0.2; done
rsconf "$W/rs2.conf" "$W/rs2" gnutls $P_FP "$BOTH" $P_FPBAD "$OTHER" fp
RPID2=$(start_rs "$W/rs2.conf" "$W/rsyslog2.log" "$W/rs2/pid" $P_FP) || die "rs2 did not restart"
B0=$(count "$W/got-fp.log" "$W/got-ofp.log")
siemc "relps://127.0.0.1:$P_FP" && tokens 41 2 && wait_count $((B0 + 2)) 30 "$W/got-fp.log" "$W/got-ofp.log" \
  && ok "still the old certificate while both are pinned: delivered" || bad "failed: delivery before activate"
$KS siem client-cert activate --data "$W/srv" > /dev/null 2>&1 && tokens 43 2 && wait_count $((B0 + 4)) 30 "$W/got-fp.log" "$W/got-ofp.log" \
  && ok "after activate the new certificate is used and accepted: delivered, nothing lost" || bad "failed: delivery after activate ($(count "$W/got-fp.log" "$W/got-ofp.log") of $((B0 + 4)))"
# Unpin the old certificate, as the runbook says after activate: only the new one is accepted now.
NEW=$($KS siem client-cert --data "$W/srv" 2>&1 | grep -o 'tls.permittedPeer=\[.*\]')
siem "relp://127.0.0.1:$P_PLAIN"; kill "$RPID2" 2>/dev/null; for i in $(seq 50); do listening $P_FP || break; sleep 0.2; done
rsconf "$W/rs2.conf" "$W/rs2" gnutls $P_FP "$NEW" $P_FPBAD "$OTHER" fp
RPID2=$(start_rs "$W/rs2.conf" "$W/rsyslog2.log" "$W/rs2/pid" $P_FP) || die "rs2 did not restart"
B1=$(count "$W/got-fp.log" "$W/got-ofp.log")
[ "$NEW" != "$PEER" ] && [ "$(echo "$NEW" | grep -o SHA1 | wc -l)" = 1 ] && siemc "relps://127.0.0.1:$P_FP" && tokens 45 2 \
  && wait_count $((B1 + 2)) 30 "$W/got-fp.log" "$W/got-ofp.log" \
  && ok "old fingerprint unpinned: only the new certificate is pinned, and it is accepted" || bad "failed: delivery with only the new pin ($NEW)"
grep -q "siem.clientcert.activate" "$W/srv/audit.jsonl" && ok "create, rotate and activate are in the signed audit log" || bad "failed: activate not audited"
UNEXPECTED2=$(cat "$W/rsyslog2.log" "$W/rsyslog3.log" 2>/dev/null | grep -iE 'error|fail' | grep -vE "imrelp\[($P_FPBAD|$P_O256)\]")
[ -z "$UNEXPECTED2" ] && ok "the fingerprint collectors logged errors only on the ports meant to refuse ($P_FPBAD, $P_O256)" \
  || { echo "$UNEXPECTED2" | head -5; bad "failed: errors on the good fingerprint ports"; }
kill "$RPID2" "$RPID3" 2>/dev/null

step "syslog over UDP, TCP and TLS to rsyslog imudp and imtcp (vote 16)"
# Two more rsyslogd, one per TLS library: rs4 has imudp, plain imtcp and imtcp on GnuTLS (server-only TLS, a collector
# for another name, one from an untrusted CA, x509/fingerprint and x509/name); rs5 has imtcp on OpenSSL.
P_UDP=$((R+10)); P_TCP=$((R+11)); P_GTLS=$((R+12)); P_GNAME=$((R+13)); P_GCA=$((R+14)); P_GFP=$((R+15)); P_GFPBAD=$((R+16))
P_GXN=$((R+17)); P_GXNBAD=$((R+18)); P_OTLS=$((R+19)); P_OFPT=$((R+20)); P_OFPTBAD=$((R+21))
TPEER=$(echo "$NEW" | sed 's/^tls\.//')            # the active certificate's pin, in imtcp's form (no "tls." prefix)
OPEER=$(echo "$OTHER" | sed 's/^tls\.//')          # another certificate's pin
CNAME=$($KS siem client-cert --data "$W/srv" 2>&1 | sed -n 's/^Active: CN=//p')
# x509/name, and OpenSSL in fingerprint mode, check the chain: the collector lists Keyway's certificate as trusted.
{ cat "$W/pki/test-ca.pem"; $KS siem client-cert --pem --data "$W/srv"; } > "$W/pki/kw-ca.pem"
tin() # DRIVER PORT RULESET AUTH CAFILE CERT [PEERS] -> one imtcp TLS input
{
  printf 'input(type="imtcp" address="127.0.0.1" port="%s" ruleset="%s" streamDriver.name="%s" streamDriver.mode="1"\n' "$2" "$3" "$1"
  printf '      streamDriver.authMode="%s" streamDriver.CAFile="%s" streamDriver.CertFile="%s/pki/%s.pem" streamDriver.KeyFile="%s/pki/%s.key" %s)\n' "$4" "$5" "$W" "$6" "$W" "$6" "${7:-}"
}
rs4conf() # GFP-PEERS
{
  { printf 'global(workDirectory="%s/rs4")\nmodule(load="imudp")\nmodule(load="imtcp")\n' "$W"
    echo 'template(name="kw" type="string" string="%syslogfacility% %syslogseverity% %app-name% %msgid% %msg%\n")'
    for n in udp tcp gtls gname gca gfp gfpbad gxn gxnbad; do printf 'ruleset(name="%s") { action(type="omfile" file="%s/got-%s.log" template="kw") }\n' $n "$W" $n; done
    printf 'input(type="imudp" address="127.0.0.1" port="%s" ruleset="udp")\ninput(type="imtcp" address="127.0.0.1" port="%s" ruleset="tcp")\n' $P_UDP $P_TCP
    tin gtls $P_GTLS gtls anon "$W/pki/test-ca.pem" good
    tin gtls $P_GNAME gname anon "$W/pki/test-ca.pem" wrongname
    tin gtls $P_GCA gca anon "$W/pki/other-ca.pem" otherca
    tin gtls $P_GFP gfp x509/fingerprint "$W/pki/test-ca.pem" good "$1"
    tin gtls $P_GFPBAD gfpbad x509/fingerprint "$W/pki/test-ca.pem" good "$OPEER"
    tin gtls $P_GXN gxn x509/name "$W/pki/kw-ca.pem" good "permittedPeer=[\"$CNAME\"]"
    tin gtls $P_GXNBAD gxnbad x509/name "$W/pki/kw-ca.pem" good 'permittedPeer=["keyway-siem-nobody"]'; } > "$W/rs4.conf"
}
rs4conf "$TPEER"
{ printf 'global(workDirectory="%s/rs5")\nmodule(load="imtcp")\n' "$W"
  echo 'template(name="kw" type="string" string="%syslogfacility% %syslogseverity% %app-name% %msgid% %msg%\n")'
  for n in otls ofpt ofptbad; do printf 'ruleset(name="%s") { action(type="omfile" file="%s/got-%s.log" template="kw") }\n' $n "$W" $n; done
  tin ossl $P_OTLS otls anon "$W/pki/test-ca.pem" good
  tin ossl $P_OFPT ofpt x509/fingerprint "$W/pki/kw-ca.pem" good "$TPEER"
  tin ossl $P_OFPTBAD ofptbad x509/fingerprint "$W/pki/kw-ca.pem" good "$OPEER"; } > "$W/rs5.conf"
mkdir -p "$W/rs4" "$W/rs5"
"$RSYSLOGD" -N1 -f "$W/rs4.conf" > "$W/rs4-check.txt" 2>&1 && "$RSYSLOGD" -N1 -f "$W/rs5.conf" >> "$W/rs4-check.txt" 2>&1 || { cat "$W/rs4-check.txt" "$W/rs4.conf"; die "rsyslogd rejects the imudp/imtcp configs"; }
RPID4=$(start_rs "$W/rs4.conf" "$W/rsyslog4.log" "$W/rs4/pid" $P_GXNBAD) && RPID5=$(start_rs "$W/rs5.conf" "$W/rsyslog5.log" "$W/rs5/pid" $P_OFPTBAD) \
  && ok "two more rsyslogd: imudp, imtcp and imtcp+GnuTLS (ports $P_UDP-$P_GXNBAD), imtcp+OpenSSL (ports $P_OTLS-$P_OFPTBAD)" \
  || { cat "$W/rsyslog4.log" "$W/rsyslog5.log"; die "the imudp/imtcp rsyslogd did not start"; }
trap 'kill $RPID4 $RPID5 2>/dev/null; cleanup' EXIT
# One entry over 2 KB: an agent token with 32 tags of 63 characters.
BIGTAGS=$(for i in $(seq -w 1 32); do printf 'tag:t%s-%s,' "$i" "$(printf 'x%.0s' $(seq 59))"; done); BIGTAGS=${BIGTAGS%,}
big() { $KS token create --kind agent --tags "$BIGTAGS" --data "$W/srv" > /dev/null 2>&1; }
LONGTAG="t32-$(printf 'x%.0s' $(seq 59))"
# A line feed inside a field: the JSON body escapes it, so it can never split a record (count.py rejects any non-JSON line).
lf() { $KS token create --kind agent --site "$(printf 'lf\nsplit')" --data "$W/srv" > /dev/null 2>&1; }
refused_log() # LOG WHAT MARK: Keyway counts a failure, and the collector logged why after MARK (imtcp's lines do not name the port)
{
  local f0=$(failures)
  tokens 900 1 >/dev/null
  for i in $(seq 200); do [ "$(failures)" -gt "$f0" ] 2>/dev/null && tail -n +"$(( $3 + 1 ))" "$1" | grep -qiE "$2" && break; sleep 0.2; done
  [ "$(failures)" -gt "$f0" ] 2>/dev/null && tail -n +"$(( $3 + 1 ))" "$1" | grep -qiE "$2"
}

siem "udp://127.0.0.1:$P_UDP" && tokens 1000 5 && big && wait_count 6 30 "$W/got-udp.log" \
  && [ "$(grep -c '"truncated":true' "$W/got-udp.log")" = 1 ] && ! grep -q "$LONGTAG" "$W/got-udp.log" \
  && ok "udp:// to imudp: 6 entries, each one valid RFC 5424 record; the 2 KB+ one arrived trimmed (details dropped, \"truncated\")" \
  || bad "failed: udp delivery ($(count "$W/got-udp.log") of 6)"
siem "tcp://127.0.0.1:$P_TCP" && tokens 1010 5 && big && lf && wait_count 7 30 "$W/got-tcp.log" \
  && grep -q "$LONGTAG" "$W/got-tcp.log" && ! grep -q '"truncated"' "$W/got-tcp.log" \
  && [ "$(grep -cF '"site":"lf\nsplit"' "$W/got-tcp.log")" = 1 ] && ! grep -q "^split" "$W/got-tcp.log" \
  && ok "tcp:// to imtcp: 7 entries, each one record (octet counting), the 2 KB+ one whole, a line feed in a field escaped, not a split" || bad "failed: tcp delivery ($(count "$W/got-tcp.log") of 7)"
# TCP and TLS syslog have no application-level ack (STATUS F56): a collector that dies can take the batch in flight.
F3=$(failures)
kill "$RPID4" 2>/dev/null; wait "$RPID4" 2>/dev/null; for i in $(seq 50); do listening $P_TCP || break; sleep 0.2; done
tokens 1020 1; sleep 2; tokens 1021 1
for i in $(seq 100); do [ "$(failures)" -gt "$F3" ] 2>/dev/null && break; sleep 0.2; done
RPID4=$(start_rs "$W/rs4.conf" "$W/rsyslog4.log" "$W/rs4/pid" $P_GXNBAD) || die "rs4 did not restart"
wait_count 9 30 "$W/got-tcp.log"; GOT=$(count "$W/got-tcp.log"); LOST=$((9 - GOT))
[ "$(failures)" -gt "$F3" ] 2>/dev/null && [ "$LOST" -ge 0 ] && [ "$LOST" -le 1 ] \
  && ok "imtcp restart: $LOST of the 2 entries written meanwhile lost (at most the batch in flight, as documented), the rest resent" \
  || bad "failed: tcp after restart ($GOT of 9, failures $F3 -> $(failures))"

siem "tls://127.0.0.1:$P_GTLS" && tokens 1030 3 && wait_count 3 30 "$W/got-gtls.log" \
  && ok "tls:// to imtcp on GnuTLS (collector certificate from the trusted CA): 3 entries" || bad "failed: tls delivery ($(count "$W/got-gtls.log") of 3)"
M=$(mark "$W/server.log"); siem "tls://127.0.0.1:$P_GNAME"
refused_log "$W/server.log" "NameMismatch" "$M" && [ ! -s "$W/got-gname.log" ] \
  && ok "tls:// to a collector certificate for another name: refused (NameMismatch), nothing delivered, no plaintext" || bad "failed: tls wrong-name collector"
M=$(mark "$W/server.log"); siem "tls://127.0.0.1:$P_GCA"
refused_log "$W/server.log" "UntrustedRoot|PartialChain|ChainErrors|certificate chain" "$M" && [ ! -s "$W/got-gca.log" ] \
  && ok "tls:// to a collector certificate from an untrusted CA: refused (chain error), nothing delivered" || bad "failed: tls untrusted-CA collector"
siem "tls://127.0.0.1:$P_GTLS" && wait_count 5 60 "$W/got-gtls.log" \
  && ok "back to the good tls:// collector: the 2 held entries arrived" || bad "failed: tls held entries ($(count "$W/got-gtls.log") of 5)"

siemc "tls://127.0.0.1:$P_GFP"
OUT=$($KS siem client-cert --data "$W/srv" 2>&1)
echo "$OUT" | grep -q '^rsyslog imtcp input: streamDriver.name="gtls" streamDriver.mode="1" streamDriver.authMode="x509/fingerprint" permittedPeer=\["SHA1:' \
  && ! echo "$OUT" | grep -q '^rsyslog imrelp' && [ "$(echo "$OUT" | grep '^rsyslog imtcp' | grep -o 'permittedPeer=\[.*\]')" = "$TPEER" ] \
  && ok "for tls:// the CLI prints the imtcp line (not imrelp's), with the pin configured here" || bad "failed: CLI line for tls:// ($OUT)"
tokens 1040 2 && wait_count 2 30 "$W/got-gfp.log" \
  && ok "tls:// with the generated certificate to imtcp+GnuTLS x509/fingerprint: accepted, 2 entries" || bad "failed: imtcp fingerprint delivery ($(count "$W/got-gfp.log") of 2)"
M=$(mark "$W/rsyslog4.log"); siem "tls://127.0.0.1:$P_GFP"
refused_log "$W/rsyslog4.log" "certificate|peer" "$M" && [ "$(count "$W/got-gfp.log")" = 2 ] \
  && ok "no client certificate: imtcp x509/fingerprint refuses (logged), nothing delivered" || bad "failed: tls without a client certificate was not refused"
M=$(mark "$W/rsyslog4.log"); siemc "tls://127.0.0.1:$P_GFPBAD"
refused_log "$W/rsyslog4.log" "fingerprint|permitted|not allowed" "$M" && [ ! -s "$W/got-gfpbad.log" ] \
  && ok "another pinned fingerprint: imtcp refuses (logged), nothing delivered" || bad "failed: imtcp with another pin was not refused"
siemc "tls://127.0.0.1:$P_GXN" && tokens 1042 2 && wait_count 4 60 "$W/got-gxn.log" \
  && ok "imtcp+GnuTLS x509/name with the certificate's name ($CNAME): accepted, the 2 held and 2 new entries" || bad "failed: x509/name delivery ($(count "$W/got-gxn.log") of 4)"
M=$(mark "$W/rsyslog4.log"); siemc "tls://127.0.0.1:$P_GXNBAD"
refused_log "$W/rsyslog4.log" "name|permitted|not allowed" "$M" && [ ! -s "$W/got-gxnbad.log" ] \
  && ok "x509/name with another name: refused (logged), nothing delivered" || bad "failed: x509/name with a wrong name was not refused"

siem "tls://127.0.0.1:$P_OTLS" && tokens 1050 2 && wait_count 3 60 "$W/got-otls.log" \
  && ok "tls:// to imtcp on OpenSSL: the held entry and 2 new arrived" || bad "failed: OpenSSL tls delivery ($(count "$W/got-otls.log") of 3)"
siemc "tls://127.0.0.1:$P_OFPT" && tokens 1052 2 && wait_count 2 30 "$W/got-ofpt.log" \
  && ok "imtcp+OpenSSL x509/fingerprint (Keyway's certificate also in its CA file): accepted" || bad "failed: OpenSSL imtcp fingerprint ($(count "$W/got-ofpt.log") of 2)"
# rsyslog 8.2512's OpenSSL imtcp driver (ossl) checks the chain but not reliably permittedPeer: in x509/fingerprint mode
# it accepted Keyway's unpinned certificate in every run, and an unpinned test certificate in some runs (TLS 1.2 or 1.3,
# by timing; openssl s_client below). Keyway cannot make a collector check its own pin, so the CLI names the GnuTLS
# driver and OPERATIONS.md says why. Recorded, not
# hidden: if a later rsyslog refuses here, this step says so, and OPERATIONS.md should change.
siemc "tls://127.0.0.1:$P_OFPTBAD"; tokens 1056 1
if wait_count 1 15 "$W/got-ofptbad.log"; then
  echo "  info rsyslog's OpenSSL imtcp accepted Keyway's certificate with another one pinned (it does not reliably check permittedPeer; use gtls)"; OHELD=2
else ok "imtcp+OpenSSL with another pin: refused, nothing delivered (this rsyslog checks permittedPeer: update OPERATIONS.md)"; OHELD=3; fi
siemc "tls://127.0.0.1:$P_OFPT" && wait_count $OHELD 30 "$W/got-ofpt.log" && ok "back to the pinned OpenSSL collector: nothing lost ($OHELD entries)" \
  || bad "failed: OpenSSL collector after the other pin ($(count "$W/got-ofpt.log") of $OHELD)"
# The same with plain client certificates, on a rsyslogd with only that input: pinned, not pinned, and from another CA.
P_OISO=$((R+22))
( cd "$W/pki" && for n in cpin:test-ca cnopin:test-ca cother:other-ca; do
    c=${n%%:*}; a=${n#*:}
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$c.key" -out "$c.csr" -subj "/CN=$c" 2>/dev/null &&
    printf "extendedKeyUsage=clientAuth\nbasicConstraints=CA:FALSE\n" > "$c.ext" &&
    openssl x509 -req -in "$c.csr" -CA "$a.pem" -CAkey "$a.key" -CAcreateserial -out "$c.pem" -days 2 -extfile "$c.ext" 2>/dev/null
  done )
CPIN="permittedPeer=[\"SHA1:$(openssl x509 -in "$W/pki/cpin.pem" -noout -fingerprint -sha1 | cut -d= -f2)\"]"
{ printf 'global(workDirectory="%s/rs6")\nmodule(load="imtcp")\n' "$W"
  echo 'template(name="kw" type="string" string="%syslogfacility% %syslogseverity% %app-name% %msgid% %msg%\n")'
  printf 'ruleset(name="oiso") { action(type="omfile" file="%s/got-oiso.log" template="kw") }\n' "$W"
  tin ossl $P_OISO oiso x509/fingerprint "$W/pki/test-ca.pem" good "$CPIN"; } > "$W/rs6.conf"
mkdir -p "$W/rs6"; : > "$W/got-oiso.log"
probe() # CERT TLSVERSION -> lines the collector wrote
{
  local before=$(wc -l < "$W/got-oiso.log")
  { printf '<13>1 - - probe - - - %s %s\n' "$1" "$2"; sleep 1; } | timeout 10 openssl s_client -quiet -$2 -connect 127.0.0.1:$P_OISO \
      -cert "$W/pki/$1.pem" -key "$W/pki/$1.key" -CAfile "$W/pki/test-ca.pem" > /dev/null 2>&1
  sleep 0.5; echo $(( $(wc -l < "$W/got-oiso.log") - before ))
}
if RPID6=$(start_rs "$W/rs6.conf" "$W/rsyslog6.log" "$W/rs6/pid" $P_OISO); then
  OI=""; for c in cpin cnopin; do for v in tls1_2 tls1_3; do OI="$OI $c/$v=$(probe $c $v)"; done; done
  echo "  info OpenSSL imtcp, only cpin pinned, lines accepted:$OI"
  [ "$(probe cother tls1_3)" = 0 ] && [ "$(probe cother tls1_2)" = 0 ] \
    && ok "OpenSSL imtcp refuses a client certificate from a CA not in its CA file (TLS 1.2 and 1.3)" || bad "failed: OpenSSL imtcp accepted another CA's client certificate"
  kill "$RPID6" 2>/dev/null
else bad "failed: the single-input OpenSSL rsyslogd did not start"; cat "$W/rsyslog6.log"; fi

# Staged rotation on tls://, as for relps://: both pins on the GnuTLS fingerprint input, old then new certificate accepted.
ROT=$($KS siem client-cert rotate --data "$W/srv" 2>&1)
TBOTH=$(echo "$ROT" | grep '^rsyslog imtcp' | grep -o 'permittedPeer=\[.*\]')
siem "tls://127.0.0.1:$P_OTLS"   # park on rs5 while rs4 restarts
kill "$RPID4" 2>/dev/null; wait "$RPID4" 2>/dev/null; for i in $(seq 50); do listening $P_GFP || break; sleep 0.2; done
rs4conf "$TBOTH"; RPID4=$(start_rs "$W/rs4.conf" "$W/rsyslog4.log" "$W/rs4/pid" $P_GXNBAD) || die "rs4 did not restart"
B2=$(count "$W/got-gfp.log")
[ "$(echo "$TBOTH" | grep -o SHA1 | wc -l)" = 2 ] && siemc "tls://127.0.0.1:$P_GFP" && tokens 1060 2 && wait_count $((B2 + 2)) 30 "$W/got-gfp.log" \
  && $KS siem client-cert activate --data "$W/srv" > /dev/null 2>&1 && tokens 1062 2 && wait_count $((B2 + 4)) 30 "$W/got-gfp.log" \
  && ok "tls:// staged rotation: both pins printed in imtcp's form; the old and then the new certificate accepted" || bad "failed: tls:// rotation ($(count "$W/got-gfp.log") of $((B2 + 4)))"
kill "$RPID4" "$RPID5" 2>/dev/null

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
