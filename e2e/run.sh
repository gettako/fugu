#!/usr/bin/env bash
# Starts the stack in compose.yaml, checks the behaviour the specification asks for, removes it.
# Needs docker, curl and python3. KEEP=1 leaves the stack running.
set -euo pipefail
cd "$(dirname "$0")"

dc() { docker compose -f compose.yaml "$@"; }
tmp=$(mktemp -d)
cp policy.json "$tmp/policy.json"
finish() {
  cat "$tmp/policy.json" >policy.json
  rm -rf "$tmp"
  [ -n "${KEEP:-}" ] || dc down --volumes --timeout 1 >/dev/null 2>&1
}
trap finish EXIT

# code <host> <path> [curl arguments]
code() {
  local host=$1 path=$2
  shift 2
  curl -s -o /dev/null -m 30 -w '%{http_code}' -H "Host: $host.test" -A 'Mozilla/5.0 (X11; Linux x86_64)' \
    -H 'Accept: text/html' --path-as-is "$@" "http://127.0.0.1:18480$path" || true
}
failures=0
check() { # check <what> <expected, a regular expression> <actual>
  if [[ $3 =~ ^($2)$ ]]; then
    echo "ok    $1"
  else
    echo "FAIL  $1: expected $2, got $3"
    failures=$((failures + 1))
  fi
}
until_code() { # until_code <seconds> <expected> <code arguments>
  local end=$((SECONDS + $1)) want=$2
  shift 2
  while [ "$(code "$@")" != "$want" ]; do
    [ $SECONDS -lt $end ] || return 1
    sleep 0.2
  done
}
policy() { # policy <Python that changes s, the settings of a service> <service>; the file stays the same one
  python3 -c "
import json, sys
policy = json.load(open(sys.argv[1]))
s = policy['services'][sys.argv[2]]
$1
print(json.dumps(policy))" "$tmp/policy.json" "$2" >"$tmp/changed.json"
  cat "$tmp/changed.json" >policy.json
  dc kill -s HUP fugu >/dev/null 2>&1
  sleep 0.5
}
events() { dc logs --no-log-prefix fugu; }
memory() { docker stats --no-stream --format '{{.MemUsage}}' "$(dc ps -q fugu)"; }

dc up -d --build --quiet-pull 2>&1 | tail -1
until_code 300 403 standard /.env || { echo "the stack did not start"; dc logs --tail 30 crowdsec; exit 1; }
until_code 60 403 strict "/?id=1'%20OR%20'1'='1" || { echo "strict did not start"; exit 1; }
sqli="/?id=1'%20OR%20'1'='1"

echo "== verdicts"
check "an ordinary request passes" 200 "$(code standard /products/42?ref=home)"
check "a virtual patch blocks" 403 "$(code standard /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php)"
check "CRS blocks on strict" 403 "$(code strict "$sqli")"
check "CRS only reports in monitor mode" 200 "$(code monitor "$sqli")"
check "a visitor cannot pick another service" 403 "$(code strict "$sqli" -H 'X-Fugu-Service: monitor')"
check "an upgrade header does not hide a body" 403 \
  "$(code strict / -H 'Connection: Upgrade' -H 'Upgrade: websocket' --data "q=1' UNION SELECT password FROM users--")"

code strict "$sqli&token=hunter2" >/dev/null
check "the log keeps the attack" 1 "$(events | grep -c "\"query\":\"id=1'%20OR%20'1'='1&token=\*\*\*\"")"
check "and not the token" 0 "$(events | grep -c hunter2)"

echo "== exclusions"
check "an excluded CRS rule no longer blocks its path" 200 "$(code strict "/notes/1${sqli#/}")"
check "the same request elsewhere is blocked" 403 "$(code strict "/login${sqli#/}")"
check "an excluded virtual patch no longer blocks its path" 200 "$(code strict /env/.env)"
check "other rules still apply to the path" 403 "$(code strict "/notes/1?f=../../../../etc/passwd")"
check "another service is not affected" 403 "$(code standard /env/.env)"
check "a visitor cannot exclude a rule" 403 "$(code strict "/login${sqli#/}" -H 'X-Fugu-Exclude: native_rule:942100')"
for path in '/notes/../login' '/notes/%2e%2e/login' '/notes/..%2flogin' '/notes/..;/login'; do
  check "$path does not borrow the exclusion" "4.." "$(code strict "$path${sqli#/}")"
done

attack="1' OR '1'='1"
form() { code strict "$1" --data-urlencode "$2=$attack" --data-urlencode "id=${3:-1}"; }
json() { code strict /edit -H 'Content-Type: application/json' --data "{\"$1\": \"$attack\"}"; }
check "a field without its rule may hold SQL" 200 "$(form /edit text)"
check "another field may not" 403 "$(form /edit body)"
check "nor another field next to it" 403 "$(form /edit text "$attack")"
check "nor the field on another page" 403 "$(form /login text)"
check "other rules still apply to the field" 403 "$(code strict /edit --data-urlencode 'text=<script>alert(1)</script>')"
check "nor a rule without an exclusion in the field" 403 \
  "$(code strict /edit --data-urlencode "text=1' UNION SELECT password FROM users--")"
check "a field of a JSON body" "200 403" "$(json text) $(json body)"

code standard "/?wait=65s" -m 100 >"$tmp/slow" & # ends at about the same time as the ban below
slow=$!

echo "== bans"
for _ in $(seq 9); do code banning /.env >/dev/null; done
check "nine attacks do not ban" 200 "$(code banning /)"
code banning /.env >/dev/null
check "the tenth bans the address" 403 "$(code banning /)"
check "a forged address does not escape the ban" 403 "$(code banning / -H 'X-Forwarded-For: 192.0.2.9')"
check "another service stays open" 200 "$(code standard /)"
until_code 70 200 banning / && over=yes || over=no
check "the ban ends" yes "$over"
wait $slow
check "an answer may take 65 seconds to begin" 200 "$(cat "$tmp/slow")"
check "the ban is logged once" 1 "$(events | grep -c '"action":"banned"' || true)"

address=$(events | grep '"action":"banned"' | sed 's/.*"client_ip":"\([^"]*\)".*/\1/')
policy "s['bans'] = [{'id': '01E2E', 'address': '$address', 'until': 4102444800}]" standard
check "the policy bans an address" 403 "$(code standard /)"
check "another service stays open" 200 "$(code banning /)"
dc restart --timeout 5 fugu >/dev/null 2>&1
sleep 2
check "the ban holds after a restart" 403 "$(code standard /)"
policy "pass" standard
check "and ends when it leaves the policy" 200 "$(code standard /)"
for _ in $(seq 10); do code banning /.env >/dev/null; done
sleep 0.5
check "banned again" 403 "$(code banning /)"
policy "s['lifted'] = ['$(events | grep '"action":"banned"' | tail -1 | sed 's/.*"id":"\([^"]*\)".*/\1/')']" banning
check "lifting ends a ban that Fugu began" 200 "$(code banning /)"

echo "== check times"
code standard / >/dev/null
sleep 0.5
check "the times of all checks are logged" "[1-9][0-9]*" \
  "$(events | grep -cE '"action":"checks","service":"standard","took_ms":\[\[[0-9]+,[0-9]+\]' || true)"

echo "== rules in events"
sleep 0.5
named() { events | grep -c "\"action\":\"$1\".*\"rules\":\[{\"name\":\"$2\",\"variables\":\[\"$3\"\]}\]" || true; }
check "a virtual patch is named" "[1-9][0-9]*" "$(named blocked crowdsecurity/vpatch-env-access REQUEST_FILENAME)"
check "a CRS rule is named, without its bookkeeping" "[1-9][0-9]*" "$(named blocked native_rule:942100 ARGS.id)"
check "a rule is named in monitor mode" "[1-9][0-9]*" "$(named would_block native_rule:942100 ARGS.id)"
code strict / --data "my password is hunter2' UNION SELECT password FROM users--" >/dev/null
sleep 0.5
check "a body that poses as a name stays out of the log" 0 "$(events | grep -c hunter2 || true)"

echo "== trying strict"
tried() { events | grep '"service":"trying"' | grep -c "\"action\":\"$1\".*$2" || true; }
for _ in $(seq 12); do code trying "$sqli" >/dev/null; done
check "what only strict finds passes, and bans nobody" 200 "$(code trying "$sqli")"
check "a known hole is still blocked" 403 "$(code trying /.env)"
check "an honest request passes" 200 "$(code trying /products/42)"
sleep 1
check "the log says what strict would refuse" 13 "$(tried strict_would_block native_rule:942100)"
check "and nothing about the others" 13 "$(tried 'strict_[a-z_]*' '')"

echo "== repeated attacks"
check "a repeated attack is still blocked" "403 403" "$(code standard /repeat/.env) $(code standard /repeat/.env)"
sleep 0.5
repeat() { events | grep '"path":"/repeat/.env"' | grep '"rules":\[{"name":"crowdsecurity/vpatch-env-access"' | grep -c "$1" || true; }
check "both are logged with their rule" 2 "$(repeat '"action":"blocked"')"
check "only the first asked the engine" 1 "$(repeat '"engine_ms"')"

echo "== bodies"
head -c 200000000 /dev/zero >"$tmp/big"
check "a 200 MB upload passes" 200 \
  "$(code standard /upload -T "$tmp/big" -X POST -H 'Content-Type: application/octet-stream')"
check "a large upload to a blocked path gets the block page" 403 \
  "$(code standard /.env -T "$tmp/big" -X POST -H 'Content-Type: application/octet-stream')"
echo "      memory after the uploads: $(memory)"

echo "== honest requests"
for method in PUT PATCH DELETE; do
  check "$method passes on strict" 200 "$(code strict /api/1 -X $method -H 'Content-Type: application/json' --data '{"a":1}')"
  check "an attack with $method is blocked" 403 "$(code strict /api/1 -X $method --data "q=1' UNION SELECT password FROM users--")"
done
python3 - "$tmp" <<'PY'
import json, sys
open(sys.argv[1] + "/fields", "w").write(json.dumps([{"id": i, "name": "P", "price": i} for i in range(3000)]))
PY
json='Content-Type: application/json'
check "9,000 fields pass" 200 "$(code standard /api -H "$json" --data-binary "@$tmp/fields")"
# 503 when a slow machine needs more than the 150 ms for a verdict. Both refuse.
python3 -c 'print("[" + ",".join(["1"] * 1100) + "]")' >"$tmp/many"
check "strict refuses 1,100 fields" "403|503" "$(code strict /api -H "$json" --data-binary "@$tmp/many")"
check "strict refuses long text" 413 "$(code strict /api -H "$json" --data-binary "@$tmp/fields")"
head -c 100000 /dev/urandom >"$tmp/photo.png"
check "strict takes a larger file" 200 "$(code strict /upload -F "file=@$tmp/photo.png;type=image/png")"
python3 -c 'print("[" + ",".join(["1"] * 11000) + "]")' >"$tmp/too-many"
check "11,000 fields are refused" 403 "$(code standard /api -H "$json" --data-binary "@$tmp/too-many")"

echo "== unfinished uploads"
cat >"$tmp/hold.py" <<'PY'
import socket, subprocess, sys
head = b"POST / HTTP/1.1\r\nHost: standard.test\r\nUser-Agent: Mozilla/5.0\r\nContent-Length: 200000\r\n\r\n"
held = []
for _ in range(800):
    s = socket.create_connection(("127.0.0.1", 18480), timeout=5)
    s.sendall(head + b"a" * 130000)
    held.append(s)
# It rises for about a second, until the uploads without a place are refused. Without a limit the
# 100 MB would stay for a minute.
for _ in range(5):
    used = subprocess.check_output(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", sys.argv[1]], text=True)
    amount, unit = used.split("/")[0].strip()[:-3], used.split("/")[0].strip()[-3:]
    if unit == "KiB" or unit == "MiB" and float(amount) < 25:
        used = "bounded"
        break
print(used)
PY
check "800 from one address do not fill the memory" bounded "$(python3 "$tmp/hold.py" "$(dc ps -q fugu)")"
check "small requests still pass" 200 "$(code standard /)"
until_code 10 200 standard / --data a=b && back=yes || back=no
check "uploads pass again afterwards" yes "$back"

echo "== websocket"
cat >"$tmp/ws.py" <<'PY'
import os, socket, sys
s = socket.create_connection(("127.0.0.1", 18480), timeout=5)
s.sendall(f"GET {sys.argv[1]} HTTP/1.1\r\nHost: standard.test\r\nUser-Agent: Mozilla/5.0\r\n"
          "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
          "Sec-WebSocket-Version: 13\r\n\r\n".encode())
status = s.recv(4096).split(b" ")[1].decode()
if status == "101":
    mask = os.urandom(4)
    s.sendall(bytes([0x81, 0x84]) + mask + bytes(b ^ mask[i] for i, b in enumerate(b"halo")))
    status += " " + s.recv(64)[2:].decode()
print(status)
PY
check "a websocket echoes" "101 halo" "$(python3 "$tmp/ws.py" /echo)"
check "a websocket to a blocked path is refused" 403 "$(python3 "$tmp/ws.py" /.env)"

echo "== padding under load"
python3 - "$tmp/padded" <<'PY'
import json, sys
items = [{"id": i, "name": f"Produk {i}", "desc": "Kemeja batik lengan panjang.", "tags": ["batik", "pria"]} for i in range(150)]
json.dump({"items": items, "q": "1' UNION SELECT password FROM users--"}, open(sys.argv[1], "w"))
PY
codes=$(seq 100 | xargs -P 20 -I{} curl -s -o /dev/null -m 30 -w '%{http_code}\n' -H 'Host: strict.test' \
  -H 'Content-Type: application/json' --data-binary "@$tmp/padded" http://127.0.0.1:18480/ | sort | uniq -c | xargs)
echo "      count and code: $codes"
check "no padded injection passes" "[0-9]+ (403|503)( [0-9]+ 503)?" "$codes"

echo "== engine down"
outages() { events | grep -c '"action":"engine_down","detail":"standard"' || true; }
before=$(outages) # one at the start is normal, CrowdSec is slower to start than Fugu
dc stop --timeout 1 crowdsec >/dev/null 2>&1
codes=$(for _ in $(seq 20); do code standard /; echo; done | sort | uniq -c | xargs)
check "requests pass while the engine is down" "20 200" "$codes"
codes=$(for _ in $(seq 20); do code closed /; echo; done | sort | uniq -c | xargs)
check "fail closed refuses while the engine is down" "20 503" "$codes"
dc start crowdsec >/dev/null 2>&1 # it checks all its rules online before it answers, which took up to 94 s
until_code 300 403 standard /.env && back=yes || back=no
check "blocking resumes when the engine is back" yes "$back"
check "fail closed answers again" 200 "$(code closed /)"
check "the outage is logged once" 1 "$(($(outages) - before))"

echo "== fugu is too busy to answer"
dc pause fugu >/dev/null 2>&1
sleep 4
code standard /.env >"$tmp/busy" &
sleep 1
dc unpause fugu >/dev/null 2>&1
wait $!
check "an attack waits and does not go around" 403 "$(cat "$tmp/busy")"

echo "== fugu hangs"
dc pause fugu >/dev/null 2>&1
sleep 13
check "new requests fall back" 200 "$(code standard /)"
check "fail closed stays closed" 503 "$(code closed /)"
dc unpause fugu >/dev/null 2>&1
until_code 10 403 standard /.env && back=yes || back=no
check "traffic returns to fugu" yes "$back"

echo "== fugu dies"
dc kill fugu >/dev/null 2>&1
start=$(date +%s%N)
until_code 5 200 standard / && back=yes || back=no
check "traffic falls back" yes "$back"
echo "      after $((($(date +%s%N) - start) / 1000000)) ms"
sleep 2
check "fail closed gives 503" 503 "$(code closed /)"
dc start fugu >/dev/null 2>&1
until_code 5 403 standard /.env && back=yes || back=no
check "traffic returns to fugu within 5 s" yes "$back"

echo "== fugu stops cleanly"
: >"$tmp/codes"
(while [ ! -e "$tmp/stop" ]; do code standard / >>"$tmp/codes"; echo >>"$tmp/codes"; done) &
sleep 0.5
dc stop fugu >/dev/null 2>&1
touch "$tmp/stop"
wait $!
check "no request fails during a stop" 200 "$(sort -u "$tmp/codes" | xargs)"

echo
[ $failures -eq 0 ] || { echo "$failures checks failed"; exit 1; }
echo "all checks passed"
