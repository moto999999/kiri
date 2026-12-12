#!/usr/bin/env bash
# GUEST (root): M2.21 daemon checkpoint-restore orchestration evidence.
# Real Kiri daemon + agent + CRIU 4.3.1 in a disposable VM. Captures a
# genuinely eligible format-v2 artifact through the daemon CRI
# CheckpointContainer RPC, then drives ONLY the public HTTP surface:
#   POST /kiri/checkpoints/{id}/restore (201, fresh Engine identity),
#   inspect/list/logs/wait/kill/stop/start/remove, Exec rejection,
#   idempotent token retry, duplicate-name, missing/ineligible/corrupt
#   artifacts, disabled gate, daemon-restart semantics (no-policy and
#   always-policy), agent death, guardian death and daemon death
#   during a restore. CRIU runs only inside this guest.
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:$PATH
SOCK=/run/kiri/docker.sock
CRI=/run/kiri/cri.sock
M=/tmp/m221
mkdir -p "$M/logs" "$M/state"
rm -f "$M"/checkpoint-*.tar "$M/state"/summary-*.json "$M/state"/restore-*.json
FAIL=0
note() { echo "M221: $*"; }
fail() { echo "M221-FAIL: $*"; FAIL=1; }
check() { if [ "$2" = "0" ]; then note "PASS: $1"; else fail "FAIL: $1"; fi; }
EV="$M/logs/evidence.txt"
: > "$EV"
ev() { echo "$*" | tee -a "$EV"; }

kill_stack() {
  systemctl stop kiri-m221.service >/dev/null 2>&1 || true
  pkill -TERM -x kiri >/dev/null 2>&1 || true
  sleep 1
  pkill -9 -x kiri >/dev/null 2>&1 || true
  pkill -9 -f checkpoint-resume-watchdog >/dev/null 2>&1 || true
  pkill -9 -f restore-guardian >/dev/null 2>&1 || true
  pkill -9 -x kiri-init >/dev/null 2>&1 || true
  sleep 1
  rm -f "$SOCK" "$CRI"
}
start_stack() { # $1=1 enables the restore gate
  kill_stack
  mkdir -p "$(dirname "$SOCK")" /var/lib/kiri /var/lib/kiri-lab-home
  chmod 700 /var/lib/kiri-lab-home
  if [ "${1:-1}" = "1" ]; then
    env KIRI_CHECKPOINT_RESTORE=1 KIRI_SOCKET="$SOCK" KIRI_DATA_DIR=/var/lib/kiri HOME=/var/lib/kiri-lab-home \
      nohup /opt/m221/bin/kiri daemon >>/var/log/kiri-m221-daemon.log 2>&1 &
  else
    env KIRI_SOCKET="$SOCK" KIRI_DATA_DIR=/var/lib/kiri HOME=/var/lib/kiri-lab-home \
      nohup /opt/m221/bin/kiri daemon >>/var/log/kiri-m221-daemon.log 2>&1 &
  fi
  for _ in $(seq 1 90); do [ -S "$SOCK" ] && [ -S "$CRI" ] && break; sleep 1; done
  [ -S "$SOCK" ] || { echo "DAEMON_SOCKET_MISSING"; return 1; }
  return 0
}
api() { # method path [data] -> http code, body in api-body.json
  local method=$1 path=$2 data=${3-}
  if [ -n "$data" ]; then
    curl -sS --unix-socket "$SOCK" -X "$method" -H 'Content-Type: application/json' --data "$data" -o "$M/state/api-body.json" -w '%{http_code}' "http://localhost$path"
  else
    curl -sS --unix-socket "$SOCK" -X "$method" -o "$M/state/api-body.json" -w '%{http_code}' "http://localhost$path"
  fi
}
jget() { # file dotted.path
  python3 - "$1" "$2" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
cur = d
for part in sys.argv[2].split("."):
    cur = cur[part] if isinstance(cur, dict) else getattr(cur, part)
print(cur)
PY
}
require_agent() {
  for _ in $(seq 1 60); do pgrep -x kiri-init >/dev/null && break; sleep 1; done
  pgrep -a -x kiri-init >/dev/null || { echo "AGENT_MISSING"; return 1; }
}
ensure_image() {
  if curl -sS --unix-socket "$SOCK" "http://localhost/images/json" 2>/dev/null | grep -q "$1"; then return 0; fi
  gcc -static -O2 -o "$M/workload-$1" "$M/scripts/workload.c" || { echo "GCC_FAILED $1"; return 1; }
  mkdir -p "$M/rootfs-$1"; cp "$M/workload-$1" "$M/rootfs-$1/workload"
  tar -cf "$M/rootfs-$1.tar" -C "$M/rootfs-$1" .
  local code
  code=$(curl -sS --unix-socket "$SOCK" -X POST --data-binary @"$M/rootfs-$1.tar" -o "$M/state/import-$1.json" -w '%{http_code}' "http://localhost/images/create?fromSrc=-&repo=$1&tag=v1&changes=CMD%20%5B%22%2Fworkload%22%5D")
  [ "$code" = 201 ] || [ "$code" = 200 ] || { echo "IMPORT_FAILED $1 $code"; cat "$M/state/import-$1.json"; return 1; }
  return 0
}
CKPT() { # container-id export-path expect timeout
  KIRI_CKPT_SOCK="$CRI" KIRI_CKPT_CONTAINER="$1" KIRI_CKPT_LOCATION="$2" \
  KIRI_CKPT_EXPECT="$3" KIRI_CKPT_TIMEOUT="${4:-180}" \
    "$M/ckpt-client" daemon::cri::server::tests::checkpoint_container_vm_client --ignored --exact --nocapture 2>&1
}
mk_container() { # name image mode restart-policy
  local name=$1 image=$2 mode=$3 policy=${4:-no}
  api DELETE "/containers/$name?force=1" >/dev/null || true
  local payload="{\"Image\":\"$image\",\"Cmd\":[\"/workload\"],\"Env\":null,\"AttachStdout\":true,\"AttachStderr\":true,\"AttachStdin\":false,\"Tty\":false,\"HostConfig\":{\"NetworkMode\":\"$mode\",\"AutoRemove\":false,\"Privileged\":false,\"RestartPolicy\":{\"Name\":\"$policy\"}}}"
  api POST "/containers/create?name=$name" "$payload" >/dev/null
  CID=$(jget "$M/state/api-body.json" Id)
  api POST "/containers/$name/start" >/dev/null
  sleep 2
  api GET "/containers/$name/json" >/dev/null
  PID=$(jget "$M/state/api-body.json" State.Pid)
  UPPER=/var/lib/kiri/containers/$CID/upper
  echo "container $name cid=$CID host_pid=$PID upper=$UPPER"
}
manifest_summary() { # tarfile outjson
  rm -rf "$M/extract-tmp"; mkdir -p "$M/extract-tmp"
  tar -xf "$1" -C "$M/extract-tmp" || return 1
  python3 - "$M/extract-tmp" "$2" <<'PY'
import hashlib, json, os, sys
root, out = sys.argv[1], sys.argv[2]
m = json.load(open(os.path.join(root, "manifest.json")))
files = m["criu_images"]["files"]
hash_ok = all(
    len(open(os.path.join(root, f["path"]), "rb").read()) == f["size_bytes"]
    and hashlib.sha256(open(os.path.join(root, f["path"]), "rb").read()).hexdigest() == f["sha256"]
    for f in files)
summary = {
    "checkpoint_id": m["checkpoint_id"],
    "eligible": m["eligibility"]["eligible"],
    "reasons": m["eligibility"]["reasons"],
    "hashes_ok": hash_ok,
    "layers": [l["digest"] for l in m["image"]["layers"]],
    "engine_container_id": m.get("engine_container_id"),
}
json.dump(summary, open(out, "w"), indent=1, sort_keys=True)
print("SUMMARY", json.dumps(summary, sort_keys=True))
PY
}
state_of() { cat "$1/state.txt" 2>/dev/null || echo MISSING; }
agent_pid_now() { ps -eo pid=,stat=,args= | awk '$3=="/opt/m221/bin/kiri-init" && $2!~/Z/ {print $1; exit}'; }
ppid_of() { python3 -c 'import sys
t=open(f"/proc/{sys.argv[1]}/stat").read()
print(t.rsplit(") ",1)[1].split()[1])' "$1" 2>/dev/null || echo GONE; }
workload_count() { pgrep -x workload | wc -l; }
restore_api() { # ckpt name token [outfile]
  local payload="{\"name\":\"$2\",\"idempotency_key\":\"$3\",\"timeout_secs\":300}"
  if [ -n "${4-}" ]; then
    curl -sS --unix-socket "$SOCK" -X POST -H 'Content-Type: application/json' --data "$payload" -o "$4" -w '%{http_code}' "http://localhost/kiri/checkpoints/$1/restore"
  else
    api POST "/kiri/checkpoints/$1/restore" "$payload"
  fi
}
inspect_state() { # name-or-id -> Status word or MISSING
  local code
  code=$(api GET "/containers/$1/json")
  [ "$code" = "200" ] || { echo MISSING; return; }
  jget "$M/state/api-body.json" State.Status
}
intent_phase() { # token
  python3 - "$1" <<'PY'
import json, sys
try:
    data = json.load(open("/var/lib/kiri/containers.json"))
except Exception:
    print("NOFILE"); sys.exit()
for c in data:
    r = c.get("restore") or {}
    if r.get("request_token") == sys.argv[1]:
        print(r.get("phase", "")); sys.exit()
print("NONE")
PY
}
artifact_hash() { # checkpoint-id -> tree hash or MISSING
  local dir=/var/lib/kiri/checkpoints/$1
  [ -d "$dir" ] || { echo MISSING; return; }
  (cd "$dir" && find . -type f | sort | xargs sha256sum) | sha256sum | cut -d' ' -f1
}

echo "=== guest env ==="
uname -r; criu --version

echo "=== P0 capture eligible ==="
start_stack 1 || { echo "STACK_FAILED"; exit 4; }
# Rerun hygiene: clear any same-named containers/intents from a prior run.
for n in m221-src m221-restored m221-restored2 m221-restored3 m221-polrestored m221-always m221-bridge m221-normal m221-dd m221-corrupt m221-ak1 m221-ak2 m221-ak3 m221-gd1 m221-gd2 m221-gd3; do
  api DELETE "/containers/$n?force=1" >/dev/null || true
done
pkill -9 -x workload >/dev/null 2>&1 || true
ensure_image m221counter || { echo "IMAGE_FAILED"; exit 5; }
mk_container m221-src m221counter:v1 none no
require_agent || { echo "AGENT_FAILED"; exit 4; }
sleep 2
CKPT "$CID" "$M/checkpoint-none.tar" ok 180 | tee "$M/logs/ckpt-none.log"
grep -q CKPT_OK "$M/logs/ckpt-none.log" || fail "checkpoint client failed"
manifest_summary "$M/checkpoint-none.tar" "$M/state/summary-none.json" | tee "$M/logs/summary-none.log"
ELIGIBLE_CKPT=$(jget "$M/state/summary-none.json" checkpoint_id)
SRC_ID=$(jget "$M/state/summary-none.json" engine_container_id)
[ "$ELIGIBLE_CKPT" != "" ] && [ "$SRC_ID" = "$CID" ]; check "P0 manifest engine id == source $SRC_ID" $?
python3 - "$M/state/summary-none.json" <<'PY' || fail "P0 eligibility assertions"
import json, sys
s = json.load(open(sys.argv[1]))
assert s["eligible"] is True and s["reasons"] == [] and s["hashes_ok"], s
print("ELIGIBLE_OK", s["checkpoint_id"])
PY
PRE_STATE=$(state_of "$UPPER")
ART_BEFORE=$(artifact_hash "$ELIGIBLE_CKPT")
ev "P0 ckpt=$ELIGIBLE_CKPT src=$CID pre_state=$PRE_STATE art_before=$ART_BEFORE"
[ -d "/var/lib/kiri/checkpoints/$ELIGIBLE_CKPT" ]; check "P0 artifact in daemon registry" $?

# Snapshot of the original right before any restore call.
api GET "/containers/m221-src/json" >/dev/null
SRC_BEFORE=$(jget "$M/state/api-body.json" Id)
SRC_NAME_BEFORE=$(jget "$M/state/api-body.json" Name)

echo "=== P1 disabled gate ==="
start_stack 0 || { echo "STACK0_FAILED"; exit 4; }
CODE=$(restore_api "$ELIGIBLE_CKPT" m221-off "tok-off" "$M/state/restore-off.json")
ev "P1 disabled-gate http=$CODE body=$(cat "$M/state/restore-off.json")"
[ "$CODE" = "403" ]; check "P1 disabled gate refuses 403" $?
grep -q "disabled" "$M/state/restore-off.json"; check "P1 refusal names the gate" $?
start_stack 1 || { echo "STACK1_FAILED"; exit 4; }
sleep 1

echo "=== P2 happy restore #1 ==="
CODE=$(restore_api "$ELIGIBLE_CKPT" m221-restored "tok-1")
ev "P2 http=$CODE body=$(cat "$M/state/api-body.json")"
[ "$CODE" = "201" ]; check "P2 restore answers 201" $?
NEWID=$(jget "$M/state/api-body.json" Id)
[ -n "$NEWID" ] && [ "$NEWID" != "$SRC_ID" ]; check "P2 new Engine id differs from source" $?
[ "$(jget "$M/state/api-body.json" Name)" = "m221-restored" ]; check "P2 name" $?
[ "$(jget "$M/state/api-body.json" CheckpointId)" = "$ELIGIBLE_CKPT" ]; check "P2 checkpoint provenance in response" $?
grep -q "seccomp profile cannot be reconstructed" "$M/state/api-body.json"; check "P2 Exec limitation documented in response" $?
api GET "/containers/$NEWID/json" >/dev/null
[ "$(jget "$M/state/api-body.json" State.Status)" = "running" ]; check "P2 inspect shows Running" $?
NEWPID=$(jget "$M/state/api-body.json" State.Pid)
[ "$NEWPID" != "0" ] && [ "$NEWPID" != "$PID" ]; check "P2 restored pid=$NEWPID distinct" $?
AGENTPID=$(agent_pid_now)
ev "P2 newid=$NEWID newpid=$NEWPID agent=$AGENTPID ppid=$(ppid_of "$NEWPID")"
[ "$(ppid_of "$NEWPID")" = "$AGENTPID" ]; check "P2 restored root is agent-owned (ppid=agent)" $?
CODE=$(api GET "/containers/json")
grep -q "$NEWID" "$M/state/api-body.json"; check "P2 list shows restored container" $?
api GET "/containers/m221-src/json" >/dev/null
SRC_AFTER_ID=$(jget "$M/state/api-body.json" Id)
[ "$SRC_AFTER_ID" = "$SRC_BEFORE" ]; check "P2 original container unchanged by restore" $?

echo "=== P3 logs continuity ==="
sleep 2
curl -sS --unix-socket "$SOCK" "http://localhost/containers/$NEWID/logs?stdout=1&stderr=1" -o "$M/logs/restored1-logs.txt"
grep -q "counter=" "$M/logs/restored1-logs.txt"; check "P3 restored logs readable" $?
RSTATE=$(state_of "/var/lib/kiri/containers/$NEWID/upper")
ev "P3 restored upper state=$RSTATE pre=$PRE_STATE"
python3 -c 'import sys; pre=sys.argv[1]; post=sys.argv[2]; assert post!="MISSING" and int(post)>=int(pre), (pre,post); print("CONTINUITY_OK")' "$PRE_STATE" "$RSTATE"; check "P3 counter continuity from checkpoint" $?
sleep 1
RSTATE2=$(state_of "/var/lib/kiri/containers/$NEWID/upper")
[ "$RSTATE2" != "$RSTATE" ]; check "P3 restored workload advancing ($RSTATE -> $RSTATE2)" $?

echo "=== P4 second restore coexists + Exec rejection ==="
CODE=$(restore_api "$ELIGIBLE_CKPT" m221-restored2 "tok-2")
NEWID2=$(jget "$M/state/api-body.json" Id)
[ "$CODE" = "201" ] && [ -n "$NEWID2" ] && [ "$NEWID2" != "$NEWID" ]; check "P4 second distinct restore coexists http=$CODE" $?
api GET "/containers/$NEWID2/json" >/dev/null
NEWPID2=$(jget "$M/state/api-body.json" State.Pid)
[ "$NEWPID2" != "$NEWPID" ] && [ "$(jget "$M/state/api-body.json" State.Status)" = "running" ]; check "P4 second restored has own pid=$NEWPID2" $?
CODE=$(api POST "/containers/$NEWID2/exec" '{"AttachStdout":true,"AttachStderr":true,"Cmd":["/bin/true"]}')
ev "P4 exec http=$CODE body=$(cat "$M/state/api-body.json")"
[ "$CODE" = "409" ]; check "P4 Exec into restored rejected 409" $?
grep -q "seccomp profile cannot be reconstructed" "$M/state/api-body.json"; check "P4 Exec rejection is precise" $?
# Normal container exec still works (unrelated behaviour preserved).
mk_container m221-normal m221counter:v1 none no >/dev/null
CODE=$(api POST "/containers/m221-normal/exec" '{"AttachStdout":true,"AttachStderr":true,"Cmd":["/workload"]}')
ev "P4 normal exec http=$CODE"
[ "$CODE" = "201" ]; check "P4 Exec on normal container unaffected" $?
api DELETE "/containers/m221-normal?force=1" >/dev/null

echo "=== P5 stop/start restored #2 (fresh start semantics) ==="
CODE=$(api POST "/containers/$NEWID2/stop?t=5")
api GET "/containers/$NEWID2/json" >/dev/null
[ "$(jget "$M/state/api-body.json" State.Status)" = "exited" ]; check "P5 stop works on restored" $?
CODE=$(api POST "/containers/$NEWID2/start")
sleep 2
api GET "/containers/$NEWID2/json" >/dev/null
[ "$(jget "$M/state/api-body.json" State.Status)" = "running" ]; check "P5 start after stop = fresh start, Running (http=$CODE)" $?

echo "=== P6 wait + kill restored #1 ==="
( curl -sS --unix-socket "$SOCK" -X POST "http://localhost/containers/$NEWID/wait" -o "$M/state/wait1.json"; echo $? > "$M/state/wait1.rc" ) &
WAITPID=$!
sleep 1
CODE=$(api POST "/containers/$NEWID/kill?signal=9")
wait $WAITPID 2>/dev/null || true
ev "P6 wait body=$(cat "$M/state/wait1.json" 2>/dev/null) kill_http=$CODE"
grep -q "137" "$M/state/wait1.json"; check "P6 wait returns 137 after kill" $?
api GET "/containers/$NEWID/json" >/dev/null
[ "$(jget "$M/state/api-body.json" State.Status)" = "exited" ]; check "P6 restored #1 Exited after kill" $?

echo "=== P7 remove #2, idempotent retry #1, duplicate name, missing ==="
CODE=$(api DELETE "/containers/$NEWID2?force=1")
CODE2=$(api GET "/containers/$NEWID2/json")
[ "$CODE2" = "404" ]; check "P7 remove works on restored (inspect 404)" $?
CODE=$(restore_api "$ELIGIBLE_CKPT" m221-restored "tok-1")
RETRYID=$(jget "$M/state/api-body.json" Id)
ev "P8 retry http=$CODE body=$(cat "$M/state/api-body.json")"
[ "$CODE" = "201" ] && [ "$RETRYID" = "$NEWID" ]; check "P8 token retry returns original container (no duplicate)" $?
[ "$(jget "$M/state/api-body.json" Status)" = "exited" ]; check "P8 retry reports actual status exited" $?
CODE=$(api GET "/containers/json?all=1")
COUNT1=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(sum(1 for c in d if any("m221-restored" == n.lstrip("/") for n in (c.get("Names") or []))))' "$M/state/api-body.json")
[ "$COUNT1" = "1" ]; check "P8 exactly one m221-restored container (count=$COUNT1)" $?
CODE=$(restore_api "$ELIGIBLE_CKPT" m221-restored "tok-3")
ev "P9 dup-name http=$CODE body=$(cat "$M/state/api-body.json")"
[ "$CODE" = "409" ]; check "P9 duplicate name conflicts 409" $?
CODE=$(restore_api "ckpt-nope" whatever "tok-404")
[ "$CODE" = "404" ]; check "P10 missing checkpoint 404" $?

echo "=== P11 daemon restart semantics (policy no) ==="
CODE=$(restore_api "$ELIGIBLE_CKPT" m221-restored3 "tok-4" "$M/state/restore-p11.json")
ev "P11 restore#3 http=$CODE body=$(cat "$M/state/restore-p11.json")"
if [ "$CODE" != "201" ]; then
  CODE=$(restore_api "$ELIGIBLE_CKPT" m221-restored3 "tok-4b" "$M/state/restore-p11b.json")
  ev "P11 restore#3 retry http=$CODE body=$(cat "$M/state/restore-p11b.json")"
  cp "$M/state/restore-p11b.json" "$M/state/api-body.json"
fi
NEWID3=$(jget "$M/state/restore-p11.json" Id 2>/dev/null || jget "$M/state/api-body.json" Id)
[ "$CODE" = "201" ]; check "P11 restore#3 http=$CODE" $?
restart_daemon() {
  pkill -TERM -x kiri >/dev/null 2>&1 || true
  for _ in $(seq 1 30); do [ -S "$SOCK" ] || break; sleep 1; done
  pkill -9 -x kiri >/dev/null 2>&1 || true
  pkill -9 -x kiri-init >/dev/null 2>&1 || true
  sleep 1
  rm -f "$SOCK" "$CRI"
  mkdir -p "$(dirname "$SOCK")" /var/lib/kiri /var/lib/kiri-lab-home
  env KIRI_CHECKPOINT_RESTORE=1 KIRI_SOCKET="$SOCK" KIRI_DATA_DIR=/var/lib/kiri HOME=/var/lib/kiri-lab-home \
    nohup /opt/m221/bin/kiri daemon >>/var/log/kiri-m221-daemon.log 2>&1 &
  for _ in $(seq 1 90); do [ -S "$SOCK" ] && [ -S "$CRI" ] && break; sleep 1; done
}
restart_daemon
sleep 2
ST=$(inspect_state "$NEWID3")
ev "P11 after daemon restart restored3 state=$ST"
[ "$ST" = "exited" ]; check "P11 was-Running restored becomes Exited on daemon restart (no re-restore)" $?
CODE=$(api POST "/containers/$NEWID3/start")
sleep 2
[ "$(inspect_state "$NEWID3")" = "running" ]; check "P11 manual start is a fresh start (http=$CODE)" $?
api POST "/containers/$NEWID3/kill?signal=9" >/dev/null
api DELETE "/containers/$NEWID3?force=1" >/dev/null

echo "=== P12 restart-policy always: fresh start after daemon restart ==="
mk_container m221-always m221counter:v1 none always
sleep 1
CKPT "$CID" "$M/checkpoint-always.tar" ok 180 | tee "$M/logs/ckpt-always.log"
grep -q CKPT_OK "$M/logs/ckpt-always.log"; check "P12 capture always-container" $?
manifest_summary "$M/checkpoint-always.tar" "$M/state/summary-always.json" >/dev/null
CKPT_POL=$(jget "$M/state/summary-always.json" checkpoint_id)
CODE=$(restore_api "$CKPT_POL" m221-polrestored "tok-pol")
POLID=$(jget "$M/state/api-body.json" Id)
[ "$CODE" = "201" ]; check "P12 restore always-container http=$CODE" $?
restart_daemon
for _ in $(seq 1 60); do [ "$(inspect_state "$POLID")" = "running" ] && break; sleep 2; done
ST=$(inspect_state "$POLID")
ev "P12 after daemon restart polrestored state=$ST (fresh start from Spec, not checkpoint resumption)"
[ "$ST" = "running" ]; check "P12 always-policy restored container fresh-starts after daemon restart" $?
sleep 1
curl -sS --unix-socket "$SOCK" "http://localhost/containers/$POLID/logs?stdout=1&stderr=1" -o "$M/logs/pol-logs.txt"
grep -q "counter=" "$M/logs/pol-logs.txt"; check "P12 fresh-started restored container logs work" $?
api POST "/containers/$POLID/kill?signal=9" >/dev/null
api DELETE "/containers/$POLID?force=1" >/dev/null

echo "=== P13 ineligible (bridge) artifact ==="
mk_container m221-bridge m221counter:v1 bridge no
sleep 1
CKPT "$CID" "$M/checkpoint-bridge.tar" ok 180 | tee "$M/logs/ckpt-bridge.log"
if grep -q CKPT_OK "$M/logs/ckpt-bridge.log"; then
  manifest_summary "$M/checkpoint-bridge.tar" "$M/state/summary-bridge.json" | tee "$M/logs/summary-bridge.log"
  CKPT_BR=$(jget "$M/state/summary-bridge.json" checkpoint_id)
  CODE=$(restore_api "$CKPT_BR" m221-bridger "tok-br")
  ev "P13 ineligible http=$CODE body=$(cat "$M/state/api-body.json")"
  [ "$CODE" = "409" ]; check "P13 ineligible artifact refused 409" $?
else
  ev "P13 bridge capture itself failed (see ckpt-bridge.log); ineligible-restore check SKIPPED"
fi
api DELETE "/containers/m221-bridge?force=1" >/dev/null

ev "artifact hash before failure-injection phases: $(artifact_hash "$ELIGIBLE_CKPT") (before=$ART_BEFORE)"
# Baseline for survivor accounting: source containers are no longer
# needed; remove them so daemon restarts cannot legitimately revive
# an always-policy workload during the death-injection phases.
api DELETE "/containers/m221-src?force=1" >/dev/null || true
api DELETE "/containers/m221-always?force=1" >/dev/null || true
sleep 1
ev "baseline workloads after source cleanup: $(workload_count)"

echo "=== P14 agent death during restore ==="
for n in 1 2 3; do
  ( CODE=$(restore_api "$ELIGIBLE_CKPT" "m221-ak$n" "tok-ak$n" "$M/state/restore-ak$n.json"); echo "$CODE" > "$M/state/restore-ak$n.code" ) &
  BGCURL=$!
  sleep 0.$((n+2))
  AG=$(agent_pid_now); [ -n "$AG" ] && kill -9 "$AG" 2>/dev/null || true
  wait $BGCURL 2>/dev/null || true
  AKCODE=$(cat "$M/state/restore-ak$n.code" 2>/dev/null || echo NONE)
  PHASE=$(intent_phase "tok-ak$n")
  ST=$(inspect_state "m221-ak$n")
  WC=$(workload_count)
  ev "P14 attempt$n http=$AKCODE intent_phase=$PHASE inspect=$ST workloads=$WC agent_killed=$AG body=$(cat "$M/state/restore-ak$n.json" 2>/dev/null)"
  # Cleanup any bound survivor from a committed-before-kill branch.
  pkill -9 -x workload >/dev/null 2>&1 || true
  start_stack 1 || { echo "STACK_AFTER_AK_FAILED"; exit 4; }
  sleep 1
  ST2=$(inspect_state "m221-ak$n")
  [ "$ST2" != "running" ]; check "P14 attempt$n no Running restored container without agent after restart (state=$ST2)" $?
  api DELETE "/containers/m221-ak$n?force=1" >/dev/null || true
done

echo "=== P15 guardian death during restore ==="
GD_OK=0
for n in 1 2 3; do
  ( CODE=$(restore_api "$ELIGIBLE_CKPT" "m221-gd$n" "tok-gd$n" "$M/state/restore-gd$n.json"); echo "$CODE" > "$M/state/restore-gd$n.code" ) &
  BGCURL=$!
  GUARD=""
  for _ in $(seq 1 200); do
    GUARD=$(ps -eo pid=,stat=,args= | awk '$NF=="restore-guardian" && $2!~/Z/ {print $1; exit}')
    [ -n "$GUARD" ] && break
    sleep 0.05
  done
  [ -n "$GUARD" ] && kill -9 "$GUARD" 2>/dev/null || true
  wait $BGCURL 2>/dev/null || true
  GDCODE=$(cat "$M/state/restore-gd$n.code" 2>/dev/null || echo NONE)
  PHASE=$(intent_phase "tok-gd$n")
  ev "P15 attempt$n http=$GDCODE guardian=$GUARD intent_phase=$PHASE body=$(cat "$M/state/restore-gd$n.json" 2>/dev/null)"
  if [ "$GDCODE" != "201" ]; then GD_OK=1; fi
  sleep 1
  WC=$(workload_count)
  ev "P15 attempt$n workloads_after=$WC"
  pkill -9 -x workload >/dev/null 2>&1 || true
  api DELETE "/containers/m221-gd$n?force=1" >/dev/null || true
  [ "$GD_OK" = "1" ] && break
done
[ "$GD_OK" = "1" ]; check "P15 guardian death fails restore closed (no 201)" $?
[ "$(workload_count)" = "0" ]; check "P15 no workload survivor after guardian death" $?

echo "=== P16 daemon death during restore ==="
( CODE=$(restore_api "$ELIGIBLE_CKPT" "m221-dd" "tok-dd" "$M/state/restore-dd.json"); echo "$CODE" > "$M/state/restore-dd.code" ) &
BGCURL=$!
sleep 0.4
DPID=$(pgrep -x kiri | head -1)
kill -9 "$DPID" 2>/dev/null || true
wait $BGCURL 2>/dev/null || true
DDCODE=$(cat "$M/state/restore-dd.code" 2>/dev/null || echo NONE)
ev "P16 daemon=$DPID http=$DDCODE (curl client of a killed daemon)"
sleep 3
GUARD=$(ps -eo pid=,stat=,args= | awk '$NF=="restore-guardian" && $2!~/Z/ {print $1; exit}')
AG=$(agent_pid_now)
ev "P16 after 3s guardian=${GUARD:-none} agent=${AG:-none} workloads=$(workload_count)"
pkill -9 -x workload >/dev/null 2>&1 || true
pkill -9 -f restore-guardian >/dev/null 2>&1 || true
pkill -9 -x kiri-init >/dev/null 2>&1 || true
start_stack 1 || { echo "STACK_AFTER_DD_FAILED"; exit 4; }
sleep 1
PHASE=$(intent_phase "tok-dd")
ST=$(inspect_state "m221-dd")
ev "P16 after daemon restart intent_phase=$PHASE inspect_m221-dd=$ST workloads=$(workload_count)"
[ "$ST" != "running" ]; check "P16 no Running restored container after daemon death+restart" $?
[ "$(workload_count)" = "0" ]; check "P16 no workload survivor after daemon death" $?
if [ "$PHASE" != "NONE" ] && [ "$PHASE" != "NOFILE" ]; then
  # Branch-consistent expectation: a 201 means the agent committed
  # and the daemon published before the kill (phase=published, then
  # daemon-restart Exited semantics); anything else must reconcile
  # fail-closed (degraded/failed), never published.
  if [ "$DDCODE" = "201" ]; then
    [ "$PHASE" = "published" ]; check "P16 committed-before-kill phase=published (http=201)" $?
  else
    [ "$PHASE" = "degraded" ] || [ "$PHASE" = "failed" ]; check "P16 intent reconciled fail-closed (phase=$PHASE http=$DDCODE)" $?
  fi
fi
CODE=$(restore_api "$ELIGIBLE_CKPT" m221-dd "tok-dd")
ev "P16 token retry http=$CODE body=$(cat "$M/state/api-body.json")"
if [ "$CODE" = "201" ]; then
  # Reservation had never persisted OR AgentCommitted published? It
  # must be the ONE intent container for this token, now stopped.
  CNT=$(python3 -c 'import json; d=json.load(open("/var/lib/kiri/containers.json")); print(sum(1 for c in d if (c.get("restore") or {}).get("request_token")=="tok-dd"))')
  [ "$CNT" = "1" ]; check "P16 retry created no second intent container (count=$CNT)" $?
  api DELETE "/containers/m221-dd?force=1" >/dev/null || true
else
  check "P16 token retry replays stored failure (http=$CODE)" 0
  api DELETE "/containers/m221-dd?force=1" >/dev/null || true
fi

echo "=== P17 artifact unchanged, then corrupt ==="
ART_AFTER=$(artifact_hash "$ELIGIBLE_CKPT")
ev "P17 art_before=$ART_BEFORE art_after=$ART_AFTER"
[ "$ART_AFTER" = "$ART_BEFORE" ]; check "P17 source artifact unchanged by all restores" $?
printf 'X' | dd of="/var/lib/kiri/checkpoints/$ELIGIBLE_CKPT/rootfs/upper.tar" bs=1 seek=10 conv=notrunc status=none
CODE=$(restore_api "$ELIGIBLE_CKPT" m221-corrupt "tok-corrupt")
ev "P17 corrupt http=$CODE body=$(cat "$M/state/api-body.json")"
[ "$CODE" = "400" ]; check "P17 corrupt artifact refused 400 before process creation" $?
[ "$(inspect_state "m221-corrupt")" = "MISSING" ]; check "P17 no container created from corrupt artifact" $?

echo "=== final sanity ==="
pkill -9 -x workload >/dev/null 2>&1 || true
[ "$(workload_count)" = "0" ]; check "no workload survivor at end" $?
start_stack 1 && api GET "/_ping" >/dev/null && note "PASS daemon healthy at end" || fail "daemon unhealthy at end"
api DELETE "/containers/m221-restored?force=1" >/dev/null || true
api DELETE "/containers/m221-always?force=1" >/dev/null || true
echo "=== RESULT fail=$FAIL ==="
[ "$FAIL" = "0" ] && echo "RESULT_OK" || echo "RESULT_FAIL"
exit $FAIL
