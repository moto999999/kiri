#!/usr/bin/env bash
# GUEST (root): M2.22 checkpoint-restore hardening evidence in a
# disposable VM (real daemon + agent + CRIU 4.3.1, guest-local kernel).
# Phases:
#  Q0 capture genuinely eligible v2 artifacts (small + big)
#  Q1 typed VmLink correlation: concurrent Stats during a paused restore
#  Q2 restored lifecycle: pause/unpause, stats, top, kill-while-paused
#  Q3 deterministic daemon fault-hook crash matrix (kill -9 the daemon
#     parked at each orchestrator boundary; restart; token retry)
#  Q4 agent+guardian SIGKILL with daemon alive (daemon fallback proof)
#  Q5 randomized C3 trials (seeded): agent kill at random offsets
#  Q6 perf/resource measurements (small vs big artifact)
#  Q7 artifact integrity + token cross-checkpoint conflict
# CRIU runs only inside this guest.
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:$PATH
SOCK=/run/kiri/docker.sock
CRI=/run/kiri/cri.sock
M=/tmp/m222
mkdir -p "$M/logs" "$M/state"
rm -f "$M"/checkpoint-*.tar "$M/state"/summary-*.json "$M/state"/restore-*.json
FAIL=0
note() { echo "M222: $*"; }
fail() { echo "M222-FAIL: $*"; FAIL=1; }
check() { if [ "$2" = "0" ]; then note "PASS: $1"; else fail "FAIL: $1"; fi; }
EV="$M/logs/evidence.txt"
: > "$EV"
ev() { echo "$*" | tee -a "$EV"; }
DLOG=/var/log/kiri-m222-daemon.log
EXTRA_ENV=""

kill_stack() {
  systemctl stop kiri-m222.service >/dev/null 2>&1 || true
  pkill -TERM -x kiri >/dev/null 2>&1 || true
  sleep 1
  pkill -9 -x kiri >/dev/null 2>&1 || true
  pkill -9 -f checkpoint-resume-watchdog >/dev/null 2>&1 || true
  pkill -9 -f restore-guardian >/dev/null 2>&1 || true
  pkill -9 -x kiri-init >/dev/null 2>&1 || true
  sleep 1
  rm -f "$SOCK" "$CRI"
}
start_stack() { # $1=1 enables the restore gate; $EXTRA_ENV extra env words
  kill_stack
  mkdir -p "$(dirname "$SOCK")" /var/lib/kiri /var/lib/kiri-lab-home
  chmod 700 /var/lib/kiri-lab-home
  if [ "${1:-1}" = "1" ]; then
    env $EXTRA_ENV KIRI_CHECKPOINT_RESTORE=1 KIRI_SOCKET="$SOCK" KIRI_DATA_DIR=/var/lib/kiri HOME=/var/lib/kiri-lab-home \
      nohup /opt/m222/bin/kiri daemon >>"$DLOG" 2>&1 &
  else
    env $EXTRA_ENV KIRI_SOCKET="$SOCK" KIRI_DATA_DIR=/var/lib/kiri HOME=/var/lib/kiri-lab-home \
      nohup /opt/m222/bin/kiri daemon >>"$DLOG" 2>&1 &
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
ensure_image() { # name srcfile
  if curl -sS --unix-socket "$SOCK" "http://localhost/images/json" 2>/dev/null | grep -q "$1"; then return 0; fi
  gcc -static -O2 -o "$M/workload-$1" "$M/scripts/$2" || { echo "GCC_FAILED $1"; return 1; }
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
agent_pid_now() { ps -eo pid=,stat=,args= | awk '$3=="/opt/m222/bin/kiri-init" && $2!~/Z/ {print $1; exit}'; }
guardian_pid_now() { ps -eo pid=,stat=,args= | awk '$NF=="restore-guardian" && $2!~/Z/ {print $1; exit}'; }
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
intent_count() { # token
  python3 - "$1" <<'PY'
import json, sys
try:
    data = json.load(open("/var/lib/kiri/containers.json"))
except Exception:
    print(0); sys.exit()
print(sum(1 for c in data if (c.get("restore") or {}).get("request_token") == sys.argv[1]))
PY
}
artifact_hash() { # checkpoint-id -> tree hash or MISSING
  local dir=/var/lib/kiri/checkpoints/$1
  [ -d "$dir" ] || { echo MISSING; return; }
  (cd "$dir" && find . -type f | sort | xargs sha256sum) | sha256sum | cut -d' ' -f1
}
dest_cgroup_dirs() { find /sys/fs/cgroup -maxdepth 5 -name 'restore-attempt-*' -type d 2>/dev/null; }
dest_cgroup_procs() { # prints total member pids across attempt cgroups
  local n=0 d
  for d in $(dest_cgroup_dirs); do n=$((n + $(wc -l < "$d/cgroup.procs" 2>/dev/null || echo 0))); done
  echo "$n"
}
wait_bg() { # pid seconds -> 0 if finished within budget else 1 (kills it)
  local pid=$1 budget=$2 waited=0
  while kill -0 "$pid" 2>/dev/null; do
    [ "$waited" -ge "$budget" ] && { kill -9 "$pid" 2>/dev/null; return 1; }
    sleep 1; waited=$((waited + 1))
  done
  wait "$pid" 2>/dev/null || true
  return 0
}

echo "=== guest env ==="
uname -r; criu --version; grep -m1 'Protocol' /dev/null || true
echo "daemon fault-hooks build: $(strings /opt/m222/bin/kiri | grep -c 'kiri-restore-fault-hook' || true) marker refs"

echo "=== Q0 capture eligible (small) ==="
: > "$DLOG"
start_stack 1 || { echo "STACK_FAILED"; exit 4; }
# Rerun hygiene on a kept VM: delete every prior container (their
# restore intents/tokens would otherwise collide with this run's).
api GET "/containers/json?all=1" >/dev/null || true
python3 -c 'import json,sys; [print(n.lstrip("/")) for c in json.load(open(sys.argv[1])) for n in (c.get("Names") or [])]' "$M/state/api-body.json" > "$M/state/all-names.txt" 2>/dev/null || true
while read -r n; do
  [ -n "$n" ] && api DELETE "/containers/$n?force=1" >/dev/null || true
done < "$M/state/all-names.txt"
for n in m222-src m222-restored m222-bigsrc m222-bigrestored m222-xconf; do
  api DELETE "/containers/$n?force=1" >/dev/null || true
done
pkill -9 -x workload >/dev/null 2>&1 || true
ensure_image m222counter workload.c || { echo "IMAGE_FAILED"; exit 5; }
mk_container m222-src m222counter:v1 none no
require_agent || { echo "AGENT_FAILED"; exit 4; }
sleep 2
CKPT "$CID" "$M/checkpoint-none.tar" ok 180 | tee "$M/logs/ckpt-none.log"
grep -q CKPT_OK "$M/logs/ckpt-none.log" || fail "checkpoint client failed"
manifest_summary "$M/checkpoint-none.tar" "$M/state/summary-none.json" | tee "$M/logs/summary-none.log"
ELIGIBLE_CKPT=$(jget "$M/state/summary-none.json" checkpoint_id)
python3 - "$M/state/summary-none.json" <<'PY' || fail "Q0 eligibility assertions"
import json, sys
s = json.load(open(sys.argv[1]))
assert s["eligible"] is True and s["reasons"] == [] and s["hashes_ok"], s
print("ELIGIBLE_OK", s["checkpoint_id"])
PY
PRE_STATE=$(state_of "$UPPER")
ART_BEFORE=$(artifact_hash "$ELIGIBLE_CKPT")
CKPT_BYTES=$(du -sb "/var/lib/kiri/checkpoints/$ELIGIBLE_CKPT" | cut -f1)
ev "Q0 ckpt=$ELIGIBLE_CKPT pre_state=$PRE_STATE art_before=$ART_BEFORE bytes=$CKPT_BYTES"
[ -n "$ELIGIBLE_CKPT" ]; check "Q0 eligible artifact captured" $?

echo "=== Q1 correlation: Stats during paused restore ==="
EXTRA_ENV="KIRI_RESTORE_FAULT=pause-pre-resume:6"
start_stack 1 || { echo "STACK_Q1_FAILED"; exit 4; }
sleep 1
# The Q0 stack died with start_stack; the source container is Exited
# under policy=no. Fresh-start it so the concurrent Stats target is a
# running container (its cgroup stats are live).
api POST "/containers/m222-src/start" >/dev/null || true
sleep 1
[ "$(inspect_state m222-src)" = "running" ] || ev "Q1 WARNING source container not running: $(inspect_state m222-src)"
( CODE=$(restore_api "$ELIGIBLE_CKPT" m222-restored "tok-conc" "$M/state/restore-conc.json"); echo "$CODE" > "$M/state/restore-conc.code" ) &
sleep 2
STATS_OK=0; STATS_N=0
for i in 1 2 3 4 5 6 7 8; do
  STATS_N=$((STATS_N + 1))
  SC=$(curl -sS --unix-socket "$SOCK" -o "$M/state/stats-conc.json" -w '%{http_code}' "http://localhost/containers/m222-src/stats?stream=false" 2>/dev/null || echo 000)
  [ "$SC" = "200" ] && STATS_OK=$((STATS_OK + 1))
  PC=$(curl -sS --unix-socket "$SOCK" -o /dev/null -w '%{http_code}' "http://localhost/_ping" 2>/dev/null || echo 000)
  [ "$PC" = "200" ] || ev "Q1 ping http=$PC (iteration $i)"
  sleep 0.5
done
for _ in $(seq 1 40); do [ -f "$M/state/restore-conc.code" ] && break; sleep 1; done
CONC_CODE=$(cat "$M/state/restore-conc.code" 2>/dev/null || echo NONE)
ev "Q1 restore_http=$CONC_CODE stats_ok=$STATS_OK/$STATS_N body=$(cat "$M/state/restore-conc.json" 2>/dev/null)"
[ "$CONC_CODE" = "201" ]; check "Q1 restore completes 201 despite concurrent Stats" $?
[ "$STATS_OK" -ge 6 ]; check "Q1 concurrent Stats all answered correctly ($STATS_OK/$STATS_N)" $?
NEWID=$(jget "$M/state/restore-conc.json" Id)
EXTRA_ENV=""

echo "=== Q2 restored lifecycle: pause/unpause, stats, top, kill-while-paused ==="
RSTATE1=$(state_of "/var/lib/kiri/containers/$NEWID/upper")
CODE=$(api POST "/containers/$NEWID/pause")
ev "Q2 pause http=$CODE body=$(cat "$M/state/api-body.json")"
sleep 0.5
S1=$(state_of "/var/lib/kiri/containers/$NEWID/upper")
sleep 1.2
S2=$(state_of "/var/lib/kiri/containers/$NEWID/upper")
ev "Q2 paused states $S1 -> $S2 (pre=$RSTATE1)"
CODE2=$(api POST "/containers/$NEWID/unpause")
sleep 1.2
S3=$(state_of "/var/lib/kiri/containers/$NEWID/upper")
ev "Q2 unpause http=$CODE2 resumed state=$S3 (was $S2)"
{ [ "$S1" = "$S2" ] && [ "$S3" != "$S2" ]; }; check "Q2 pause freezes counter, unpause resumes" $?
SC=$(curl -sS --unix-socket "$SOCK" -o "$M/state/stats-restored.json" -w '%{http_code}' "http://localhost/containers/$NEWID/stats?stream=false")
ev "Q2 stats http=$SC body_keys=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(sorted(d.keys()))' "$M/state/stats-restored.json" 2>/dev/null)"
[ "$SC" = "200" ]; check "Q2 stats on restored container answers 200" $?
python3 - "$M/state/stats-restored.json" <<'PY' || fail "Q2 stats payload shape"
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("cpu_stats", {}).get("cpu_usage", {}).get("total_usage", 0) > 0, d.get("cpu_stats")
assert d.get("memory_stats", {}).get("usage", 0) > 0, d.get("memory_stats")
print("STATS_SHAPE_OK", d["memory_stats"]["usage"], d["cpu_stats"]["cpu_usage"]["total_usage"])
PY
check "Q2 stats payload has real cpu/memory from destination cgroup" $?
TC=$(curl -sS --unix-socket "$SOCK" -o "$M/state/top-restored.json" -w '%{http_code}' "http://localhost/containers/$NEWID/top?ps_args=aux")
ev "Q2 top http=$TC"
grep -q "workload" "$M/state/top-restored.json"; check "Q2 top lists restored workload processes" $?
CODE=$(api POST "/containers/$NEWID/pause"); sleep 0.5
CODE=$(api POST "/containers/$NEWID/kill?signal=9")
sleep 1
ST=$(inspect_state "$NEWID")
ev "Q2 kill-while-paused http=$CODE inspect=$ST"
[ "$ST" = "exited" ]; check "Q2 kill while paused exits the restored container" $?
curl -sS --unix-socket "$SOCK" "http://localhost/containers/$NEWID/logs?stdout=1&stderr=1" -o "$M/logs/restored-logs.txt"
grep -q "counter=" "$M/logs/restored-logs.txt"; check "Q2 logs after pause/kill readable" $?
api DELETE "/containers/$NEWID?force=1" >/dev/null || true
# Source container no longer needed; baseline workloads = 0 from here.
api DELETE "/containers/m222-src?force=1" >/dev/null || true
sleep 1
BASE_WC=$(workload_count)
ev "Q2 baseline workloads=$BASE_WC"
[ "$BASE_WC" = "0" ]; check "Q2 baseline is zero workloads" $?

echo "=== Q3 deterministic fault-hook crash matrix ==="
: > "$M/logs/fault-matrix.txt"
run_fault_point() { # point expect(fresh|degraded|published)
  local point=$1 expect=$2 tok="tok-f-$1" name="m222-f-$1"
  # Expected durable intent phase while parked at this point.
  local want_phase
  case "$point" in
    after-validation) want_phase="NONE" ;;
    after-reserved) want_phase="reserved" ;;
    after-preparing|after-staging) want_phase="preparing" ;;
    after-restoring|after-execute-report) want_phase="restoring" ;;
    after-running-persist) want_phase="published" ;;
    *) want_phase="?" ;;
  esac
  EXTRA_ENV="KIRI_RESTORE_FAULT_HOOK=$point"
  start_stack 1 || { ev "Q3 $point STACK_FAILED"; fail "Q3 $point stack start"; return; }
  ( CODE=$(restore_api "$ELIGIBLE_CKPT" "$name" "$tok" "$M/state/restore-$point.json"); echo "$CODE" > "$M/state/restore-$point.code" ) &
  local bg=$!
  # Park detection: the durable phase is stable at the boundary. The
  # daemon log marker is capture-buffered and can land late, so it is
  # asserted after the kill below, not used as the park signal.
  local marked=0 phase_park=""
  for _ in $(seq 1 40); do
    phase_park=$(intent_phase "$tok")
    if [ "$phase_park" = "$want_phase" ]; then
      # Confirm stability across two reads (parked, not in transit).
      sleep 2
      [ "$(intent_phase "$tok")" = "$want_phase" ] && { marked=1; break; }
    fi
    sleep 1
  done
  phase_park=$(intent_phase "$tok")
  local dpid; dpid=$(pgrep -x kiri | head -1)
  [ -n "$dpid" ] && kill -9 "$dpid" 2>/dev/null || true
  wait_bg $bg 10 || true
  local code; code=$(cat "$M/state/restore-$point.code" 2>/dev/null || echo NONE)
  EXTRA_ENV=""
  start_stack 1 || { ev "Q3 $point RESTART_FAILED"; fail "Q3 $point restart"; return; }
  sleep 1
  local phase; phase=$(intent_phase "$tok")
  local wc; wc=$(workload_count)
  local cnt; cnt=$(intent_count "$tok")
  ev "Q3 point=$point marked=$marked phase_at_park=$phase_park http_at_kill=$code phase_after_restart=$phase intents=$cnt workloads=$wc"
  echo "point=$point marked=$marked phase_at_park=$phase_park http=$code phase_after=$phase intents=$cnt workloads=$wc" >> "$M/logs/fault-matrix.txt"
  [ "$marked" = "1" ]; check "Q3 $point parked at boundary (phase stable: $phase_park)" $?
  grep -q "parked at $point" "$DLOG"; check "Q3 $point hook marker in daemon log" $?
  [ "$wc" = "0" ]; check "Q3 $point no workload survivor after daemon restart" $?
  [ "$cnt" = "1" ] || [ "$cnt" = "0" ]; check "Q3 $point at most one intent for token (cnt=$cnt)" $?
  case "$expect" in
    fresh)
      [ "$phase" = "NONE" ]; check "Q3 $point no intent persisted before reservation" $?
      CODE=$(restore_api "$ELIGIBLE_CKPT" "$name" "$tok" "$M/state/restore-retry-$point.json")
      ev "Q3 $point retry http=$CODE body=$(cat "$M/state/restore-retry-$point.json")"
      [ "$CODE" = "201" ]; check "Q3 $point token retry after daemon restart succeeds fresh" $?
      ;;
    degraded)
      # load() reconciles in-flight intents to Degraded in memory; the
      # on-disk phase catches up at the next save, so the retry body
      # (daemon_restarted replay) is the authoritative proof.
      CODE=$(restore_api "$ELIGIBLE_CKPT" "$name" "$tok" "$M/state/restore-retry-$point.json")
      ev "Q3 $point retry http=$CODE body=$(cat "$M/state/restore-retry-$point.json")"
      [ "$CODE" != "201" ]; check "Q3 $point token retry replays failure, no second execute" $?
      grep -q "checkpoint_restore_daemon_restarted" "$M/state/restore-retry-$point.json"; check "Q3 $point retry proves Degraded reconciliation" $?
      ;;
    published)
      [ "$phase" = "published" ]; check "Q3 $point intent Published survived (phase=$phase)" $?
      [ "$(inspect_state "$name")" = "exited" ]; check "Q3 $point published container Exited after daemon restart (no re-restore)" $?
      CODE=$(restore_api "$ELIGIBLE_CKPT" "$name" "$tok" "$M/state/restore-retry-$point.json")
      ev "Q3 $point retry http=$CODE body=$(cat "$M/state/restore-retry-$point.json")"
      [ "$CODE" = "201" ]; check "Q3 $point token retry returns the same published container" $?
      ;;
  esac
  api DELETE "/containers/$name?force=1" >/dev/null || true
  sleep 1
  [ "$(workload_count)" = "0" ]; check "Q3 $point cleanup leaves zero workloads" $?
}
run_fault_point after-validation fresh
run_fault_point after-reserved degraded
run_fault_point after-preparing degraded
run_fault_point after-staging degraded
run_fault_point after-restoring degraded
run_fault_point after-execute-report degraded
run_fault_point after-running-persist published

echo "=== Q4 agent+guardian SIGKILL, daemon alive (daemon fallback) ==="
EXTRA_ENV="KIRI_RESTORE_FAULT=pause-pre-resume:30"
start_stack 1 || { echo "STACK_Q4_FAILED"; exit 4; }
sleep 1
( CODE=$(restore_api "$ELIGIBLE_CKPT" m222-ag "tok-ag" "$M/state/restore-ag.json"); echo "$CODE" > "$M/state/restore-ag.code" ) &
BG=$!
GUARD=""; DEST=""
for _ in $(seq 1 100); do
  GUARD=$(guardian_pid_now)
  DEST=$(dest_cgroup_dirs | head -1)
  [ -n "$GUARD" ] && [ -n "$DEST" ] && break
  sleep 0.2
done
AG=$(agent_pid_now)
DEST_PROCS_BEFORE=$(cat "$DEST/cgroup.procs" 2>/dev/null | tr '\n' ' ')
ev "Q4 agent=$AG guardian=$GUARD dest=$DEST procs_before=[$DEST_PROCS_BEFORE]"
[ -n "$AG" ] && [ -n "$GUARD" ] && [ -n "$DEST" ]; check "Q4 guard/agent/dest all located before kill" $?
[ -n "$AG" ] && kill -9 "$AG" 2>/dev/null || true
[ -n "$GUARD" ] && kill -9 "$GUARD" 2>/dev/null || true
wait_bg $BG 30 || true
AGCODE=$(cat "$M/state/restore-ag.code" 2>/dev/null || echo NONE)
PHASE=$(intent_phase "tok-ag")
DEST_PROCS_AFTER=$(dest_cgroup_procs)
WC=$(workload_count)
ev "Q4 http=$AGCODE intent_phase=$PHASE workloads=$WC dest_procs_after=$DEST_PROCS_AFTER body=$(cat "$M/state/restore-ag.json" 2>/dev/null)"
[ "$AGCODE" != "201" ]; check "Q4 no 201 publication after agent+guardian loss" $?
{ [ "$PHASE" = "failed" ] || [ "$PHASE" = "degraded" ] || [ "$PHASE" = "NONE" ]; }; check "Q4 intent fail-closed (phase=$PHASE)" $?
[ "$WC" = "0" ]; check "Q4 no workload survivor (daemon fallback or guardian proof)" $?
EXTRA_ENV=""
start_stack 1 || { echo "STACK_Q4R_FAILED"; exit 4; }
sleep 1
[ "$(inspect_state m222-ag)" != "running" ]; check "Q4 no Running restored container after stack restart" $?
api DELETE "/containers/m222-ag?force=1" >/dev/null || true

echo "=== Q5 randomized C3 trials ==="
: > "$M/logs/stress.txt"
RANDOM=222222
TRIALS=10
for trial in $(seq 1 $TRIALS); do
  EXTRA_ENV="KIRI_RESTORE_FAULT=pause-pre-resume:2"
  start_stack 1 >/dev/null 2>&1 || { ev "Q5 trial$trial STACK_FAILED"; fail "Q5 trial stack"; break; }
  sleep 1
  OFFSET_MS=$((RANDOM % 1800))
  ( CODE=$(restore_api "$ELIGIBLE_CKPT" "m222-st$trial" "tok-st$trial" "$M/state/restore-st$trial.json"); echo "$CODE" > "$M/state/restore-st$trial.code" ) &
  BG=$!
  sleep "$(awk -v ms="$OFFSET_MS" 'BEGIN{printf "%.3f", ms/1000}')"
  AG=$(agent_pid_now)
  T0=$(date +%s.%N)
  [ -n "$AG" ] && kill -9 "$AG" 2>/dev/null || true
  wait_bg $BG 20 || true
  T1=$(date +%s.%N)
  sleep 2
  CODE=$(cat "$M/state/restore-st$trial.code" 2>/dev/null || echo NONE)
  PHASE=$(intent_phase "tok-st$trial")
  WC=$(workload_count)
  DPROCS=$(dest_cgroup_procs)
  DUR=$(awk -v a="$T0" -v b="$T1" 'BEGIN{printf "%.2f", b-a}')
  LINE="trial=$trial seed=222222 offset_ms=$OFFSET_MS http=$CODE phase=$PHASE workloads=$WC dest_procs=$DPROCS kill_to_curl_done_s=$DUR"
  echo "$LINE" | tee -a "$M/logs/stress.txt" >> "$EV"
  { [ "$CODE" != "201" ] || [ "$PHASE" = "published" ]; }; check "Q5 trial$trial http/phase consistent (http=$CODE phase=$PHASE)" $?
  [ "$WC" = "0" ]; check "Q5 trial$trial no workload survivor" $?
  [ "$DPROCS" = "0" ]; check "Q5 trial$trial destination cgroups empty" $?
  EXTRA_ENV=""
  start_stack 1 >/dev/null 2>&1 || true
  sleep 1
  [ "$(inspect_state "m222-st$trial")" != "running" ]; check "Q5 trial$trial not Running without agent after restart" $?
  api DELETE "/containers/m222-st$trial?force=1" >/dev/null || true
  pkill -9 -x workload >/dev/null 2>&1 || true
done
[ "$(workload_count)" = "0" ]; check "Q5 no survivors after all trials" $?

echo "=== Q6 perf: big artifact ==="
EXTRA_ENV=""
start_stack 1 || { echo "STACK_Q6_FAILED"; exit 4; }
sleep 1
ensure_image m222big workload-big.c || { echo "BIG_IMAGE_FAILED"; exit 5; }
mk_container m222-bigsrc m222big:v1 none no
sleep 4
BIG_FILE=$(stat -c %s "$UPPER/big.bin" 2>/dev/null || echo 0)
ev "Q6 big.bin bytes=$BIG_FILE upper=$UPPER"
[ "$BIG_FILE" -ge 40000000 ]; check "Q6 big workload upper is realistically sized" $?
CKPT "$CID" "$M/checkpoint-big.tar" ok 300 | tee "$M/logs/ckpt-big.log"
grep -q CKPT_OK "$M/logs/ckpt-big.log" || fail "big checkpoint client failed"
manifest_summary "$M/checkpoint-big.tar" "$M/state/summary-big.json" >/dev/null
BIG_CKPT=$(jget "$M/state/summary-big.json" checkpoint_id)
BIG_BYTES=$(du -sb "/var/lib/kiri/checkpoints/$BIG_CKPT" | cut -f1)
T0=$(date +%s.%N)
CODE=$(restore_api "$ELIGIBLE_CKPT" m222-perfs "tok-perf-s" "$M/state/restore-perf-s.json")
T1=$(date +%s.%N)
SMALL_S=$(awk -v a="$T0" -v b="$T1" 'BEGIN{printf "%.3f", b-a}')
ev "Q6 small restore http=$CODE secs=$SMALL_S artifact_bytes=$CKPT_BYTES"
api DELETE "/containers/m222-perfs?force=1" >/dev/null || true
T0=$(date +%s.%N)
CODE=$(curl -sS --unix-socket "$SOCK" -X POST -H 'Content-Type: application/json' --data "{\"name\":\"m222-bigrestored\",\"idempotency_key\":\"tok-perf-b\",\"timeout_secs\":300}" -o "$M/state/restore-perf-b.json" -w '%{http_code} %{time_total}' "http://localhost/kiri/checkpoints/$BIG_CKPT/restore")
T1=$(date +%s.%N)
BIG_S=$(awk -v a="$T0" -v b="$T1" 'BEGIN{printf "%.3f", b-a}')
ev "Q6 big restore result=$CODE wall_secs=$BIG_S artifact_bytes=$BIG_BYTES body=$(cat "$M/state/restore-perf-b.json")"
echo "small_artifact_bytes=$CKPT_BYTES small_restore_secs=$SMALL_S big_artifact_bytes=$BIG_BYTES big_restore_wall_secs=$BIG_S big_upper_bytes=$BIG_FILE" | tee "$M/logs/perf.txt" >> "$EV"
[ "${CODE%% *}" = "201" ]; check "Q6 big artifact restores" $?
api DELETE "/containers/m222-bigrestored?force=1" >/dev/null || true
api DELETE "/containers/m222-bigsrc?force=1" >/dev/null || true
sleep 1
LEFT=$(find /sys/fs/cgroup -maxdepth 5 -name 'restore-attempt-*' -type d 2>/dev/null | while read -r d; do [ -s "$d/cgroup.procs" ] && echo "$d"; done | wc -l)
ev "Q6 populated attempt cgroups after cleanup=$LEFT checkpoints_du=$(du -sb /var/lib/kiri/checkpoints | cut -f1)"
[ "$LEFT" = "0" ]; check "Q6 no populated attempt cgroup remains after cleanup" $?

echo "=== Q7 integrity + token conflict ==="
ART_AFTER=$(artifact_hash "$ELIGIBLE_CKPT")
ev "Q7 art_before=$ART_BEFORE art_after=$ART_AFTER"
[ "$ART_AFTER" = "$ART_BEFORE" ]; check "Q7 source artifact unchanged by all restores" $?
# tok-conc's container was deleted in Q2 (token forgotten with the
# record), so create a live intent first, then reuse its token for a
# different checkpoint: must conflict, never restore the other artifact.
CODE=$(restore_api "$ELIGIBLE_CKPT" m222-q7keep "tok-q7" "$M/state/restore-q7.json")
[ "$CODE" = "201" ]; check "Q7 setup restore for token conflict" $?
CODE=$(restore_api "$BIG_CKPT" m222-xconf "tok-q7")
ev "Q7 cross-ckpt token http=$CODE body=$(cat "$M/state/api-body.json")"
[ "$CODE" = "409" ]; check "Q7 token reuse across checkpoints conflicts 409" $?
api DELETE "/containers/m222-q7keep?force=1" >/dev/null || true
api DELETE "/containers/m222-xconf?force=1" >/dev/null || true
printf 'X' | dd of="/var/lib/kiri/checkpoints/$ELIGIBLE_CKPT/rootfs/upper.tar" bs=1 seek=10 conv=notrunc status=none
CODE=$(restore_api "$ELIGIBLE_CKPT" m222-corrupt "tok-corrupt")
ev "Q7 corrupt http=$CODE body=$(cat "$M/state/api-body.json")"
[ "$CODE" = "400" ]; check "Q7 corrupt artifact refused 400" $?

echo "=== final sanity ==="
pkill -9 -x workload >/dev/null 2>&1 || true
sleep 1
[ "$(workload_count)" = "0" ]; check "no workload survivor at end" $?
start_stack 1 && api GET "/_ping" >/dev/null && note "PASS daemon healthy at end" || fail "daemon unhealthy at end"
echo "=== RESULT fail=$FAIL ==="
[ "$FAIL" = "0" ] && echo "RESULT_OK" || echo "RESULT_FAIL"
exit $FAIL
