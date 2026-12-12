#!/usr/bin/env bash
# GUEST (root): M2.20 agent CRIU restore execution evidence.
# Real Kiri daemon+agent+CRIU 4.3.1 in a disposable VM:
#  - capture a real eligible v2 artifact (M2.19 flow, trimmed);
#  - S1 production-agent restore success with an unrelated container
#    progressing during a paused pre-resume barrier (C1/C2/C4/C5/C6,
#    adoption, continuity, new pipes, normal teardown);
#  - S2/S3 negative post-restore / pre-resume (C1 fail-open caught);
#  - S4-S7 agent SIGKILL at startup-send / pre-resume-hold /
#    after-positive-before-thaw / after-thaw-commit-hold (C3);
#  - S8 guardian SIGKILL at pre-resume (agent fail-closed);
#  - S9 cgroup-escaping helper on the success path (C6);
#  - S10 corrupt staged image -> fail, then retry succeeds (C5);
#  - S11 systemd KillMode=mixed topology agent-death recovery.
# CRIU runs only inside this guest.
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:$PATH
SOCK=/run/kiri/docker.sock
CRI=/run/kiri/cri.sock
M=/tmp/m220
mkdir -p "$M/logs" "$M/state"
rm -f "$M"/checkpoint-*.tar "$M"/go-* "$M/state"/summary-*.json
FAIL=0
note() { echo "M220: $*"; }
fail() { echo "M220-FAIL: $*"; FAIL=1; }
check() { if [ "$2" = "0" ]; then note "PASS: $1"; else fail "FAIL: $1"; fi; }
EV="$M/logs/evidence.txt"
ev() { echo "$*" | tee -a "$EV"; }

kill_stack() {
  systemctl stop kiri-m220.service >/dev/null 2>&1 || true
  pkill -9 -x kiri >/dev/null 2>&1 || true
  pkill -9 -f checkpoint-resume-watchdog >/dev/null 2>&1 || true
  pkill -9 -f restore-guardian >/dev/null 2>&1 || true
  sleep 1
  rm -f "$SOCK" "$CRI"
}
start_stack() {
  kill_stack
  mkdir -p "$(dirname "$SOCK")" /var/lib/kiri /var/lib/kiri-lab-home
  chmod 700 /var/lib/kiri-lab-home
  env KIRI_SOCKET="$SOCK" KIRI_DATA_DIR=/var/lib/kiri HOME=/var/lib/kiri-lab-home \
    nohup /opt/m220/bin/kiri daemon >>/var/log/kiri-m220-daemon.log 2>&1 &
  for _ in $(seq 1 90); do [ -S "$SOCK" ] && [ -S "$CRI" ] && break; sleep 1; done
  [ -S "$SOCK" ] || { echo "DAEMON_SOCKET_MISSING"; return 1; }
  return 0
}
api() {
  local method=$1 path=$2 data=${3-}
  if [ -n "$data" ]; then
    curl -sS --unix-socket "$SOCK" -X "$method" -H 'Content-Type: application/json' --data "$data" -o "$M/state/api-body.json" -w '%{http_code}' "http://localhost$path"
  else
    curl -sS --unix-socket "$SOCK" -X "$method" -o "$M/state/api-body.json" -w '%{http_code}' "http://localhost$path"
  fi
}
require_agent() {
  for _ in $(seq 1 60); do pgrep -x kiri-init >/dev/null && break; sleep 1; done
  pgrep -a -x kiri-init >/dev/null || { echo "AGENT_MISSING"; return 1; }
}
ensure_image() {
  if curl -sS --unix-socket "$SOCK" "http://localhost/images/json" 2>/dev/null | grep -q "$1"; then return 0; fi
  gcc -static -O2 -o "$M/workload-$1" "$M/scripts/$2" || { echo "GCC_FAILED $1"; return 1; }
  mkdir -p "$M/rootfs-$1"; cp "$M/workload-$1" "$M/rootfs-$1/workload"
  tar -cf "$M/rootfs-$1.tar" -C "$M/rootfs-$1" .
  local code
  code=$(curl -sS --unix-socket "$SOCK" -X POST --data-binary @"$M/rootfs-$1.tar" -o "$M/state/import-$1.json" -w '%{http_code}' "http://localhost/images/create?fromSrc=-&repo=$1&tag=v1&changes=CMD%20%5B%22%2Fworkload%22%5D")
  [ "$code" = 201 ] || [ "$code" = 200 ] || { echo "IMPORT_FAILED $1 $code"; cat "$M/state/import-$1.json"; return 1; }
  return 0
}
starttime_of() { python3 -c 'import sys
t=open(f"/proc/{sys.argv[1]}/stat").read()
print(t.rsplit(") ",1)[1].split()[19])' "$1" 2>/dev/null || echo GONE; }
ppid_of() { python3 -c 'import sys
t=open(f"/proc/{sys.argv[1]}/stat").read()
print(t.rsplit(") ",1)[1].split()[1])' "$1" 2>/dev/null || echo GONE; }
CKPT() {
  KIRI_CKPT_SOCK="$CRI" KIRI_CKPT_CONTAINER="$1" KIRI_CKPT_LOCATION="$2" \
  KIRI_CKPT_EXPECT="$3" KIRI_CKPT_TIMEOUT="${4:-180}" \
    "$M/ckpt-client" daemon::cri::server::tests::checkpoint_container_vm_client --ignored --exact --nocapture 2>&1
}
mk_container() { # name image mode
  local name=$1 image=$2 mode=$3
  api DELETE "/containers/$name?force=1" >/dev/null || true
  local payload="{\"Image\":\"$image\",\"Cmd\":[\"/workload\"],\"Env\":null,\"AttachStdout\":true,\"AttachStderr\":true,\"AttachStdin\":false,\"Tty\":false,\"HostConfig\":{\"NetworkMode\":\"$mode\",\"AutoRemove\":false,\"Privileged\":false}}"
  api POST "/containers/create?name=$name" "$payload" >/dev/null
  CID=$(python3 -c 'import json;print(json.load(open("'$M'/state/api-body.json"))["Id"])')
  api POST "/containers/$name/start" >/dev/null
  sleep 2
  PID=$(curl -sS --unix-socket "$SOCK" "http://localhost/containers/$name/json" | python3 -c 'import json,sys;print(json.load(sys.stdin)["State"]["Pid"])')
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
    "file_locks": m["file_locks"],
    "criu_files": len(files),
    "hashes_ok": hash_ok,
    "established_tcp": m["network"]["shape"]["established_tcp"],
    "eligible": m["eligibility"]["eligible"],
    "reasons": m["eligibility"]["reasons"],
    "security_complete": all(m["security"][k] is not None for k in m["security"]),
    "orig_stdout_inode": m["stdio"]["stdout"]["pipe_inode"],
    "orig_stderr_inode": m["stdio"]["stderr"]["pipe_inode"],
    "layers": [l["digest"] for l in m["image"]["layers"]],
    "ext_labels": [r.get("criu_label") for r in m["resources"] if r["kind"].startswith("etc_")],
}
json.dump(summary, open(out, "w"), indent=1, sort_keys=True)
print("SUMMARY", json.dumps(summary, sort_keys=True))
PY
}
wait_log() { # file pattern timeout-secs
  local f=$1 pat=$2 to=${3:-60} t=0
  while [ $t -lt $((to * 10)) ]; do
    grep -q "$pat" "$f" 2>/dev/null && return 0
    sleep 0.1; t=$((t + 1))
  done
  return 1
}
agent_pid_now() {
  ps -eo pid=,stat=,args= | awk '$3=="/opt/m220/bin/kiri-init" && $2!~/Z/ {print $1; exit}'
}
guardian_pid_now() {
  ps -eo pid=,stat=,args= | awk '$NF=="restore-guardian" && $2!~/Z/ {print $1; exit}'
}
dest_cgroups() { find /sys/fs/cgroup -name "restore-attempt-*" -type d 2>/dev/null; }
no_criu() { [ -z "$(ps -eo stat=,comm= | awk '$2=="criu" && $1!~/Z/ {print}')" ]; }
state_of_upper() { cat "$1/state.txt" 2>/dev/null || echo MISSING; }

EXEC() { # name mode fault newid expect
  local name=$1 mode=$2 fault=$3 newid=$4 expect=$5
  rm -f "$M/go-$name"
  env KIRI_PREP_STORE=/var/lib/kiri KIRI_PREP_CKPT="$ELIGIBLE_CKPT" KIRI_PREP_NEW_ID="$newid" \
      KIRI_INIT_BIN=/opt/m220/bin/kiri-init KIRI_AGENT_LOG="$M/logs/agent-$name.log" \
      KIRI_RESTORE_FAULT="$fault" KIRI_EXEC_MODE="$mode" KIRI_EXEC_EXPECT="$expect" \
      KIRI_EXEC_TIMEOUT_SECS=180 KIRI_EXEC_GO_FILE="$M/go-$name" \
      KIRI_EXEC_UNRELATED="${UNRELATED:-0}" KIRI_EXEC_LAYERS="$LAYERS_CSV" \
      KIRI_EXEC_OBSERVE_SECS="${OBSERVE:-0}" KIRI_EXEC_KILL_AFTER="${KILL_AFTER:-0}" \
      "$M/exec-client" daemon::cri::checkpoint_prepare::tests::restore_execute_vm_client --ignored --exact --nocapture 2>&1
}

echo "=== guest env ==="
uname -r; criu --version; criu check 2>&1 | head -3

echo "=== stack + eligible capture ==="
start_stack || { echo "STACK_FAILED"; exit 4; }
ensure_image m220counter workload.c || { echo "IMAGE_FAILED"; exit 5; }
mk_container m220-none m220counter:v1 none
require_agent || { echo "AGENT_FAILED"; exit 4; }
sleep 2
CKPT "$CID" "$M/checkpoint-none.tar" ok 180 | tee "$M/logs/ckpt-none.log"
grep -q CKPT_OK "$M/logs/ckpt-none.log" || fail "checkpoint client failed"
manifest_summary "$M/checkpoint-none.tar" "$M/state/summary-none.json" | tee "$M/logs/summary-none.log"
python3 - "$M/state/summary-none.json" <<'PY' || fail "eligibility assertions failed"
import json, sys
s = json.load(open(sys.argv[1]))
assert s["eligible"] is True and s["reasons"] == [], s
assert s["file_locks"] == "absent_proven", s
assert s["established_tcp"] == "absent_proven", s
assert s["security_complete"], s
assert s["hashes_ok"], s
assert s["orig_stdout_inode"] and s["orig_stderr_inode"], s
print("ELIGIBLE_ARTIFACT_OK", s["checkpoint_id"], "ext_labels=", s["ext_labels"])
PY
ELIGIBLE_CKPT=$(python3 -c 'import json;print(json.load(open("'$M'/state/summary-none.json"))["checkpoint_id"])')
LAYERS_CSV=$(python3 -c 'import json;print(",".join(json.load(open("'$M'/state/summary-none.json"))["layers"]))')
ORIG_OUT_INODE=$(python3 -c 'import json;print(json.load(open("'$M'/state/summary-none.json"))["orig_stdout_inode"])')
PRE_STATE=$(state_of_upper "$UPPER")
ev "PRE_STATE(counter at capture window)=$PRE_STATE orig_stdout_inode=$ORIG_OUT_INODE layers=$LAYERS_CSV"
kill_stack; sleep 1

echo "=== guardian selftest ==="
mkdir -p /sys/fs/cgroup/m220st 2>/dev/null || true
/opt/m220/bin/kiri-init restore-guardian-selftest /sys/fs/cgroup/m220st 2>&1 | tee "$M/logs/guardian-selftest.log"
grep -q SELFTEST_OK "$M/logs/guardian-selftest.log"; check "guardian selftest" $?
rmdir /sys/fs/cgroup/m220st 2>/dev/null || true

# ---------------------------------------------------------------- S1
echo "=== S1 success + unrelated concurrency (pause-pre-resume:6) ==="
: > "$EV"
UNRELATED=1 OBSERVE=8 KILL_AFTER=1 EXEC s1 success "pause-pre-resume:6" m220-ok-1 ok > "$M/logs/exec-s1.log" 2>&1 &
S1PID=$!
if wait_log "$M/logs/agent-s1.log" "barrier-hold script=pre-resume" 90; then
  ev "S1 barrier held (pre-resume pause)"
  ROOTPID=$(grep -o 'post-restore-census-ok root=[0-9]*' "$M/logs/agent-s1.log" | tail -1 | grep -o '[0-9]*$')
  AGENTPID=$(agent_pid_now)
  ev "S1 root=$ROOTPID agent=$AGENTPID ppid=$(ppid_of "$ROOTPID") root_cgroup=$(cat /proc/$ROOTPID/cgroup 2>/dev/null | tail -1) fd1=$(readlink /proc/$ROOTPID/fd/1 2>/dev/null) fd0=$(readlink /proc/$ROOTPID/fd/0 2>/dev/null) fd2=$(readlink /proc/$ROOTPID/fd/2 2>/dev/null)"
  [ "$(ppid_of "$ROOTPID")" = "$AGENTPID" ]; check "S1 root is direct child of agent" $?
  readlink /proc/$ROOTPID/fd/1 2>/dev/null | grep -q "pipe:\[$ORIG_OUT_INODE\]" && fail "S1 fd1 still original pipe" || note "PASS S1 fd1 is a NEW pipe (orig $ORIG_OUT_INODE)"
  DESTCG=$(find /sys/fs/cgroup -name "restore-attempt-*" -type d 2>/dev/null | head -1)
  ev "S1 dest_cgroup=$DESTCG procs=$(cat $DESTCG/cgroup.procs 2>/dev/null | tr '\n' ' ') frozen=$(grep '^frozen' $DESTCG/cgroup.events 2>/dev/null)"
  FROZEN_STATE=$(state_of_upper /var/lib/kiri/containers/m220-ok-1/upper)
  ev "S1 state during frozen hold=$FROZEN_STATE"
  sleep 3
  FROZEN_STATE2=$(state_of_upper /var/lib/kiri/containers/m220-ok-1/upper)
  ev "S1 state after 3s frozen hold=$FROZEN_STATE2"
  [ "$FROZEN_STATE" = "$FROZEN_STATE2" ]; check "S1 no counter advance while frozen at pre-resume" $?
  UNREL=$(grep -c "OUTPUT id=m220-other" "$M/logs/exec-s1.log" || true)
  ev "S1 unrelated output frames seen during hold: $UNREL"
  [ "$UNREL" -ge 3 ]; check "S1 unrelated container progressed during restore pause" $?
else
  fail "S1 barrier-hold never reached"; cat "$M/logs/agent-s1.log" "$M/logs/exec-s1.log" 2>/dev/null | tail -40
fi
wait $S1PID; S1RC=$?
grep -q "EXEC_OK" "$M/logs/exec-s1.log"; check "S1 EXEC_OK" $?
grep -q "RESTORED_OUTPUT saw=true" "$M/logs/exec-s1.log"; check "S1 restored output through new pipes" $?
grep -q "RESTORED_KILLED code=Some(137)" "$M/logs/exec-s1.log"; check "S1 restored root killed+reaped code 137" $?
ev "S1 post state=$(state_of_upper /var/lib/kiri/containers/m220-ok-1/upper) pre=$PRE_STATE"
python3 - "$PRE_STATE" "$(state_of_upper /var/lib/kiri/containers/m220-ok-1/upper)" <<'PY' || fail "S1 continuity: state did not advance from pre"
import sys
pre, post = sys.argv[1], sys.argv[2]
assert post != "MISSING", post
assert int(post) >= int(pre), (pre, post)
print(f"CONTINUITY_OK pre={pre} post={post}")
PY
LEFTCG=$(dest_cgroups | head -1)
[ -z "$LEFTCG" ]; check "S1 dest cgroup removed by normal teardown (leftover: $LEFTCG)" $?
grep -q "containers/m220-ok-1/rootfs" /proc/self/mountinfo && fail "S1 rootfs still mounted" || note "PASS S1 rootfs unmounted after exit"
no_criu; check "S1 no live CRIU after commit" $?
# C2 order evidence: pending-registered before gate-released in agent log
PL=$(grep -n "pending-registered" "$M/logs/agent-s1.log" | head -1 | cut -d: -f1)
GL=$(grep -n "gate-released" "$M/logs/agent-s1.log" | head -1 | cut -d: -f1)
ev "S1 C2 order: pending-registered line=$PL gate-released line=$GL"
[ -n "$PL" ] && [ -n "$GL" ] && [ "$PL" -lt "$GL" ]; check "S1 C2 registration before gate release" $?
grep -q "committed-running" "$M/logs/agent-s1.log"; check "S1 committed to Running in agent log" $?

# ---------------------------------------------------------------- S2
echo "=== S2 negative post-restore ==="
UNRELATED=0 OBSERVE=0 KILL_AFTER=0
EXEC s2 success "neg-post-restore" m220-negpost-1 err > "$M/logs/exec-s2.log" 2>&1
grep -q "EXEC_ERR_EXPECTED" "$M/logs/exec-s2.log"; check "S2 execute rejected err" $?
grep -q "stage=14" "$M/logs/exec-s2.log"; check "S2 failure stage=POST_RESTORE(14)" $?
[ ! -e /var/lib/kiri/containers/m220-negpost-1 ]; check "S2 base rolled back" $?
[ -z "$(dest_cgroups | head -1)" ]; check "S2 dest cgroup gone" $?
pgrep -x workload >/dev/null && fail "S2 workload survivor" || note "PASS S2 no workload survivor"
grep -q "kill-txn-done" "$M/logs/agent-s2.log"; check "S2 kill transaction ran" $?

# ---------------------------------------------------------------- S3
echo "=== S3 negative pre-resume (CRIU fail-open must be caught) ==="
EXEC s3 success "neg-pre-resume" m220-negpre-1 err > "$M/logs/exec-s3.log" 2>&1
grep -q "EXEC_ERR_EXPECTED" "$M/logs/exec-s3.log"; check "S3 execute rejected err despite CRIU fail-open" $?
grep -q "stage=15" "$M/logs/exec-s3.log"; check "S3 failure stage=PRE_RESUME(15)" $?
grep -q "criu_success=true" "$M/logs/exec-s3.log" && ev "S3 NOTE criu_success=true observed but restore treated FAILED (C1)" || ev "S3 criu_success flag not true"
[ ! -e /var/lib/kiri/containers/m220-negpre-1 ]; check "S3 base rolled back, no resumed workload" $?
[ -z "$(dest_cgroups | head -1)" ]; check "S3 dest cgroup gone" $?
pgrep -x workload >/dev/null && fail "S3 workload survivor/resumed" || note "PASS S3 no workload survivor"

# ---------------------------------------------------------------- S4
echo "=== S4 agent SIGKILL before request send ==="
rm -f "$M/logs/agent-s4.log"
EXEC s4 keep "pause-before-send:25" m220-killstart-1 err > "$M/logs/exec-s4.log" 2>&1 &
S4PID=$!
if wait_log "$M/logs/agent-s4.log" "criu-spawned" 60; then
  AG=$(agent_pid_now); GUARD=$(guardian_pid_now)
  ev "S4 agent=$AG guardian=$GUARD killing agent at $(date +%s.%N)"
  kill -9 "$AG" 2>/dev/null || true
  wait $S4PID 2>/dev/null || true
  for _ in $(seq 1 200); do [ -z "$(guardian_pid_now)" ] && break; sleep 0.1; done
  grep -q "agent lost; recovery proven=true" "$M/logs/agent-s4.log"; check "S4 guardian SIGSTOP-first recovery proven" $?
  DESTCG=$(dest_cgroups | head -1)
  ev "S4 dest after recovery: $DESTCG procs=[$(cat $DESTCG/cgroup.procs 2>/dev/null | tr '\n' ' ')] events=[$(cat $DESTCG/cgroup.events 2>/dev/null | tr '\n' ' ')]"
  [ -z "$(cat $DESTCG/cgroup.procs 2>/dev/null)" ]; check "S4 dest cgroup empty" $?
  no_criu; check "S4 no live CRIU" $?
else
  fail "S4 spawn never reached"; tail -20 "$M/logs/agent-s4.log" "$M/logs/exec-s4.log" 2>/dev/null
  kill $S4PID 2>/dev/null || true
fi

# ---------------------------------------------------------------- S5
echo "=== S5 agent SIGKILL at pre-resume hold (frozen) ==="
EXEC s5 keep "pause-pre-resume:25" m220-killpre-1 err > "$M/logs/exec-s5.log" 2>&1 &
S5PID=$!
if wait_log "$M/logs/agent-s5.log" "barrier-hold script=pre-resume" 90; then
  S5STATE=$(state_of_upper /var/lib/kiri/containers/m220-killpre-1/upper)
  ROOTPID=$(grep -o 'post-restore-census-ok root=[0-9]*' "$M/logs/agent-s5.log" | tail -1 | grep -o '[0-9]*$')
  ev "S5 frozen state=$S5STATE root=$ROOTPID root_starttime=$(starttime_of $ROOTPID) killing agent"
  kill -9 "$(agent_pid_now)" 2>/dev/null || true
  wait $S5PID 2>/dev/null || true
  for _ in $(seq 1 200); do [ -z "$(guardian_pid_now)" ] && break; sleep 0.1; done
  S5STATE2=$(state_of_upper /var/lib/kiri/containers/m220-killpre-1/upper)
  ev "S5 state after guardian recovery=$S5STATE2 (was $S5STATE)"
  [ "$S5STATE" = "$S5STATE2" ]; check "S5 no workload progress across agent death" $?
  DESTCG=$(dest_cgroups | head -1)
  ev "S5 dest=$DESTCG procs=[$(cat $DESTCG/cgroup.procs 2>/dev/null|tr '\n' ' ')] populated=$(grep populated $DESTCG/cgroup.events 2>/dev/null)"
  [ -z "$(cat $DESTCG/cgroup.procs 2>/dev/null)" ]; check "S5 dest empty after recovery" $?
  grep -q "agent lost; recovery proven=true" "$M/logs/agent-s5.log"; check "S5 guardian recovery proven" $?
else
  fail "S5 hold never reached"; tail -30 "$M/logs/agent-s5.log" 2>/dev/null; kill $S5PID 2>/dev/null || true
fi

# ---------------------------------------------------------------- S6
echo "=== S6 agent SIGKILL after positive pre-resume, before thaw ==="
EXEC s6 keep "pause-thaw-pre-resume:25" m220-killthaw-1 err > "$M/logs/exec-s6.log" 2>&1 &
S6PID=$!
if wait_log "$M/logs/agent-s6.log" "respond script=pre-resume success=true" 90; then
  sleep 0.3
  S6STATE=$(state_of_upper /var/lib/kiri/containers/m220-killthaw-1/upper)
  ev "S6 state=$S6STATE killing agent before thaw"
  kill -9 "$(agent_pid_now)" 2>/dev/null || true
  wait $S6PID 2>/dev/null || true
  for _ in $(seq 1 200); do [ -z "$(guardian_pid_now)" ] && break; sleep 0.1; done
  S6STATE2=$(state_of_upper /var/lib/kiri/containers/m220-killthaw-1/upper)
  ev "S6 state after recovery=$S6STATE2 (was $S6STATE)"
  [ "$S6STATE" = "$S6STATE2" ]; check "S6 no progress: killed frozen before thaw" $?
  DESTCG=$(dest_cgroups | head -1)
  [ -z "$(cat $DESTCG/cgroup.procs 2>/dev/null)" ]; check "S6 dest empty" $?
else
  fail "S6 respond never reached"; tail -30 "$M/logs/agent-s6.log" 2>/dev/null; kill $S6PID 2>/dev/null || true
fi

# ---------------------------------------------------------------- S7
echo "=== S7 agent SIGKILL after thaw (commit hold) ==="
EXEC s7 keep "pause-before-commit:25" m220-killcommit-1 err > "$M/logs/exec-s7.log" 2>&1 &
S7PID=$!
if wait_log "$M/logs/agent-s7.log" "commit-hold" 90; then
  ev "S7 commit-hold reached; killing agent (CRIU exited, guardian still armed)"
  kill -9 "$(agent_pid_now)" 2>/dev/null || true
  wait $S7PID 2>/dev/null || true
  for _ in $(seq 1 200); do [ -z "$(guardian_pid_now)" ] && break; sleep 0.1; done
  DESTCG=$(dest_cgroups | head -1)
  ev "S7 dest after recovery: $DESTCG procs=[$(cat $DESTCG/cgroup.procs 2>/dev/null|tr '\n' ' ')]"
  [ -z "$(cat $DESTCG/cgroup.procs 2>/dev/null)" ]; check "S7 dest empty after guardian recovery" $?
  pgrep -x workload >/dev/null && fail "S7 workload survivor" || note "PASS S7 no survivor"
else
  fail "S7 commit-hold never reached"; tail -30 "$M/logs/agent-s7.log" 2>/dev/null; kill $S7PID 2>/dev/null || true
fi

# ---------------------------------------------------------------- S8
echo "=== S8 guardian SIGKILL at pre-resume (agent fail-closed) ==="
EXEC s8 keep "pause-pre-resume:20" m220-guarddie-1 err > "$M/logs/exec-s8.log" 2>&1 &
S8PID=$!
if wait_log "$M/logs/agent-s8.log" "barrier-hold script=pre-resume" 90; then
  GUARD=$(guardian_pid_now)
  ev "S8 killing guardian=$GUARD at pre-resume hold"
  kill -9 "$GUARD" 2>/dev/null || true
  wait $S8PID; S8RC=$?
  grep -q "EXEC_ERR_EXPECTED" "$M/logs/exec-s8.log"; check "S8 agent failed closed on guardian death" $?
  grep -q "guardian died" "$M/logs/agent-s8.log"; check "S8 agent log shows guardian-death fail-closed" $?
  [ ! -e /var/lib/kiri/containers/m220-guarddie-1 ]; check "S8 base rolled back" $?
  pgrep -x workload >/dev/null && fail "S8 survivor" || note "PASS S8 no survivor"
else
  fail "S8 hold never reached"; tail -30 "$M/logs/agent-s8.log" 2>/dev/null; kill $S8PID 2>/dev/null || true
fi

# ---------------------------------------------------------------- S9
echo "=== S9 escaping helper on success path ==="
OBSERVE=3 KILL_AFTER=1 EXEC s9 success "helper" m220-helper-1 ok > "$M/logs/exec-s9.log" 2>&1
grep -q "EXEC_OK" "$M/logs/exec-s9.log"; check "S9 restore succeeded with escaping helper" $?
HELPERS=$(grep -o 'helpers=[0-9]*' "$M/logs/exec-s9.log" | head -1 | cut -d= -f2)
ev "S9 helpers_killed=$HELPERS"
[ "${HELPERS:-0}" -ge 1 ]; check "S9 helper tracked and killed (count>=1)" $?
grep -q "committed-running" "$M/logs/agent-s9.log"; check "S9 committed after helper cleanup" $?
# kill the restored workload from S9 (client exited; agent of S9 is gone with client -> root orphaned?)
# NOTE: exec client kills its agent at exit; the adopted root's parent dies with it only if
# client agent was its parent: the S9 agent exited after client kill, leaving root reparented.
# Find and kill any leftover workload, reporting it as the post-agent-death bound.
sleep 1
if pgrep -x workload >/dev/null; then
  ev "S9 leftover workload after agent exit (documented bound): killing by pid"
  pkill -9 -x workload || true
  sleep 1
fi
pgrep -x workload >/dev/null && fail "S9 survivor after cleanup" || note "PASS S9 cleanup"

# ---------------------------------------------------------------- S10
echo "=== S10 corrupt staging, then retry succeeds ==="
EXEC s10 hold "" m220-corrupt-1 err > "$M/logs/exec-s10.log" 2>&1 &
S10PID=$!
if wait_log "$M/logs/exec-s10.log" "PREPARED_HOLDING" 90; then
  IMG=$(ls /var/lib/kiri/restore-prepare/*/criu/*.img 2>/dev/null | head -1)
  ev "S10 corrupting staged image $IMG"
  printf 'X' | dd of="$IMG" bs=1 seek=10 conv=notrunc status=none
  touch "$M/go-s10"
  wait $S10PID
  grep -q "EXEC_ERR_EXPECTED" "$M/logs/exec-s10.log"; check "S10 corrupt staging fails closed" $?
  [ ! -e /var/lib/kiri/containers/m220-corrupt-1 ]; check "S10 base rolled back" $?
  pgrep -x workload >/dev/null && fail "S10 survivor" || note "PASS S10 no survivor"
else
  fail "S10 hold never reached"; tail -20 "$M/logs/exec-s10.log" 2>/dev/null; kill $S10PID 2>/dev/null || true
fi
OBSERVE=4 KILL_AFTER=1 EXEC s10r success "" m220-retry-ok-1 ok > "$M/logs/exec-s10r.log" 2>&1
grep -q "EXEC_OK" "$M/logs/exec-s10r.log"; check "S10 retry after failure succeeds (fresh attempt)" $?
CG_A=$(grep -o 'cgroup=restore-attempt-[A-Za-z0-9_-]*' "$M/logs/exec-s10.log" | head -1)
CG_B=$(grep -o 'cgroup=restore-attempt-[A-Za-z0-9_-]*' "$M/logs/exec-s10r.log" | head -1)
ev "S10 cgroups: failed=$CG_A retry=$CG_B"
[ -n "$CG_A" ] && [ -n "$CG_B" ] && [ "$CG_A" != "$CG_B" ]; check "S10 retry used a fresh destination cgroup (C5)" $?

# ---------------------------------------------------------------- S11
echo "=== S11 systemd KillMode=mixed agent-death ==="
cat > "$M/run-s11.sh" <<EOS
#!/usr/bin/env bash
export KIRI_PREP_STORE=/var/lib/kiri KIRI_PREP_CKPT="$ELIGIBLE_CKPT" KIRI_PREP_NEW_ID=m220-sysd-1
export KIRI_INIT_BIN=/opt/m220/bin/kiri-init KIRI_AGENT_LOG="$M/logs/agent-s11.log"
export KIRI_RESTORE_FAULT="pause-pre-resume:25" KIRI_EXEC_MODE=keep KIRI_EXEC_EXPECT=err
export KIRI_EXEC_TIMEOUT_SECS=180 KIRI_EXEC_UNRELATED=0 KIRI_EXEC_OBSERVE_SECS=0 KIRI_EXEC_KILL_AFTER=0
# The wrapper stays alive after the client exits on agent EOF
# (like the production daemon/supervisor): unit teardown must not
# SIGKILL the guardian before its C3 recovery completes.
"$M/exec-client" daemon::cri::checkpoint_prepare::tests::restore_execute_vm_client --ignored --exact --nocapture || true
echo S11_CLIENT_DONE
sleep 60
EOS
chmod +x "$M/run-s11.sh"
systemd-run --unit=m220sysd --property=KillMode=mixed "$M/run-s11.sh" > "$M/logs/exec-s11.log" 2>&1 &
S11RUN=$!
if wait_log "$M/logs/agent-s11.log" "barrier-hold script=pre-resume" 90; then
  ev "S11 unit=$(systemctl show m220sysd -p MainPID --value 2>/dev/null) agent=$(agent_pid_now) guardian=$(guardian_pid_now)"
  kill -9 "$(agent_pid_now)" 2>/dev/null || true
  for _ in $(seq 1 200); do [ -z "$(guardian_pid_now)" ] && break; sleep 0.1; done
  grep -q "agent lost; recovery proven=true" "$M/logs/agent-s11.log"; check "S11 guardian recovery under systemd unit" $?
  DESTCG=$(dest_cgroups | head -1)
  ev "S11 dest=$DESTCG procs=[$(cat $DESTCG/cgroup.procs 2>/dev/null|tr '\n' ' ')]"
else
  fail "S11 hold never reached"; tail -30 "$M/logs/agent-s11.log" "$M/logs/exec-s11.log" 2>/dev/null
fi
journalctl -u m220sysd --no-pager -n 300 > "$M/logs/journal-s11.log" 2>/dev/null || true
systemctl stop m220sysd >/dev/null 2>&1 || true
sleep 2
ACT=$(systemctl is-active m220sysd 2>/dev/null || echo missing)
ev "S11 unit after stop: $ACT leftovers: agent=$(agent_pid_now) guardian=$(guardian_pid_now) criu=$(pgrep -x criu | tr '\n' ' ')"
[ -z "$(agent_pid_now)" ] && [ -z "$(guardian_pid_now)" ]; check "S11 unit stop leaves no agent/guardian" $?

echo "=== final sanity ==="
no_criu; check "no live criu at end" $?
pgrep -x workload >/dev/null && fail "workload survivor at end" || note "PASS no workload survivor at end"
LEFTCG=$(dest_cgroups | head -1)
if [ -n "$LEFTCG" ]; then
  ev "leftover dest cgroup (startup-cleanup deferred): $LEFTCG procs=[$(cat $LEFTCG/cgroup.procs 2>/dev/null|tr '\n' ' ')]"
  [ -z "$(cat $LEFTCG/cgroup.procs 2>/dev/null)" ]; check "leftover dest cgroup is empty" $?
fi
start_stack && api GET "/_ping" >/dev/null && note "PASS daemon healthy at end" || fail "daemon unhealthy at end"
echo "=== RESULT fail=$FAIL ==="
[ "$FAIL" = 0 ] && echo "RESULT_OK" || echo "RESULT_FAIL"
exit $FAIL
