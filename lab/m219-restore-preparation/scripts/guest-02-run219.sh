#!/usr/bin/env bash
# GUEST (root): M2.19 restore-preparation + eligibility-readiness evidence.
# Real Kiri daemon+agent+CRIU 4.3.1 in a disposable VM. Proves:
#  - §3.1 standalone CRIU lock matrix (posix/flock/ofd/child/inherited/
#    dir/external holders) + /proc/locks samples;
#  - §3.2/§3.3 environment probes (tcp6 presence states, LSM list/attrs);
#  - a genuine lock-free v2 artifact is now restore-ELIGIBLE
#    (file_locks=absent_proven via the stopped-window proof,
#     established_tcp=absent_proven, security complete on AppArmor);
#  - locked overlays/flock-dir never claim absent_proven;
#  - agent preparation (staging/verify/rootfs/cgroup/pipes/guardian)
#    through the daemon entry + a real agent process, with inspections
#    while held, clean discard, fresh cgroup on retry;
#  - agent SIGKILL during hold and during copy: cleanup or explicit
#    degraded reporting, no leaks, no restored process ever;
#  - guardian clone3-gate selftest under root on a real cgroupfs dir;
#  - M2.15.2 watchdog regression (agent SIGKILL during dump).
# No CRIU restore is ever executed.
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:$PATH
SOCK=/run/kiri/docker.sock
CRI=/run/kiri/cri.sock
M=/tmp/m219
mkdir -p "$M/logs" "$M/state"
# Kept-VM reruns: stale exports/summaries from a previous run must
# not poison this one (checkpoint export refuses to overwrite).
rm -f "$M"/checkpoint-*.tar "$M"/kill.tar "$M/state"/summary-*.json
FAIL=0
note() { echo "M219: $*"; }
fail() { echo "M219-FAIL: $*"; FAIL=1; }
check() { # description, condition-result
  if [ "$2" = "0" ]; then note "PASS: $1"; else fail "FAIL: $1"; fi
}

echo "=== guest env ==="
uname -r; criu --version; criu check 2>&1 | head -3; echo "criu_check_rc=$?"
cat /sys/kernel/security/lsm 2>/dev/null || echo "LSM_LIST_MISSING"
echo "--- /proc/self/attr ---"; ls /proc/self/attr/ 2>&1; cat /proc/self/attr/current 2>&1 | head -1
echo "--- per-lsm attr probe ---"
for n in apparmor selinux; do [ -e "/proc/self/attr/$n/current" ] && echo "attr/$n/current EXISTS $(cat /proc/self/attr/$n/current 2>&1 | head -1)" || echo "attr/$n/current absent"; done

echo "=== TCP table states (§3.2 probes) ==="
probe_tcp() {
  echo "-- $1 --"
  "$@" ls -l /proc/self/net/tcp6 /proc/self/net/if_inet6 /proc/self/net/tcp 2>&1
  "$@" sh -c 'echo tcp6_lines=$(wc -l < /proc/self/net/tcp6 2>/dev/null || echo MISSING) if_inet6_lines=$(wc -l < /proc/self/net/if_inet6 2>/dev/null || echo MISSING)' 2>&1
}
probe_tcp "host netns:" true
probe_tcp "fresh netns:" unshare -n
probe_tcp "netns disable_ipv6:" unshare -n sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null; exec true' 
# (probe_tcp runs "$@" ls ... so the disable case above only sets sysctl
# in a throwaway ns; do a complete in-ns probe:)
unshare -n bash -c '
  echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo "disable_ipv6 write failed"
  echo "in-ns tcp6: $(ls /proc/net/tcp6 2>&1)"
  echo "in-ns if_inet6: $(ls /proc/net/if_inet6 2>&1)"
  echo "in-ns tcp: $(ls /proc/net/tcp 2>&1)"
  ip link set lo up 2>/dev/null
  echo "after lo up tcp6: $(ls /proc/net/tcp6 2>&1)"
' 2>&1 | sed 's/^/NETNS-DISABLED: /'
unshare -n bash -c '
  ip link set lo up 2>/dev/null
  echo "in-ns(lo up) tcp6: $(ls /proc/net/tcp6 2>&1) lines=$(wc -l < /proc/net/tcp6 2>/dev/null)"
' 2>&1 | sed 's/^/NETNS-LO-UP: /'

# ---------------------------------------------------------------------------
echo "=== standalone CRIU lock matrix (§3.1) ==="
gcc -O2 -o "$M/locktool" "$M/scripts/locktool.c" || { echo "LOCKTOOL_BUILD_FAILED"; exit 5; }
LOCKLOG="$M/logs/lock-matrix.log"
: > "$LOCKLOG"
lock_line() { echo "$1" | tee -a "$LOCKLOG"; }

run_lock_exp() { # mode expect_img(present|absent|any) [external_mode]
  local mode=$1 expect=$2 ext=${3:-}
  local dir="$M/locktest-$mode" img="$M/lockimg-$mode"
  rm -rf "$dir" "$img"; mkdir -p "$dir" "$img"
  local extpid=""
  if [ -n "$ext" ]; then
    setsid "$M/locktool" "$ext" "$dir" >/dev/null 2>&1 &
    extpid=$!
    for _ in $(seq 1 50); do [ -f "$dir/ready" ] && break; sleep 0.1; done
    rm -f "$dir/ready"
  fi
  setsid "$M/locktool" "$mode" "$dir" >/dev/null 2>&1 &
  local pid=$!
  for _ in $(seq 1 50); do [ -f "$dir/ready" ] && break; sleep 0.1; done
  local ino majmin
  ino=$(stat -c %i "$dir/lockfile" 2>/dev/null | tr -d '\n')
  # /proc/locks dev encoding: major:minor are the canonical makedev
  # major/minor of st_dev (linux major() strips the encoding).
  majmin=$(python3 -c "
import os
st=os.stat('$dir/lockfile')
dev=st.st_dev
major=((dev>>8)&0xfff)|((dev>>32)&~0xfff)
minor=(dev&0xff)|((dev>>12)&~0xff)
print('%02x:%02x:%d' % (major, minor, st.st_ino))")
  lock_line "LOCKEXP_BEFORE mode=$mode ext=${ext:-none} lockfile_devino=$majmin"
  grep -F "$majmin" /proc/locks >> "$LOCKLOG" 2>/dev/null || lock_line "LOCKEXP_BEFORE mode=$mode no-matching-proc-locks-line"
  criu dump --tree "$pid" --images-dir "$img" --leave-stopped --file-locks \
      --work-dir "$M" -o "lock-$mode.log" -v2 >/dev/null 2>&1
  local rc=$?
  local has="absent"; [ -f "$img/filelocks.img" ] && has="present"
  lock_line "LOCKEXP mode=$mode ext=${ext:-none} dump_rc=$rc filelocks_img=$has expect=$expect"
  if [ "$expect" != "any" ]; then
    if [ "$rc" = "0" ] && [ "$has" = "$expect" ]; then note "PASS lockexp $mode"; else fail "lockexp $mode rc=$rc has=$has expect=$expect"; fi
  fi
  cp "$M/lock-$mode.log" "$M/logs/lock-$mode-dump.log" 2>/dev/null || true
  kill -9 "$pid" 2>/dev/null
  pkill -9 -P "$pid" 2>/dev/null
  [ -n "$extpid" ] && kill -9 "$extpid" 2>/dev/null
  sleep 0.3
}
run_lock_exp none absent
run_lock_exp posix present
run_lock_exp flock present
run_lock_exp ofd present
run_lock_exp posix-child present
run_lock_exp flock-inherited present
run_lock_exp flock-dir any
run_lock_exp open-nolock absent ext-flock
run_lock_exp open-nolock any ext-posix
# unrelated POSIX lock held by an external process on another file
rm -rf "$M/locktest-unrelated" "$M/lockimg-unrelated"; mkdir -p "$M/locktest-unrelated" "$M/lockimg-unrelated"
setsid "$M/locktool" ext-posix "$M/locktest-unrelated" >/dev/null 2>&1 & EXTU=$!
sleep 0.5
mkdir -p "$M/locktest-unrelated2"
setsid "$M/locktool" none "$M/locktest-unrelated2" >/dev/null 2>&1 & PIDU=$!
for _ in $(seq 1 50); do [ -f "$M/locktest-unrelated2/ready" ] && break; sleep 0.1; done
criu dump --tree "$PIDU" --images-dir "$M/lockimg-unrelated" --leave-stopped --file-locks \
    --work-dir "$M" -o lock-unrelated.log -v2 >/dev/null 2>&1
RCU=$?; HASU=absent; [ -f "$M/lockimg-unrelated/filelocks.img" ] && HASU=present
lock_line "LOCKEXP mode=unrelated-ext-posix dump_rc=$RCU filelocks_img=$HASU"
kill -9 "$PIDU" "$EXTU" 2>/dev/null
echo "=== lock matrix done (see $LOCKLOG) ==="

# ---------------------------------------------------------------------------
kill_stack() {
  systemctl stop kiri-m219.service >/dev/null 2>&1 || true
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
    nohup /opt/m219/bin/kiri daemon >>/var/log/kiri-m219-daemon.log 2>&1 &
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
  pgrep -a -x kiri-init || { echo "AGENT_MISSING"; return 1; }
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
starttime_of() { python3 -c 'import sys
t=open(f"/proc/{sys.argv[1]}/stat").read()
print(t.rsplit(") ",1)[1].split()[19])' "$1"; }
state_of() { awk '/^State:/{print $2}' "/proc/$1/status" 2>/dev/null || echo GONE; }
artifacts_now() { find /var/lib/kiri/checkpoints -mindepth 1 -maxdepth 1 -type d ! -name '.*' 2>/dev/null | wc -l; }
CKPT() { # container location expect timeout
  KIRI_CKPT_SOCK="$CRI" KIRI_CKPT_CONTAINER="$1" KIRI_CKPT_LOCATION="$2" \
  KIRI_CKPT_EXPECT="$3" KIRI_CKPT_TIMEOUT="${4:-180}" \
    "$M/ckpt-client" daemon::cri::server::tests::checkpoint_container_vm_client --ignored --exact --nocapture 2>&1
}
PREP() { # mode ckpt newid holdsecs expect(timeout-mode handled by caller env passthrough)
  KIRI_PREP_STORE=/var/lib/kiri KIRI_PREP_CKPT="$2" KIRI_PREP_NEW_ID="$3" \
  KIRI_PREP_MODE="$1" KIRI_PREP_HOLD_SECS="${4:-30}" KIRI_INIT_BIN=/opt/m219/bin/kiri-init \
  KIRI_PREP_TIMEOUT_SECS="${5:-600}" \
    "$M/prep-client" daemon::cri::checkpoint_prepare::tests::restore_prepare_vm_client --ignored --exact --nocapture 2>&1
}
mk_container() { # name image mode lockmode-or-empty
  local name=$1 image=$2 mode=$3 lockmode=${4:-}
  api DELETE "/containers/$name?force=1" >/dev/null || true
  local envjson="null"
  [ -n "$lockmode" ] && envjson="[\"LOCKMODE=$lockmode\"]"
  local payload="{\"Image\":\"$image\",\"Cmd\":[\"/workload\"],\"Env\":$envjson,\"AttachStdout\":true,\"AttachStderr\":true,\"AttachStdin\":false,\"Tty\":false,\"HostConfig\":{\"NetworkMode\":\"$mode\",\"AutoRemove\":false,\"Privileged\":false}}"
  api POST "/containers/create?name=$name" "$payload" >/dev/null
  CID=$(python3 -c 'import json;print(json.load(open("'$M'/state/api-body.json"))["Id"])')
  api POST "/containers/$name/start" >/dev/null
  sleep 2
  PID=$(curl -sS --unix-socket "$SOCK" "http://localhost/containers/$name/json" | python3 -c 'import json,sys;print(json.load(sys.stdin)["State"]["Pid"])')
  UPPER=/var/lib/kiri/containers/$CID/upper
  START=$(starttime_of "$PID")
  echo "container $name image=$image mode=$mode lockmode=${lockmode:-none} cid=$CID host_pid=$PID upper=$UPPER"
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
    "has_filelocks_img": any(f["path"] == "criu/filelocks.img" for f in files),
    "criu_files": len(files),
    "hashes_ok": hash_ok,
    "established_tcp": m["network"]["shape"]["established_tcp"],
    "net_mode": m["network"]["mode"],
    "apparmor_label": m["security"]["apparmor_label"],
    "selinux_label": m["security"]["selinux_label"],
    "security_complete": all(m["security"][k] is not None for k in m["security"]),
    "eligible": m["eligibility"]["eligible"],
    "reasons": m["eligibility"]["reasons"],
    "stdio": m["stdio"],
    "limits": m["destination_spec"]["limits"],
}
json.dump(summary, open(out, "w"), indent=1, sort_keys=True)
print("SUMMARY", json.dumps(summary, sort_keys=True))
PY
}

echo "=== stack + images ==="
start_stack || { echo "STACK_FAILED"; exit 4; }
ensure_image m219counter workload.c || { echo "IMAGE_FAILED"; exit 5; }
ensure_image m219locks workload-locks.c || { echo "IMAGE_FAILED_LOCKS"; exit 5; }

# ---------------------------------------------------------------------------
echo "=== lock-free capture: eligibility gate ==="
N0=$(artifacts_now)
mk_container m219-none m219counter:v1 none ""
require_agent || { echo "AGENT_FAILED"; exit 4; }
sleep 2
ls -l "/proc/$PID/net/tcp6" "/proc/$PID/net/if_inet6" 2>&1 | tee "$M/logs/container-tcp6-probe.log" || true
echo "container tcp6 lines: $(wc -l < /proc/$PID/net/tcp6 2>/dev/null || echo MISSING)" | tee -a "$M/logs/container-tcp6-probe.log"
CKPT "$CID" "$M/checkpoint-none.tar" ok 180 | tee "$M/logs/ckpt-none.log"
grep -q CKPT_OK "$M/logs/ckpt-none.log" || fail "lock-free checkpoint client failed"
manifest_summary "$M/checkpoint-none.tar" "$M/state/summary-none.json" | tee "$M/logs/summary-none.log"
python3 - "$M/state/summary-none.json" <<'PY' || fail "lock-free eligibility assertions failed"
import json, sys
s = json.load(open(sys.argv[1]))
assert s["file_locks"] == "absent_proven", s
assert s["established_tcp"] == "absent_proven", s
assert s["apparmor_label"] is not None and s["selinux_label"] is not None, s
assert s["security_complete"], s
assert s["eligible"] is True and s["reasons"] == [], s
assert s["hashes_ok"], s
print("ELIGIBLE_ARTIFACT_OK", s["checkpoint_id"])
PY
ELIGIBLE_CKPT=$(python3 -c 'import json;print(json.load(open("'$M'/state/summary-none.json"))["checkpoint_id"])')
echo "ELIGIBLE_CKPT=$ELIGIBLE_CKPT" | tee -a "$M/logs/summary-none.log"
[ "$(artifacts_now)" = $((N0 + 1)) ] || fail "expected exactly one new artifact (none)"
# original still running after capture
case "$(state_of "$PID")" in T|t) fail "lock-free root left stopped";; esac

# ---------------------------------------------------------------------------
echo "=== locked captures never claim absent_proven ==="
for lm in flock posix ofd flockdir; do
  mk_container "m219-$lm" m219locks:v1 none "$lm"
  require_agent >/dev/null || { echo "AGENT_FAILED"; exit 4; }
  sleep 2
  # lock must be visible: show /proc/locks lines for the workload pid's lockfile inode
  python3 - "$PID" "$lm" <<'PY' >> "$M/logs/lock-captures-proc-locks.log" 2>&1 || true
import os, sys
pid, mode = sys.argv[1], sys.argv[2]
print(f"--- container lockmode={mode} pid={pid} ---")
for fd in sorted(os.listdir(f"/proc/{pid}/fd"), key=lambda s: int(s) if s.isdigit() else 0):
    try:
        st = os.stat(f"/proc/{pid}/fd/{fd}")
    except OSError:
        continue
    dev = st.st_dev
    major = ((dev >> 8) & 0xfff) | ((dev >> 32) & ~0xfff)
    minor = (dev & 0xff) | ((dev >> 12) & ~0xff)
    print(f"fd={fd} devino={major:02x}:{minor:02x}:{st.st_ino}")
print(open("/proc/locks").read())
PY
  CKPT "$CID" "$M/checkpoint-$lm.tar" ok 180 | tee "$M/logs/ckpt-$lm.log"
  if grep -q CKPT_OK "$M/logs/ckpt-$lm.log"; then
    manifest_summary "$M/checkpoint-$lm.tar" "$M/state/summary-$lm.json" | tee "$M/logs/summary-$lm.log"
    python3 - "$M/state/summary-$lm.json" "$lm" <<'PY' || fail "locked capture assertions failed"
import json, sys
s = json.load(open(sys.argv[1])); lm = sys.argv[2]
assert s["file_locks"] != "absent_proven", (lm, s)
print(f"LOCKED_OK mode={lm} file_locks={s['file_locks']} img={s['has_filelocks_img']} eligible={s['eligible']} reasons={s['reasons']}")
PY
  else
    note "lockmode=$lm capture refused by CRIU/client (fail-closed, recorded): $(tail -2 $M/logs/ckpt-$lm.log)"
    echo "LOCKMODE_CAPTURE_REFUSED mode=$lm" >> "$M/logs/summary-$lm.log"
  fi
  api DELETE "/containers/m219-$lm?force=1" >/dev/null || true
done

# ---------------------------------------------------------------------------
echo "=== bridged capture (G12 regression) ==="
mk_container m219-bridge m219counter:v1 bridge ""
require_agent >/dev/null || true
sleep 2
CKPT "$CID" "$M/checkpoint-bridge.tar" ok 180 | tee "$M/logs/ckpt-bridge.log"
if grep -q CKPT_OK "$M/logs/ckpt-bridge.log" && [ -f "$M/checkpoint-bridge.tar" ]; then
  manifest_summary "$M/checkpoint-bridge.tar" "$M/state/summary-bridge.json" | tee "$M/logs/summary-bridge.log"
  python3 -c '
import json
s=json.load(open("'$M'/state/summary-bridge.json"))
assert "unsupported_network_mode" in s["reasons"], s
print("BRIDGED_INELIGIBLE_OK", s["reasons"])' || fail "bridged assertions"
else
  note "bridged capture rejected at admission (recorded)"
fi

# ---------------------------------------------------------------------------
prep_agent_pid() {
  # The prep agent is the live kiri-init with the bare binary as its
  # exact cmdline (guardian/gated carry the restore-guardian arg;
  # zombies show [kiri-init] and never match the exact string).
  ps -eo pid=,stat=,args= | awk '$3=="/opt/m219/bin/kiri-init" && $2!~/Z/ {print $1; exit}'
}
echo "=== guardian selftest (real cgroupfs, root) ==="
mkdir -p /sys/fs/cgroup/m219st 2>/dev/null || true
/opt/m219/bin/kiri-init restore-guardian-selftest /sys/fs/cgroup/m219st 2>&1 | tee "$M/logs/guardian-selftest.log"
grep -q SELFTEST_OK "$M/logs/guardian-selftest.log" || fail "guardian selftest failed"
rmdir /sys/fs/cgroup/m219st 2>/dev/null || true

# ---------------------------------------------------------------------------
echo "=== preparation through daemon entry + real agent ==="
kill_stack
sleep 1
# Hold mode: inspect prepared state from outside while it lives.
PREP hold "$ELIGIBLE_CKPT" m219-restored-1 25 600 > "$M/logs/prep-hold.log" 2>&1 &
PREPPID=$!
for _ in $(seq 1 600); do grep -q PREPARED_HOLDING "$M/logs/prep-hold.log" 2>/dev/null && break; kill -0 $PREPPID 2>/dev/null || break; sleep 0.5; done
grep -q PREPARED_HOLDING "$M/logs/prep-hold.log" || { cat "$M/logs/prep-hold.log"; fail "prepare-hold never reached holding state"; }
cat "$M/logs/prep-hold.log" | tee -a "$M/logs/prep-inspect.log"
AGENTPID=$(prep_agent_pid || pgrep -n -x kiri-init || true)
note "prep agent pid=$AGENTPID"
echo "--- ps tree (agent/guardian/gated) ---" | tee -a "$M/logs/prep-inspect.log"
ps -eo pid,ppid,stat,comm,args 2>/dev/null | grep -E "kiri-init|restore-guardian" | grep -v grep | tee -a "$M/logs/prep-inspect.log" || true
echo "--- mountinfo rootfs ---" | tee -a "$M/logs/prep-inspect.log"
grep -F "containers/m219-restored-1/rootfs" /proc/self/mountinfo | tee -a "$M/logs/prep-inspect.log" || fail "prepared overlay mount missing"
[ -f /var/lib/kiri/containers/m219-restored-1/upper/state.txt ] && note "PASS upper extracted" || fail "upper/state.txt missing"
ls -l /var/lib/kiri/containers/m219-restored-1/upper/ | tee -a "$M/logs/prep-inspect.log"
for f in hostname hosts resolv.conf; do
  [ -f "/run/kiri/m219-restored-1/$f" ] || fail "etc staging $f missing"
done
note "etc staged: $(ls /run/kiri/m219-restored-1/ 2>/dev/null)"
ATTEMPT=$(grep -o 'attempt=attempt-[A-Za-z0-9_-]*' "$M/logs/prep-hold.log" | head -1 | cut -d= -f2)
CG=$(find /sys/fs/cgroup -name "restore-$ATTEMPT" -type d 2>/dev/null | head -1)
note "prepared cgroup: $CG"
[ -n "$CG" ] || fail "prepared cgroup not found"
if [ -n "$CG" ]; then
  echo "cgroup.procs lines: $(wc -l < $CG/cgroup.procs 2>/dev/null)" | tee -a "$M/logs/prep-inspect.log"
  echo "memory.max: $(cat $CG/memory.max 2>/dev/null) cpu.max: $(cat $CG/cpu.max 2>/dev/null)" | tee -a "$M/logs/prep-inspect.log"
  # Exactly one process: the guardian's gated INERT launcher (comm
  # kiri-init, blocked on the gate). No workload, no CRIU.
  NPROC=$(wc -l < $CG/cgroup.procs 2>/dev/null | tr -d ' ')
  GATEDPID=$(head -1 $CG/cgroup.procs 2>/dev/null)
  echo "gated pid=$GATEDPID comm=$(cat /proc/$GATEDPID/comm 2>/dev/null) cmdline=$(tr '\0' ' ' < /proc/$GATEDPID/cmdline 2>/dev/null)" | tee -a "$M/logs/prep-inspect.log"
  [ "$NPROC" = "1" ] || fail "prepared cgroup must hold exactly the gated inert child, got $NPROC"
  [ "$(cat /proc/$GATEDPID/comm 2>/dev/null)" = "kiri-init" ] || fail "gated child comm unexpected"
fi
echo "agent pipe fds:" | tee -a "$M/logs/prep-inspect.log"
ls -l /proc/$AGENTPID/fd 2>/dev/null | grep -c "pipe:" | tee -a "$M/logs/prep-inspect.log" || true
echo "criu processes during hold (must be none):" | tee -a "$M/logs/prep-inspect.log"
pgrep -a criu | tee -a "$M/logs/prep-inspect.log" || echo "none" | tee -a "$M/logs/prep-inspect.log"
wait $PREPPID; PRC=$?
grep -q DISCARDED "$M/logs/prep-hold.log" && [ "$PRC" = "0" ] || fail "hold+discard client failed rc=$PRC"
[ ! -e /var/lib/kiri/containers/m219-restored-1 ] || fail "base leaked after discard"
[ ! -e /run/kiri/m219-restored-1 ] || fail "etc staging leaked after discard"
LEFTCG=$(find /sys/fs/cgroup -name "restore-$ATTEMPT" -type d 2>/dev/null | head -1)
[ -z "$LEFTCG" ] || fail "cgroup leaked after discard: $LEFTCG"
note "PASS hold+discard clean"

# Fresh cgroup on retry (different attempt -> different cgroup name).
PREP prepare "$ELIGIBLE_CKPT" m219-restored-2 0 600 2>&1 | tee "$M/logs/prep-retry.log"
grep -q PREPARE_OK "$M/logs/prep-retry.log" || fail "retry prepare failed"
grep -q DISCARD_OK "$M/logs/prep-retry.log" || fail "retry discard failed"
CG1=$(grep -o 'cgroup=restore-attempt-[A-Za-z0-9_-]*' "$M/logs/prep-hold.log" | head -1)
CG2=$(grep -o 'cgroup=restore-attempt-[A-Za-z0-9_-]*' "$M/logs/prep-retry.log" | head -1)
note "cgroup attempt1=$CG1 attempt2=$CG2"
[ -n "$CG1" ] && [ -n "$CG2" ] && [ "$CG1" != "$CG2" ] || fail "retry must allocate a fresh cgroup"

echo "=== agent SIGKILL during hold -> startup cleanup ==="
PREP keep "$ELIGIBLE_CKPT" m219-killed-1 0 600 > "$M/logs/prep-keep.log" 2>&1 &
KEEPPID=$!
for _ in $(seq 1 600); do grep -q PREPARED_HOLDING "$M/logs/prep-keep.log" 2>/dev/null && break; kill -0 $KEEPPID 2>/dev/null || break; sleep 0.5; done
grep -q PREPARED_HOLDING "$M/logs/prep-keep.log" || { cat "$M/logs/prep-keep.log"; fail "keep-mode never holding"; }
KILLAGENT=$(prep_agent_pid || pgrep -n -x kiri-init || true)
note "killing prep agent $KILLAGENT (SIGKILL) with attempt held"
kill -9 "$KILLAGENT" 2>/dev/null || true
sleep 2
kill -9 "$KEEPPID" 2>/dev/null || true
wait $KEEPPID 2>/dev/null || true
echo "after kill: base exists? $([ -e /var/lib/kiri/containers/m219-killed-1 ] && echo yes || echo no)" | tee -a "$M/logs/prep-kill.log"
echo "after kill: staging entries: $(ls /var/lib/kiri/restore-prepare/ 2>/dev/null)" | tee -a "$M/logs/prep-kill.log"
# Next agent start must clean the recorded attempt (or report degraded).
PREP prepare "$ELIGIBLE_CKPT" m219-restored-3 0 600 2>&1 | tee "$M/logs/prep-after-kill.log"
grep -q PREPARE_OK "$M/logs/prep-after-kill.log" || fail "prepare after agent kill failed"
grep -q DISCARD_OK "$M/logs/prep-after-kill.log" || fail "discard after kill failed"
[ ! -e /var/lib/kiri/containers/m219-killed-1 ] || fail "killed attempt base leaked past startup cleanup"
LEFTOK=""; for d in /var/lib/kiri/restore-prepare/*/; do [ -e "$d" ] && LEFTOK="$LEFTOK $d"; done
[ -z "$LEFTOK" ] || fail "stale staging leaked past startup cleanup:$LEFTOK"
LEFTCG=$(find /sys/fs/cgroup -name "restore-attempt-*" -type d 2>/dev/null | head -1)
[ -z "$LEFTCG" ] || fail "killed attempt cgroup leaked: $LEFTCG"
note "PASS agent-kill hold cleanup"

echo "=== agent SIGKILL during preparation copy (big artifact) ==="
# Capture a big (256MiB upper) lock-free artifact first via the stack.
start_stack || { echo "STACK_FAILED_BIG"; exit 4; }
ensure_image m219locks workload-locks.c || true
mk_container m219-big m219locks:v1 none bigfile
require_agent >/dev/null || { echo "AGENT_FAILED_BIG"; exit 4; }
for _ in $(seq 1 120); do [ -f "$UPPER/big.bin" ] && [ "$(stat -c %s $UPPER/big.bin 2>/dev/null || echo 0)" -ge 268435456 ] && break; sleep 1; done
note "bigfile size: $(stat -c %s $UPPER/big.bin 2>/dev/null || echo missing)"
CKPT "$CID" "$M/checkpoint-big.tar" ok 540 | tee "$M/logs/ckpt-big.log"
grep -q CKPT_OK "$M/logs/ckpt-big.log" || fail "big capture failed"
manifest_summary "$M/checkpoint-big.tar" "$M/state/summary-big.json" | tee "$M/logs/summary-big.log"
BIG_CKPT=$(python3 -c 'import json;print(json.load(open("'$M'/state/summary-big.json"))["checkpoint_id"])')
note "big ckpt=$BIG_CKPT"
kill_stack; sleep 1
PREP prepare "$BIG_CKPT" m219-bigprep-1 0 600 > "$M/logs/prep-big-kill.log" 2>&1 &
BIGPID=$!
HIT=""
for _ in $(seq 1 3000); do
  if ! kill -0 "$BIGPID" 2>/dev/null; then HIT="client-done"; break; fi
  if [ -d /var/lib/kiri/restore-prepare ] && ls /var/lib/kiri/restore-prepare/*/rootfs/upper.tar >/dev/null 2>&1; then
    SZ=$(stat -c %s /var/lib/kiri/restore-prepare/*/rootfs/upper.tar 2>/dev/null | head -1)
    if [ -n "$SZ" ] && [ "$SZ" -gt 1048576 ]; then HIT="copying sz=$SZ"; break; fi
  fi
  sleep 0.02
done
note "big-copy kill window: $HIT"
BIGAGENT=$(prep_agent_pid || pgrep -n -x kiri-init || true)
[ -n "$BIGAGENT" ] && kill -9 "$BIGAGENT" 2>/dev/null || true
wait $BIGPID 2>/dev/null; echo "big prep client rc=$?" | tee -a "$M/logs/prep-big-kill.log"
sleep 2
# Recovery run: fresh agent must startup-clean the killed attempt's
# staging (no record yet if killed during copy) and prepare cleanly.
PREP prepare "$BIG_CKPT" m219-bigprep-2 0 600 2>&1 | tee "$M/logs/prep-big-retry.log"
grep -q PREPARE_OK "$M/logs/prep-big-retry.log" || fail "big retry prepare failed"
grep -q DISCARD_OK "$M/logs/prep-big-retry.log" || fail "big retry discard failed"
LEFTOK=""; for d in /var/lib/kiri/restore-prepare/*/; do [ -e "$d" ] && LEFTOK="$LEFTOK $d"; done
[ -z "$LEFTOK" ] || fail "big-kill staging leaked:$LEFTOK"
[ ! -e /var/lib/kiri/containers/m219-bigprep-1 ] || fail "big-kill base leaked"
note "PASS agent-kill during copy cleanup"

# ---------------------------------------------------------------------------
echo "=== watchdog regression (agent SIGKILL during stopped dump) ==="
start_stack || { echo "STACK_FAILED_WD"; exit 4; }
mk_container m219-kill m219counter:v1 none ""
require_agent >/dev/null || { echo "AGENT_FAILED_WD"; exit 4; }
dd if=/dev/zero of="$UPPER/bigfile.bin" bs=1M count=512 status=none || fail "bigfile write"
sync
PRE_STATE=$(cat "$UPPER/state.txt" 2>/dev/null || echo 0)
BEFORE=$(artifacts_now)
( CKPT "$CID" "$M/kill.tar" Internal 300 > "$M/logs/ckpt-kill.log" 2>&1 ) &
CLIENT_BG=$!
HIT=""; WD_PID=""
for _ in $(seq 1 3000); do
  if ! kill -0 "$CLIENT_BG" 2>/dev/null; then HIT="client-done"; break; fi
  WDP=$(pgrep -f checkpoint-resume-watchdog | head -1 || true)
  if [ -n "$WDP" ]; then
    STNOW=$(state_of "$PID")
    case "$STNOW" in T|t) HIT="stopped-window"; WD_PID=$WDP; break;; esac
    if pgrep -f "criu dump --tree $PID " >/dev/null; then HIT="criu-running"; WD_PID=$WDP; break; fi
  fi
  sleep 0.005
done
note "kill window=$HIT watchdog=${WD_PID:-none} root_state=$(state_of "$PID")"
if [ "$HIT" = "criu-running" ] || [ "$HIT" = "stopped-window" ]; then
  AGENT_PID=$(prep_agent_pid || true)
  kill -9 "$AGENT_PID" || fail "agent kill failed"
  sleep 8
  ST=$(state_of "$PID")
  case "$ST" in T|t|GONE) fail "root not resumed after agent death (state=$ST)";; esac
  [ "$(starttime_of "$PID" 2>/dev/null)" = "$START" ] || fail "root identity changed after watchdog recovery"
  CUR=$(cat "$UPPER/state.txt" 2>/dev/null || echo 0)
  [ "$CUR" -ge "$((PRE_STATE + 2))" ] 2>/dev/null || fail "workload did not progress after watchdog recovery (pre=$PRE_STATE cur=$CUR)"
  [ -n "$WD_PID" ] && [ -d "/proc/$WD_PID" ] && fail "watchdog still alive after recovery"
  [ "$(artifacts_now)" = "$BEFORE" ] || fail "artifact published despite agent death"
  echo "WATCHDOG_REGRESSION_OK pre=$PRE_STATE post=$CUR" | tee -a "$M/logs/watchdog.log"
else
  fail "watchdog kill window never hit (HIT=$HIT)"
fi
pkill -9 -f ckpt-client >/dev/null 2>&1 || true
wait "$CLIENT_BG" 2>/dev/null || true
kill -9 "$PID" 2>/dev/null || true

echo "=== final sanity: no restore ever ran ==="
RUNNING_CRIU=$(ps -eo stat=,comm= | awk '$2=="criu" && $1!~/Z/ {print}' | head -1)
[ -z "$RUNNING_CRIU" ] || fail "a CRIU process is still running at end: $RUNNING_CRIU"
note "PASS no live criu process at end (zombies excluded)"
grep -R "swrk" "$M/logs" >/dev/null 2>&1 && fail "swrk mention in logs" || note "PASS no swrk in logs"
start_stack && api GET "/_ping" >/dev/null && note "PASS daemon healthy at end"

echo "=== RESULT fail=$FAIL ==="
[ "$FAIL" = 0 ] && echo "RESULT_OK" || echo "RESULT_FAIL"
exit $FAIL
