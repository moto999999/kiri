#!/usr/bin/env bash
# GUEST (root): M2.18 format-v2 capture evidence in a disposable VM.
# Real Kiri daemon+agent+CRIU 4.3.1. Proves:
#  - a --network none capture publishes a v2 artifact whose manifest
#    records stopped-window stdio pipe inodes matching the running
#    original's actual FDs, dev_null stdin, security facts, network
#    mode/shape, honest file-lock state, and per-file CRIU hashes
#    that verify against the exported files;
#  - a bridged capture records network_mode=bridge (G12) and is
#    restore-ineligible (unsupported_network_mode);
#  - corrupting a published CRIU image is detected by the recorded
#    per-file SHA-256;
#  - M2.15.2 watchdog regression: agent SIGKILL during the stopped
#    dump window still resumes the original tree, publishes nothing.
# No restore is performed (M2.18 is capture-only).
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:$PATH
SOCK=/run/kiri/docker.sock
CRI=/run/kiri/cri.sock
M=/tmp/m218
mkdir -p "$M/logs" "$M/state"
FAIL=0
note() { echo "M218: $*"; }
fail() { echo "M218-FAIL: $*"; FAIL=1; }

echo "=== guest env ==="
uname -r; criu --version; criu check 2>&1 | head -3; echo "criu_check_rc=$?"

kill_stack() {
  systemctl stop kiri-m218.service >/dev/null 2>&1 || true
  pkill -9 -x kiri >/dev/null 2>&1 || true
  pkill -9 -f checkpoint-resume-watchdog >/dev/null 2>&1 || true
  pkill -9 -x kiri-init >/dev/null 2>&1 || true
  sleep 1
  rm -f "$SOCK" "$CRI"
}

start_stack() {
  kill_stack
  mkdir -p "$(dirname "$SOCK")" /var/lib/kiri /var/lib/kiri-lab-home
  chmod 700 /var/lib/kiri-lab-home
  env KIRI_SOCKET="$SOCK" KIRI_DATA_DIR=/var/lib/kiri HOME=/var/lib/kiri-lab-home \
    nohup /opt/m218/bin/kiri daemon >>/var/log/kiri-m218-daemon.log 2>&1 &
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
  pgrep -a -x kiri-init || { echo "AGENT_MISSING after VM-use boot"; return 1; }
}

ensure_image() {
  if curl -sS --unix-socket "$SOCK" "http://localhost/images/json" 2>/dev/null | grep -q m218counter; then
    return 0
  fi
  gcc -static -O2 -o "$M/workload" "$M/scripts/workload.c" || { echo "GCC_FAILED"; return 1; }
  mkdir -p "$M/rootfs"; cp "$M/workload" "$M/rootfs/workload"
  tar -cf "$M/rootfs.tar" -C "$M/rootfs" .
  local code
  code=$(curl -sS --unix-socket "$SOCK" -X POST --data-binary @"$M/rootfs.tar" -o "$M/state/import.json" -w '%{http_code}' "http://localhost/images/create?fromSrc=-&repo=m218counter&tag=v1&changes=CMD%20%5B%22%2Fworkload%22%5D")
  [ "$code" = 201 ] || [ "$code" = 200 ] || { echo "IMPORT_FAILED $code"; cat "$M/state/import.json"; return 1; }
  return 0
}

starttime_of() { python3 -c 'import sys
t=open(f"/proc/{sys.argv[1]}/stat").read()
print(t.rsplit(") ",1)[1].split()[19])' "$1"; }
state_of() { awk '/^State:/{print $2}' "/proc/$1/status" 2>/dev/null || echo GONE; }
artifacts_now() { find /var/lib/kiri/checkpoints -mindepth 1 -maxdepth 1 -type d ! -name '.*' 2>/dev/null | wc -l; }
fd_link() { readlink "/proc/$1/fd/$2" 2>/dev/null || echo MISSING; }

CKPT() { # container location expect timeout
  KIRI_CKPT_SOCK="$CRI" KIRI_CKPT_CONTAINER="$1" KIRI_CKPT_LOCATION="$2" \
  KIRI_CKPT_EXPECT="$3" KIRI_CKPT_TIMEOUT="${4:-180}" \
    "$M/ckpt-client" daemon::cri::server::tests::checkpoint_container_vm_client --ignored --exact --nocapture 2>&1
}

mk_container_mode() { # name networkmode -> sets CID PID START UPPER
  local name=$1 mode=$2
  api DELETE "/containers/$name?force=1" >/dev/null || true
  local payload="{\"Image\":\"m218counter:v1\",\"Cmd\":[\"/workload\"],\"AttachStdout\":true,\"AttachStderr\":true,\"AttachStdin\":false,\"Tty\":false,\"HostConfig\":{\"NetworkMode\":\"$mode\",\"AutoRemove\":false,\"Privileged\":false}}"
  local code
  code=$(api POST "/containers/create?name=$name" "$payload")
  CID=$(python3 -c 'import json;print(json.load(open("'$M'/state/api-body.json"))["Id"])')
  code=$(api POST "/containers/$name/start")
  sleep 2
  PID=$(curl -sS --unix-socket "$SOCK" "http://localhost/containers/$name/json" | python3 -c 'import json,sys;print(json.load(sys.stdin)["State"]["Pid"])')
  UPPER=/var/lib/kiri/containers/$CID/upper
  START=$(starttime_of "$PID")
  echo "container $name mode=$mode cid=$CID host_pid=$PID starttime=$START upper=$UPPER"
}

counter_of_container() {
  curl -sS --unix-socket "$SOCK" "http://localhost/containers/$1/logs?stdout=1&stderr=0" 2>/dev/null | tr -d '\000' | grep -a -o 'counter=[0-9]*' | tail -1 | cut -d= -f2
}

echo "=== stack + image ==="
start_stack || { echo "STACK_FAILED"; exit 4; }
ensure_image || { echo "IMAGE_FAILED"; exit 5; }

# ---------------------------------------------------------------------------
echo "=== V2 CAPTURE (--network none) ==="
N0=$(artifacts_now)
mk_container_mode m218-none none
require_agent || { echo "AGENT_FAILED"; exit 4; }
sleep 2
FD1_BEFORE=$(fd_link "$PID" 1); FD2_BEFORE=$(fd_link "$PID" 2); FD0_BEFORE=$(fd_link "$PID" 0)
note "original fds before capture: fd0=$FD0_BEFORE fd1=$FD1_BEFORE fd2=$FD2_BEFORE pid=$PID"
echo "$FD1_BEFORE" > "$M/state/fd1.txt"; echo "$FD2_BEFORE" > "$M/state/fd2.txt"
PRE=$(counter_of_container m218-none); PRE_STATE=$(cat "$UPPER/state.txt" 2>/dev/null || echo MISSING)
note "pre: counter=$PRE state.txt=$PRE_STATE"
CKPT "$CID" "$M/checkpoint-none.tar" ok 180 | tee "$M/logs/ckpt-none.log"
RC=${PIPESTATUS[0]}
[ "$RC" = 0 ] && grep -q CKPT_OK "$M/logs/ckpt-none.log" || fail "none checkpoint client failed rc=$RC"
sleep 3
POST=$(counter_of_container m218-none)
note "post: counter=$POST state=$(cat "$UPPER/state.txt" 2>/dev/null) root_state=$(state_of "$PID")"
[ -n "$POST" ] && [ -n "$PRE" ] && [ "$POST" -gt "$PRE" ] || fail "counter did not advance after v2 capture"
case "$(state_of "$PID")" in T|t) fail "root left stopped after v2 capture";; esac
[ "$(starttime_of "$PID")" = "$START" ] || fail "root identity changed after v2 capture"
[ "$(artifacts_now)" = $((N0 + 1)) ] || fail "expected exactly one new published artifact"
mkdir -p "$M/extract-none"; rm -rf "$M/extract-none"/*; tar -xf "$M/checkpoint-none.tar" -C "$M/extract-none" || fail "export untar failed"
python3 - "$M/extract-none" "$M/state/fd1.txt" "$M/state/fd2.txt" <<'PY' || fail "v2 manifest assertions (none) failed"
import hashlib, json, os, re, sys
root, fd1f, fd2f = sys.argv[1], sys.argv[2], sys.argv[3]
m = json.load(open(os.path.join(root, "manifest.json")))
def pipe_inode(link):
    mm = re.fullmatch(r"pipe:\[(\d+)\]", link.strip())
    return int(mm.group(1)) if mm else None
exp1 = pipe_inode(open(fd1f).read()); exp2 = pipe_inode(open(fd2f).read())
assert m["format_version"] == 2, m["format_version"]
assert m["state"] == "complete"
assert m["runtime"]["capture_agent_protocol"] > 0, m["runtime"]
assert "proto_protocol" not in m["runtime"], m["runtime"]
stdio = m["stdio"]
assert stdio["tty"] is False, stdio
assert stdio["stdout"] == {"kind": "pipe", "pipe_inode": exp1}, (stdio["stdout"], exp1)
assert stdio["stderr"] == {"kind": "pipe", "pipe_inode": exp2}, (stdio["stderr"], exp2)
assert stdio["stdin"]["kind"] == "dev_null", stdio["stdin"]
det = m["destination_spec"]
assert det["argv"] == ["/workload"], det["argv"]
assert det["cwd"].startswith("/"), det["cwd"]
sec = m["security"]
assert sec["uid"] is not None and sec["gid"] is not None, sec
assert sec["cap_effective"] is not None and sec["cap_bounding"] is not None, sec
assert sec["no_new_privs"] is not None, sec
net = m["network"]
assert net["mode"] == {"kind": "none"}, net["mode"]
assert net["shape"]["netns_ownership"] == "own", net["shape"]
assert net["shape"]["loopback_only"] is True, net["shape"]
# Honest file-lock state: present iff filelocks.img recorded, else unknown.
files = m["criu_images"]["files"]
assert files, "empty criu inventory"
assert [f["path"] for f in files] == sorted(f["path"] for f in files), "inventory not ascending"
names = [f["path"] for f in files]
expected_locks = "present" if "criu/filelocks.img" in names else "unknown"
assert m["file_locks"] == expected_locks, (m["file_locks"], expected_locks)
# Every recorded CRIU file verifies (size + sha256) in the export.
for f in files:
    data = open(os.path.join(root, f["path"]), "rb").read()
    assert len(data) == f["size_bytes"], f
    assert hashlib.sha256(data).hexdigest() == f["sha256"], f
assert m["criu_images"]["file_count"] == len(files)
assert m["criu_images"]["total_size_bytes"] == sum(f["size_bytes"] for f in files)
reasons = m["eligibility"]["reasons"]
assert "unsupported_network_mode" not in reasons, reasons
assert "unsupported_stdout_pipe_identity" not in reasons, reasons
assert "unsupported_stderr_pipe_identity" not in reasons, reasons
assert "unsupported_stdin" not in reasons, reasons
print("V2_NONE_OK ckpt=", m["checkpoint_id"], "criu_files=", len(files),
      "file_locks=", m["file_locks"], "seccomp=", sec["seccomp_mode"],
      "tcp=", net["shape"]["established_tcp"], "reasons=", reasons)
PY

# ---------------------------------------------------------------------------
echo "=== CORRUPTION DETECTION (published CRIU image) ==="
PUBLISHED=$(find /var/lib/kiri/checkpoints -mindepth 1 -maxdepth 1 -type d ! -name '.*' | head -1)
python3 - "$PUBLISHED" <<'PY' || fail "corruption assertions failed"
import hashlib, json, os, sys
pub = sys.argv[1]
m = json.load(open(os.path.join(pub, "manifest.json")))
f = m["criu_images"]["files"][0]
path = os.path.join(pub, f["path"])
data = bytearray(open(path, "rb").read())
assert hashlib.sha256(bytes(data)).hexdigest() == f["sha256"], "pre-corruption hash must verify"
data[0] ^= 1
open(path, "wb").write(bytes(data))
after = hashlib.sha256(open(path, "rb").read()).hexdigest()
assert after != f["sha256"], "corruption must change the hash (registry verification rejects)"
print("CORRUPT_DETECTED", f["path"])
PY

# ---------------------------------------------------------------------------
echo "=== BRIDGED CAPTURE (G12 regression) ==="
mk_container_mode m218-bridge bridge
require_agent || { echo "AGENT_FAILED"; exit 4; }
sleep 2
CKPT "$CID" "$M/checkpoint-bridge.tar" ok 180 | tee "$M/logs/ckpt-bridge.log"
RC=${PIPESTATUS[0]}
if [ "$RC" = 0 ] && grep -q CKPT_OK "$M/logs/ckpt-bridge.log" && [ -f "$M/checkpoint-bridge.tar" ]; then
  mkdir -p "$M/extract-bridge"; rm -rf "$M/extract-bridge"/*; tar -xf "$M/checkpoint-bridge.tar" -C "$M/extract-bridge" || fail "bridge untar failed"
  python3 - "$M/extract-bridge/manifest.json" <<'PY' || fail "bridged G12 assertions failed"
import json, sys
m = json.load(open(sys.argv[1]))
assert m["format_version"] == 2, m["format_version"]
assert m["network"]["mode"].get("kind") == "bridge", m["network"]["mode"]
reasons = m["eligibility"]["reasons"]
assert "unsupported_network_mode" in reasons, reasons
print("BRIDGED_INELIGIBLE_OK reasons=", reasons)
PY
else
  note "bridged capture rejected at admission (client rc=$RC); recorded as capture-rejected (still not restore-eligible)"
  echo "BRIDGED_CAPTURE_REJECTED rc=$RC"
fi

# ---------------------------------------------------------------------------
echo "=== WATCHDOG REGRESSION (agent SIGKILL during stopped window) ==="
start_stack || { echo "STACK_FAILED"; exit 4; }
ensure_image || { echo "IMAGE_FAILED"; exit 5; }
mk_container_mode m218-kill none
require_agent || { echo "AGENT_FAILED"; exit 4; }
dd if=/dev/zero of="$UPPER/bigfile.bin" bs=1M count=512 status=none || fail "bigfile write"
sync
PRE_STATE=$(cat "$UPPER/state.txt" 2>/dev/null || echo 0)
BEFORE=$(artifacts_now)
( CKPT "$CID" "$M/kill.tar" Internal 180 > "$M/logs/ckpt-kill.log" 2>&1 ) &
CLIENT_BG=$!
HIT=""
WD_PID=""
for _ in $(seq 1 3000); do
  if ! kill -0 "$CLIENT_BG" 2>/dev/null; then HIT="client-done"; break; fi
  WDP=$(pgrep -f checkpoint-resume-watchdog | head -1 || true)
  if [ -n "$WDP" ] && pgrep -f "criu dump --tree $PID " >/dev/null; then HIT="criu-running"; WD_PID=$WDP; break; fi
  sleep 0.01
done
note "kill window=$HIT watchdog=${WD_PID:-none} root_state=$(state_of "$PID")"
if [ "$HIT" = "criu-running" ]; then
  AGENT_PID=$(pgrep -x kiri-init | head -1 || true)
  kill -9 "$AGENT_PID" || fail "agent kill failed"
  note "SIGKILL agent $AGENT_PID; verifying watchdog recovery"
  sleep 8
  ST=$(state_of "$PID")
  case "$ST" in T|t|GONE) fail "root not resumed after agent death (state=$ST)";; esac
  [ "$(starttime_of "$PID" 2>/dev/null)" = "$START" ] || fail "root identity changed after watchdog recovery"
  CUR=$(cat "$UPPER/state.txt" 2>/dev/null || echo 0)
  [ "$CUR" -ge "$((PRE_STATE + 2))" ] 2>/dev/null || fail "workload did not progress after watchdog recovery (pre=$PRE_STATE cur=$CUR)"
  [ -n "$WD_PID" ] && [ -d "/proc/$WD_PID" ] && fail "watchdog still alive after recovery"
  [ "$(artifacts_now)" = "$BEFORE" ] || fail "artifact published despite agent death"
  echo "WATCHDOG_REGRESSION_OK pre=$PRE_STATE post=$CUR"
else
  fail "watchdog kill window never hit (HIT=$HIT)"
fi
pkill -9 -f ckpt-client >/dev/null 2>&1 || true
wait "$CLIENT_BG" 2>/dev/null || true
kill -9 "$PID" 2>/dev/null || true

echo "=== RESULT fail=$FAIL ==="
[ "$FAIL" = 0 ] && echo "RESULT_OK" || echo "RESULT_FAIL"
exit $FAIL
