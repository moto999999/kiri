#!/usr/bin/env bash
# GUEST (root): M2.17 restore-adoption PoC driver in disposable VM.
# Phases (M217_PHASES space-separated): clone synth real systemd
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:$PATH
M=/tmp/m217
S=$M/scripts
mkdir -p "$M/logs" "$M/results" "$M/state" "$M/synth"
SUMMARY="$M/results/summary.txt"
: > "$SUMMARY"
FAIL=0
PHASES=${M217_PHASES:-clone synth real systemd}
note() { echo "M217: $*"; echo "M217: $*" >> "$SUMMARY"; }
fail() { echo "M217-FAIL: $*"; echo "M217-FAIL: $*" >> "$SUMMARY"; FAIL=1; }
has_phase() { case " $PHASES " in *" $1 "*) return 0;; *) return 1;; esac; }

echo "=== guest env ==="
uname -r; uname -m; /usr/local/sbin/criu --version; /usr/local/sbin/criu check 2>&1 | head -3; echo "criu_check_rc=$?"
python3 -c "import google.protobuf; print('protobuf', google.protobuf.__version__)" 2>&1 || true
ls -lh /opt/m217/bin/m217_launcher /opt/m217/pylib/rpc_pb2.py 2>&1
test -f /opt/m217/pylib/rpc_pb2.py || { echo "RPC_PB2_MISSING"; exit 4; }

starttime_of() { python3 -c 'import sys
t=open(f"/proc/{sys.argv[1]}/stat").read()
print(t.rsplit(") ",1)[1].split()[19])' "$1" 2>/dev/null || echo GONE; }

summary_add() { echo "SCENARIO $1 VERDICT $2" >> "$SUMMARY"; }

# Judge an agent-self-kill scenario via guardian result + state file.
# $1 name $2 scenario-log $3 state-file $4 mode(eq|any)
judge_agent_die() {
  local name=$1 log=$2 statef=$3 mode=${4:-eq} rdir=${5:-$M/results}
  local gres="$rdir/$name.guardian.jsonl"
  local apid="" gpid=""
  gpid=$(python3 - "$gres" <<'PY' 2>/dev/null || echo ""
import json,sys
for ln in open(sys.argv[1]):
    try: o=json.loads(ln)
    except Exception: continue
    if o.get("event")=="HELLO_GUARDIAN":
        print(o.get("pid")); break
PY
)
  echo "judge $name guardian_pid=$gpid"
  if [ -n "$gpid" ]; then
    for _ in $(seq 1 100); do [ ! -d "/proc/$gpid" ] && break; sleep 0.2; done
  fi
  python3 - "$name" "$gres" "$log" "$statef" "$mode" "$rdir/$name.judge.txt" <<'PY'
import json,sys,re
name,gres,alog,statef,mode,outp=sys.argv[1:7]
events=[]
try:
    events=[]
    for x in open(gres):
        try: events.append(json.loads(x))
        except Exception: continue  # FASTSTOP text lines share the file
except Exception as e:
    print(f"JUDGE {name} no guardian result: {e}"); sys.exit(1)
rec=[e for e in events if e.get("event")=="RECOVERY_DONE"]
kill_ev=[e for e in events if e.get("event")=="CGROUP_KILL_WRITTEN"]
criukill=[e for e in events if e.get("event")=="CRIU_PIDFD_SIGKILL"]
final_state=None
try: final_state=open(statef).read().strip()
except Exception as e: final_state=f"ERR {e}"
baseline=None
for ln in open(alog):
    if "FREEZE_PROOF" in ln:
        try:
            o=json.loads(ln.split("[agent] ",1)[1])
            baseline=o["proof"]["state_at_freeze"]
        except Exception: pass
    if "PRERESUME_RECEIVED_BEFORE_FREEZE" in ln:
        m=re.search(r'"state_at_notify": "([^"]*)"', ln)
        if m: baseline=m.group(1)
last=rec[-1] if rec else {}
empty=(last.get("empty_proof") or {}).get("empty")
ok = bool(rec) and empty is True
if mode=="eq":
    ok = ok and (baseline is not None) and (str(baseline)==str(final_state))
detail={
 "recovery_events": len(rec),
 "empty_proof": empty,
 "guardian_reap_attempt": last.get("guardian_reap_attempt"),
 "frozen_first": last.get("frozen_first"),
 "criu_pidfd_sigkill_events": criukill,
 "cgroup_kill_events": kill_ev,
 "baseline_state": baseline, "final_state": final_state, "mode": mode,
}
open(outp,"w").write(json.dumps(detail,indent=1)+"\n")
print(f"JUDGE {name} ok={ok} detail={detail}")
sys.exit(0 if ok else 1)
PY
  local rc=$?
  if [ $rc = 0 ]; then summary_add "$name" PASS; note "agent-die judge $name PASS"; else summary_add "$name" FAIL; fail "agent-die judge $name"; fi
}

# ------------------------------------------------------------------ clone
if has_phase clone; then
echo "=== PHASE clone: clone3 CLONE_PARENT|CLONE_PIDFD semantics ==="
python3 "$S/clone_parent_poc.py" > "$M/logs/clone-poc.log" 2>&1
CRC=$?
cat "$M/logs/clone-poc.log"
if grep -q "CLONEPOC_DONE failures=\[\]" "$M/logs/clone-poc.log" && [ $CRC = 0 ]; then
  summary_add clone-poc PASS; note "clone poc PASS"
else
  summary_add clone-poc FAIL; fail "clone poc rc=$CRC (see log)"
fi
fi

# ------------------------------------------------------------------ synth prep
prep_synth() {
  has_phase synth || has_phase systemd || return 0
  [ -f "$M/synth/state/dump-counter.txt" ] && return 0
  echo "=== synth dump prep ==="
  mkdir -p "$M/synth/state"
  python3 "$S/synth_dump.py" "$M/synth/root" "$M/synth/images" "$M/synth/state" "$M/synth-workload-static" > "$M/logs/synth-dump.log" 2>&1
  local rc=$?
  cat "$M/logs/synth-dump.log"
  [ $rc = 0 ] && grep -q SYNTH_DUMP_OK "$M/logs/synth-dump.log" || fail "synth dump rc=$rc"
  ls "$M/synth/images" | head -40
  echo "synth images count=$(ls "$M/synth/images" | wc -l)" >> "$SUMMARY"
}
prep_synth_root() { # name -> sets SYNROOT
  local name=$1
  SYNROOT="$M/synth/roots/$name/root"
  rm -rf "$M/synth/roots/$name"
  mkdir -p "$SYNROOT"/{proc,dev,tmp,run}
  cp "$M/synth-workload-static" "$SYNROOT/workload"
  chmod 755 "$SYNROOT/workload"
  cp "$M/synth/state/dump-counter.txt" "$SYNROOT/state.txt" 2>/dev/null || echo 0 > "$SYNROOT/state.txt"
  echo 0 > "$SYNROOT/child.txt"
}

run_synth() { # name launcher_mode
  local name=$1 mode=${2:-criu}
  prep_synth_root "$name"
  local fd1 fd2
  fd1=$(cat "$M/synth/state/orig-fd1.txt"); fd2=$(cat "$M/synth/state/orig-fd2.txt")
  note "--- synth scenario $name mode=$mode orig_fd1=$fd1 orig_fd2=$fd2 ---"
  timeout 240 python3 "$S/m217_harness.py" agent \
    --scenario "$name" \
    --images "$M/synth/images" --root "$SYNROOT" \
    --dest-cgroup "/sys/fs/cgroup/m217/$name" \
    --orig-fd1 "$fd1" --orig-fd2 "$fd2" \
    --state-file "$SYNROOT/state.txt" \
    --launcher-mode "$mode" \
    --heartbeat-file "$M/results/$name-heartbeat.log" \
    --result-dir "$M/results" \
    > "$M/logs/$name.log" 2>&1
  local rc=$?
  echo "scenario $name harness rc=$rc"
  grep -a "M217_RESULT\|VERDICT" "$M/logs/$name.log" | tail -3 || true
  case "$name" in
    agent-die-*)
      local mode2=eq
      [ "$name" = "agent-die-after-thaw" ] && mode2=any
      judge_agent_die "$name" "$M/logs/$name.log" "$SYNROOT/state.txt" "$mode2"
      ;;
    *)
      local verdict
      verdict=$(grep -a -o 'VERDICT[^"]*"[^"]*"' "$M/logs/$name.log" | tail -1 || true)
      if [ $rc = 0 ] && grep -aq '"verdict": "PASS"' "$M/results/$name.agent.jsonl" 2>/dev/null; then
        summary_add "$name" PASS; note "synth $name PASS"
      elif [ $rc = 0 ] && grep -aq 'EXPECTED_FAILOPEN_OBSERVED' "$M/results/$name.agent.jsonl" 2>/dev/null; then
        summary_add "$name" EXPECTED_FAILOPEN_OBSERVED; note "synth $name FAIL-OPEN OBSERVED (expected evidence)"
      else
        summary_add "$name" FAIL; fail "synth $name rc=$rc verdict=$verdict (see logs/$name.log)"
      fi
      ;;
  esac
  # dest cgroup should be empty; record independent check
  local ev
  ev=$(cat "/sys/fs/cgroup/m217/$name/cgroup.events" 2>/dev/null | tr '\n' ' ')
  echo "dest $name events after: $ev procs=$(cat /sys/fs/cgroup/m217/$name/cgroup.procs 2>/dev/null | tr '\n' ' ')" >> "$SUMMARY"
}

if has_phase synth; then
  prep_synth
  if [ -f "$M/synth/state/dump-counter.txt" ]; then
  run_synth happy criu
  run_synth happy-two-stage criu
  run_synth negative-nofreeze criu
  run_synth negative-freeze-kill criu
  run_synth postrestore-negative criu
  run_synth agent-die-preresume-before-freeze criu
  run_synth agent-die-preresume-after-freeze criu
  run_synth agent-die-after-positive-before-thaw criu
  run_synth agent-die-after-thaw criu
  run_synth guardian-die-preresume criu
  run_synth criu-kill-midrestore criu
  run_synth helper-cleanup criu-helper
  run_synth helper-escape criu-helper-escape
  else
    fail "synth dump missing; synth scenarios skipped"
  fi
fi

# ------------------------------------------------------------------ real M2.15 artifact
if has_phase real; then
echo "=== PHASE real: fresh M2.15 capture + harness restore ==="
SOCK=/run/kiri/docker.sock; CRI=/run/kiri/cri.sock
mkdir -p /tmp/m2151/logs /tmp/m2151/state
api() {
  local method=$1 path=$2 data=${3-}
  if [ -n "$data" ]; then
    curl -sS --unix-socket "$SOCK" -X "$method" -H 'Content-Type: application/json' --data "$data" -o /tmp/m2151/state/api-body.json -w '%{http_code}' "http://localhost$path"
  else
    curl -sS --unix-socket "$SOCK" -X "$method" -o /tmp/m2151/state/api-body.json -w '%{http_code}' "http://localhost$path"
  fi
}
kill_stack() {
  pkill -9 -x kiri >/dev/null 2>&1 || true
  pkill -9 -f checkpoint-resume-watchdog >/dev/null 2>&1 || true
  pkill -9 -x kiri-init >/dev/null 2>&1 || true
  sleep 1; rm -f "$SOCK" "$CRI"
}
kill_stack
mkdir -p "$(dirname "$SOCK")" /var/lib/kiri /var/lib/kiri-lab-home; chmod 700 /var/lib/kiri-lab-home
env KIRI_SOCKET="$SOCK" KIRI_DATA_DIR=/var/lib/kiri HOME=/var/lib/kiri-lab-home nohup /opt/m215/bin/kiri daemon >>/var/log/kiri-m217-daemon.log 2>&1 &
for _ in $(seq 1 90); do [ -S "$SOCK" ] && [ -S "$CRI" ] && break; sleep 1; done
[ -S "$SOCK" ] || { echo "DAEMON_SOCKET_MISSING"; FAIL=1; }
# import image (workload2 compiled in guest as /workload)
gcc -static -O2 -o /tmp/m217/workload /tmp/m217/scripts/workload2.c || fail "workload build real"
mkdir -p /tmp/m217/real-rootfs; cp /tmp/m217/workload /tmp/m217/real-rootfs/workload
tar -cf /tmp/m217/real-rootfs.tar -C /tmp/m217/real-rootfs .
CODE=$(curl -sS --unix-socket "$SOCK" -X POST --data-binary @/tmp/m217/real-rootfs.tar -o /tmp/m2151/state/import.json -w '%{http_code}' "http://localhost/images/create?fromSrc=-&repo=m217counter&tag=v1&changes=CMD%20%5B%22%2Fworkload%22%5D")
echo "import code=$CODE"
[ "$CODE" = 201 ] || [ "$CODE" = 200 ] || fail "image import rc=$CODE $(cat /tmp/m2151/state/import.json)"
api DELETE "/containers/m217src?force=1" >/dev/null || true
PAYLOAD='{"Image":"m217counter:v1","Cmd":["/workload"],"AttachStdout":true,"AttachStderr":true,"AttachStdin":false,"Tty":false,"HostConfig":{"NetworkMode":"none","AutoRemove":false,"Privileged":false}}'
CODE=$(api POST "/containers/create?name=m217src" "$PAYLOAD")
CID=$(python3 -c 'import json;print(json.load(open("/tmp/m2151/state/api-body.json"))["Id"])')
CODE=$(api POST "/containers/m217src/start")
sleep 3
RPID=$(curl -sS --unix-socket "$SOCK" "http://localhost/containers/m217src/json" | python3 -c 'import json,sys;print(json.load(sys.stdin)["State"]["Pid"])')
echo "real container cid=$CID host_pid=$RPID"
echo "CID=$CID RPID=$RPID" > /tmp/m217/state/real-container.txt
for fd in 0 1 2; do echo "src fd$fd -> $(readlink /proc/$RPID/fd/$fd 2>/dev/null)"; done
grep -E '^(Name|State|PPid|NSpid)' /proc/$RPID/status || true
echo "src cgroup: $(cat /proc/$RPID/cgroup)"
grep overlay /proc/$RPID/mountinfo | head -2 || true
RFD1=$(readlink /proc/$RPID/fd/1 | sed -E 's/pipe:\[([0-9]+)\]/\1/')
RFD2=$(readlink /proc/$RPID/fd/2 | sed -E 's/pipe:\[([0-9]+)\]/\1/')
RFD0=$(readlink /proc/$RPID/fd/0 2>/dev/null || echo missing)
echo "orig fd0=$RFD0 fd1=$RFD1 fd2=$RFD2" | tee /tmp/m217/state/real-fds.txt
# capture via CRI client (same tested client as M2.15)
CKPT() {
  KIRI_CKPT_SOCK="$CRI" KIRI_CKPT_CONTAINER="$1" KIRI_CKPT_LOCATION="$2" \
  KIRI_CKPT_EXPECT="$3" KIRI_CKPT_TIMEOUT="${4:-180}" \
    /tmp/m2151/ckpt-client daemon::cri::server::tests::checkpoint_container_vm_client --ignored --exact --nocapture 2>&1
}
sleep 2
PRE=$(curl -sS --unix-socket "$SOCK" "http://localhost/containers/m217src/logs?stdout=1&stderr=0" 2>/dev/null | tr -d '\000' | grep -a -o 'counter=[0-9]*' | tail -1)
echo "pre-capture counter=$PRE"
CKPT "$CID" "/tmp/m217/checkpoint.tar" ok 180 | tee "$M/logs/real-ckpt.log"
CRC=${PIPESTATUS[0]}
[ "$CRC" = 0 ] && grep -q CKPT_OK "$M/logs/real-ckpt.log" || fail "real capture failed rc=$CRC"
sleep 2
POST=$(curl -sS --unix-socket "$SOCK" "http://localhost/containers/m217src/logs?stdout=1&stderr=0" 2>/dev/null | tr -d '\000' | grep -a -o 'counter=[0-9]*' | tail -1)
echo "post-capture counter=$POST (original resumed)"
mkdir -p "$M/extract"; rm -rf "$M/extract"; mkdir -p "$M/extract"
tar -xf /tmp/m217/checkpoint.tar -C "$M/extract" || fail "checkpoint untar"
python3 - "$M/extract/manifest.json" > "$M/results/real-manifest-summary.json" <<'PY' || fail "manifest parse"
import json,sys,hashlib,os
m=json.load(open(sys.argv[1]))
print(json.dumps(m,indent=1)[:6000])
assert m["format_version"]==1
assert m["state"]=="complete"
print("MANIFEST_OK", m["checkpoint_id"], "criu_files=", m["criu_images"]["file_count"], file=sys.stderr)
PY
ls "$M/extract/criu" | sort > "$M/results/real-criu-images.txt"
(cd "$M/extract/criu" && sha256sum * | sort -k2) > "$M/results/real-criu-images.sha256"
echo "real images: $(ls "$M/extract/criu" | wc -l) fileslocks_present=$([ -f "$M/extract/criu/filelocks.img" ] && echo yes || echo no)" >> "$SUMMARY"

LOWER=$(grep -oE 'lowerdir=[^,]+' /proc/$RPID/mountinfo | head -1 | cut -d= -f2 | cut -d: -f1)
if [ -d "/var/lib/kiri/layers/$LOWER" ]; then LAYER=/var/lib/kiri/layers/$LOWER; else LAYER=$LOWER; fi
echo "lower=$LOWER layer=$LAYER" | tee /tmp/m217/state/real-layer.txt

prep_real_root() { # name -> REALROOT REALUPPER REALETC state-file
  local name=$1
  REALROOT="$M/real/$name/rootfs"
  REALUPPER="$M/real/$name/upper"
  REALETC="$M/real/etc-$name"
  rm -rf "$M/real/$name" "$REALETC"
  mkdir -p "$REALUPPER" "$M/real/$name/work" "$REALROOT" "$REALETC"
  tar -xpf "$M/extract/rootfs/upper.tar" -C "$REALUPPER" --numeric-owner --acls --xattrs || fail "upper extract $name"
  mountpoint -q "$REALROOT" && umount "$REALROOT" || true
  mount -t overlay overlay -o "lowerdir=$LAYER,upperdir=$REALUPPER,workdir=$M/real/$name/work,redirect_dir=nofollow,uuid=on,nouserxattr" "$REALROOT" || fail "overlay mount $name"
  cp "$M/extract/external/etc-hostname" "$REALETC/hostname"
  cp "$M/extract/external/etc-hosts" "$REALETC/hosts"
  cp "$M/extract/external/etc-resolv.conf" "$REALETC/resolv.conf"
  echo "prep_real $name upper_state=$(cat "$REALUPPER/state.txt" 2>/dev/null) pre_counter=$PRE"
}

run_real() { # label behavior launcher_mode
  local name=$1 behavior=$2 mode=${3:-criu}
  prep_real_root "$name"
  note "--- real scenario $name behavior=$behavior mode=$mode ---"
  timeout 240 python3 "$S/m217_harness.py" agent \
    --scenario "$behavior" --label "$name" \
    --images "$M/extract/criu" --root "$REALROOT" \
    --dest-cgroup "/sys/fs/cgroup/m217/$name" \
    --ext-hostname "$REALETC/hostname" --ext-hosts "$REALETC/hosts" --ext-resolvconf "$REALETC/resolv.conf" \
    --orig-fd1 "$RFD1" --orig-fd2 "$RFD2" \
    --state-file "$REALUPPER/state.txt" \
    --launcher-mode "$mode" \
    --heartbeat-file "$M/results/$name-heartbeat.log" \
    --result-dir "$M/results" \
    > "$M/logs/$name.log" 2>&1
  local rc=$?
  echo "real $name rc=$rc state_after=$(cat "$REALUPPER/state.txt" 2>/dev/null)"
  case "$behavior" in
    agent-die-*)
      judge_agent_die "$name" "$M/logs/$name.log" "$REALUPPER/state.txt" eq
      ;;
    *)
      if [ $rc = 0 ] && grep -aq '"verdict": "PASS"' "$M/results/$name.agent.jsonl" 2>/dev/null; then
        summary_add "$name" PASS; note "real $name PASS"
      elif [ $rc = 0 ] && grep -aq 'EXPECTED_FAILOPEN_OBSERVED' "$M/results/$name.agent.jsonl" 2>/dev/null; then
        summary_add "$name" EXPECTED_FAILOPEN_OBSERVED; note "real $name FAIL-OPEN OBSERVED"
      else
        summary_add "$name" FAIL; fail "real $name rc=$rc (see logs/$name.log)"
      fi
      ;;
  esac
  mountpoint -q "$REALROOT" && umount "$REALROOT" || true
  sleep 0.5
}

run_real real-happy happy criu
run_real real-negative-freeze-kill negative-freeze-kill criu
run_real real-agentdie-preresume agent-die-preresume-after-freeze criu
fi

# ------------------------------------------------------------------ systemd
if has_phase systemd; then
echo "=== PHASE systemd: KillMode=mixed supervisor->agent->guardian ==="
prep_synth
systemd_run() { # unit scenario-name harness-scenario destname
  local unit=$1 hscen=$2 destname=$3
  prep_synth_root "$destname"
  local fd1 fd2
  fd1=$(cat "$M/synth/state/orig-fd1.txt"); fd2=$(cat "$M/synth/state/orig-fd2.txt")
  local behavior=$hscen
  cat > "/etc/systemd/system/$unit.service" <<UNIT
[Unit]
Description=Kiri M2.17 PoC unit
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/bin/python3 $S/m217_harness.py supervisor --scenario $behavior --label $destname --images $M/synth/images --root $SYNROOT --dest-cgroup /sys/fs/cgroup/m217/$destname --orig-fd1 $fd1 --orig-fd2 $fd2 --state-file $SYNROOT/state.txt --launcher-mode criu --result-dir $M/results-sys-$destname
StandardOutput=append:$M/logs/$destname.log
StandardError=append:$M/logs/$destname.log
Delegate=yes
KillMode=mixed
Restart=no
UMask=0027
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl restart "$unit.service" || { fail "systemd start $unit"; return; }
  sleep 1
  echo "unit $unit: $(systemctl show $unit -p MainPID,SubState,KillMode | tr '\n' ' ')"
  # poll recompletion: supervisor exits after guardian done (agentdie) or
  # harness PASS line appears in unit log
  local done=""
  for _ in $(seq 1 120); do
    if grep -aq "M217_RESULT\|supervisor.*guardian gone" "$M/logs/$destname.log" 2>/dev/null; then done=yes; break; fi
    systemctl is-active "$unit.service" >/dev/null 2>&1 || break
    sleep 2
  done
  echo "unit $unit after: $(systemctl show $unit -p MainPID,SubState,ActiveState | tr '\n' ' ')"
  journalctl -u "$unit" --no-pager -n 40 2>/dev/null | tail -20 || true
  if [ "$behavior" = "agent-die-preresume-after-freeze" ]; then
    judge_agent_die "$destname" "$M/logs/$destname.log" "$SYNROOT/state.txt" eq "$M/results-sys-$destname"
  else
    if grep -aq '"verdict": "PASS"' "$M/results-sys-$destname/$destname.agent.jsonl" 2>/dev/null; then
      summary_add "$destname" PASS; note "systemd $destname PASS"
    else
      summary_add "$destname" FAIL; fail "systemd $destname (see logs/$destname.log)"
    fi
  fi
  MAINPID_BEFORE_STOP=$(systemctl show $unit -p MainPID --value 2>/dev/null || echo 0)
  systemctl stop "$unit.service" || true
  sleep 2
  echo "unit $unit stopped: $(systemctl show $unit -p MainPID,ActiveState,SubState | tr '\n' ' ') left_harness=$(pgrep -af m217_harness || echo none)"
  # dest cgroup from stopped unit: may be removed by systemd; check procs if exists
  if [ -d "/sys/fs/cgroup/m217/$destname" ]; then
    echo "dest $destname procs after stop: $(cat /sys/fs/cgroup/m217/$destname/cgroup.procs 2>/dev/null | tr '\n' ' ') events=$(cat /sys/fs/cgroup/m217/$destname/cgroup.events 2>/dev/null | tr '\n' ' ')"
  fi
  pgrep -af m217_harness && fail "harness left after systemd stop $destname" || true
}
systemd_run kiri-m217-happy happy systemd-happy
systemd_run kiri-m217-agentdie agent-die-preresume-after-freeze systemd-agentdie
fi

echo "=== final ==="
cat "$SUMMARY"
if [ "$FAIL" = 0 ]; then echo "RESULT_OK"; else echo "RESULT_FAIL"; fi
exit "$FAIL"
