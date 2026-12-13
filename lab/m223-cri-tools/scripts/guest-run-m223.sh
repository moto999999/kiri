#!/usr/bin/env bash
# GUEST (root): M2.23 native-CRI critest evidence in a disposable VM.
# Runs ONLY inside the lab VM. Starts a dedicated Kiri daemon instance
# (dedicated sockets + data dirs), proves exclusive runtime access,
# smoke-checks the native CRI endpoint with crictl, runs the complete
# unfiltered official critest v1.37.0 suite (unless FOCUS is set for a
# focused remediation rerun), then proves post-suite cleanup.
#
# Evidence root: /var/tmp/m223/$RUN_LABEL/ (env.txt, exclusivity.txt,
# smoke.txt, critest.log, critest.json, critest.junit.xml, summary.txt,
# cleanup.txt, command.txt). Daemon log: /var/log/kiri-m223-daemon.log.
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN_LABEL="${RUN_LABEL:-baseline}"
FOCUS="${FOCUS:-}"
case "$RUN_LABEL" in
  baseline|final) [ -z "$FOCUS" ] || { echo "REFUSED: focus filters are forbidden for $RUN_LABEL full runs"; exit 2; } ;;
  focused) ;;
  *) echo "REFUSED: unknown RUN_LABEL $RUN_LABEL"; exit 2 ;;
esac

CRI_SOCK=/run/kiri-cri-test/cri.sock
DOCKER_SOCK=/run/kiri-cri-test/docker.sock
KIRI_DATA_DIR=/var/lib/kiri-m223
KIRI_HOME=/var/lib/kiri-m223-home
BIN_DIR=/opt/m223/bin
WORK=/var/tmp/m223/$RUN_LABEL
REPORT_DIR=$WORK/report
DLOG=/var/log/kiri-m223-daemon.log
PAUSE_IMAGE=registry.k8s.io/pause:3.10.2
mkdir -p "$WORK" "$REPORT_DIR"
: > "$DLOG"

step() { echo "=== STEP: $* ==="; }
fail() { echo "RESULT=FAIL:$1 $2"; exit 1; }

CRICTL=(crictl --runtime-endpoint "unix://$CRI_SOCK" --image-endpoint "unix://$CRI_SOCK")

# --- G0: environment capture ---------------------------------------------
step "G0 guest environment"
{
  echo "hostname: $(hostname)"
  echo "os-release:"; cat /etc/os-release
  echo "uname: $(uname -a)"
  echo "arch: $(uname -m)"
  echo "cgroup mode: $(stat -fc %T /sys/fs/cgroup 2>/dev/null)"
  echo "lsm active: $(cat /sys/kernel/security/lsm 2>/dev/null || echo none-readable)"
  echo "apparmor enabled: $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo absent)"
  echo "selinux enabled: $(cat /sys/fs/selinux/enforce 2>/dev/null || echo absent)"
  echo "cpu: $(nproc)"; free -h | head -2; df -h / /var/tmp | tail -n +1
  echo "ip_forward: $(sysctl -n net.ipv4.ip_forward 2>/dev/null)"
  echo "kiri binaries:"; sha256sum "$BIN_DIR/kiri" "$BIN_DIR/kiri-init" 2>&1
  echo "kiri --version: $("$BIN_DIR/kiri" --version 2>&1 | head -1)"
  echo "critest --version: $(critest --version 2>&1 | head -3)"
  echo "critest sha256: $(sha256sum "$(command -v critest)")"
  echo "crictl --version: $(crictl --version 2>&1 | head -1)"
  echo "cni plugins:"; ls /opt/cni/bin 2>&1 | tr '\n' ' '; echo
  echo "cni conflist:"; cat /etc/cni/net.d/10-bridge.conflist 2>&1
} | tee "$WORK/env.txt"
[ "$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" = cgroup2fs ] || fail 3 "cgroup v2 missing in guest"
[ -x "$BIN_DIR/kiri" ] && [ -x "$BIN_DIR/kiri-init" ] || fail 3 "guest kiri binaries missing"
[ "$(id -u)" -eq 0 ] || fail 2 "must run as root inside the VM"

# --- G1: fresh dedicated daemon -------------------------------------------
step "G1 start dedicated Kiri daemon (fresh data dirs)"
# Stop only this lab's daemon by its dedicated socket ownership; then
# wipe ONLY the dedicated M2.23 data/home dirs (disposable VM).
if [ -S "$CRI_SOCK" ]; then
  for pid in $(ss -xlp 2>/dev/null | grep "$CRI_SOCK" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
    kill "$pid" 2>/dev/null || true
  done
  sleep 2
fi
pkill -TERM -x kiri >/dev/null 2>&1 || true
sleep 1
pkill -9 -x kiri >/dev/null 2>&1 || true
rm -rf "$KIRI_DATA_DIR" "$KIRI_HOME"
mkdir -p "$(dirname "$CRI_SOCK")" "$KIRI_DATA_DIR" "$KIRI_HOME"
chmod 700 "$KIRI_HOME"
env KIRI_SOCKET="$DOCKER_SOCK" KIRI_CRI_SOCKET="$CRI_SOCK" KIRI_DATA_DIR="$KIRI_DATA_DIR" \
    HOME="$KIRI_HOME" KIRI_CRI_SANDBOX_IMAGE="$PAUSE_IMAGE" \
    nohup "$BIN_DIR/kiri" daemon >>"$DLOG" 2>&1 &
echo "daemon launcher pid $!"
for _ in $(seq 1 90); do [ -S "$CRI_SOCK" ] && [ -S "$DOCKER_SOCK" ] && break; sleep 1; done
[ -S "$CRI_SOCK" ] || { tail -50 "$DLOG"; fail 4 "cri socket missing: $CRI_SOCK"; }
[ -S "$DOCKER_SOCK" ] || { tail -50 "$DLOG"; fail 4 "docker socket missing: $DOCKER_SOCK"; }
ls -l "$(dirname "$CRI_SOCK")"
stat -c '%n type=%F owner=%U group=%G mode=%a' "$CRI_SOCK" "$DOCKER_SOCK"
ss -xlp 2>/dev/null | grep -E 'cri.sock|docker.sock' || echo "(ss -xlp unavailable)"

# --- G2: exclusive-access proof (before smoke/suite) ----------------------
step "G2 exclusive-access proof"
{
  echo "kubelet/k3s/containerd/cri-dockerd processes:"
  pgrep -a -f 'kubelet|k3s|containerd|cri-dockerd' || echo "  none"
  echo "all kiri processes:"
  pgrep -a -x kiri || echo "  none"
  echo "cri socket owner:"
  ss -xlp 2>/dev/null | grep "$CRI_SOCK" || echo "  (unavailable)"
} | tee "$WORK/exclusivity.txt"
if pgrep -f 'kubelet|k3s server|containerd|cri-dockerd' >/dev/null 2>&1; then
  fail 5 "another CRI client/orchestrator is present in the guest"
fi

# --- G3: smoke checks through the native CRI endpoint ---------------------
step "G3 smoke checks (crictl against the native CRI socket)"
: > "$WORK/smoke.txt"
smoke() { echo "+ $*" >> "$WORK/smoke.txt"; "$@" >> "$WORK/smoke.txt" 2>&1; echo "  exit=$?" >> "$WORK/smoke.txt"; }
smoke "${CRICTL[@]}" version
smoke "${CRICTL[@]}" info
smoke "${CRICTL[@]}" ps -a
smoke "${CRICTL[@]}" pods
# The runtime must start empty: no pre-existing sandboxes/containers.
if ! grep -q 'exit=0' "$WORK/smoke.txt"; then tail -30 "$WORK/smoke.txt"; fail 6 "basic CRI smoke calls failed"; fi
"${CRICTL[@]}" ps -a > "$WORK/pre-ps.txt" 2>&1 || true
"${CRICTL[@]}" pods > "$WORK/pre-pods.txt" 2>&1 || true
{
  echo "pre-suite crictl ps -a:"; cat "$WORK/pre-ps.txt"
  echo "pre-suite crictl pods:"; cat "$WORK/pre-pods.txt"
  echo "pre-suite crictl images:"; "${CRICTL[@]}" images 2>&1 || true
} >> "$WORK/exclusivity.txt"
# Empty means: header-only output (no CONTAINER ID rows / no POD ID rows).
if grep -Eq '^[0-9a-f]{8,} ' "$WORK/pre-ps.txt" || grep -Eq '^[0-9a-f]{8,} ' "$WORK/pre-pods.txt"; then
  fail 7 "runtime not empty before the suite (pre-existing CRI objects)"
fi
smoke "${CRICTL[@]}" pull "$PAUSE_IMAGE"
smoke "${CRICTL[@]}" images
smoke "${CRICTL[@]}" inspecti "$PAUSE_IMAGE"
smoke "${CRICTL[@]}" info
cat "$WORK/smoke.txt"
grep -q 'exit=0' "$WORK/smoke.txt" || fail 6 "smoke step failed"

# --- G4: full official critest suite ---------------------------------------
step "G4 critest $RUN_LABEL run"
critest -h > "$WORK/critest-help.txt" 2>&1 || true
critest --version > "$WORK/critest-version.txt" 2>&1 || true
# Serial execution is critest's default (-parallel defaults to 1 and
# parallel>1 would shell out to the ginkgo CLI). Passing -parallel=1
# explicitly trips Ginkgo's go-test configuration check ("Use of go
# test -parallel") and aborts before any spec runs — observed in
# baseline attempt 1 (no tests executed); hence it is omitted here.
CMD=(critest
  "--runtime-endpoint=unix://$CRI_SOCK"
  "--image-endpoint=unix://$CRI_SOCK"
  "--report-dir=$REPORT_DIR"
  "-ginkgo.json-report=$WORK/critest.json"
  "-ginkgo.junit-report=$WORK/critest.junit.xml"
  "-ginkgo.vv" "-ginkgo.no-color")
if [ -n "$FOCUS" ]; then
  CMD+=("-ginkgo.focus=$FOCUS")
  echo "FOCUSED RUN (remediation iteration only): -ginkgo.focus=$FOCUS" | tee -a "$WORK/command.txt"
fi
printf 'RUN_LABEL=%s\nFOCUS=%s\nCOMMAND:' "$RUN_LABEL" "${FOCUS:-none}" | tee -a "$WORK/command.txt"
printf ' %q' "${CMD[@]}" | tee -a "$WORK/command.txt"; echo | tee -a "$WORK/command.txt"
echo "started: $(date -Is)" >> "$WORK/command.txt"
START=$(date +%s)
"${CMD[@]}" > "$WORK/critest.log" 2>&1 &
CPID=$!
echo "critest pid $CPID"
# Absolute wall guard: the suite's own ginkgo timeout is 1h; allow
# image-pull slack, then kill rather than hang the lab forever.
LIMIT=4500
while kill -0 "$CPID" 2>/dev/null; do
  ELAPSED=$(( $(date +%s) - START ))
  if [ "$ELAPSED" -gt "$LIMIT" ]; then
    echo "WALL GUARD: critest exceeded ${LIMIT}s; killing" | tee -a "$WORK/critest.log"
    kill -TERM "$CPID" 2>/dev/null; sleep 10; kill -9 "$CPID" 2>/dev/null || true
    echo "CRITEST_WALL_TIMEOUT" > "$WORK/critest-exit.txt"; break
  fi
  sleep 30
  echo "critest running: ${ELAPSED}s elapsed ($(date +%T))"
done
wait "$CPID" 2>/dev/null; RC=$?
[ -f "$WORK/critest-exit.txt" ] || echo "$RC" > "$WORK/critest-exit.txt"
END=$(date +%s)
echo "critest exit=$RC duration=$((END-START))s" | tee -a "$WORK/command.txt"
tail -40 "$WORK/critest.log"

# --- G5: summary counts -----------------------------------------------------
step "G5 parse critest reports"
python3 - "$WORK/critest.json" > "$WORK/summary.txt" 2>&1 <<'PY'
import json, sys, collections
try:
    data = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"JSON_UNAVAILABLE: {e}"); sys.exit(0)
# Ginkgo v2 JSON: a list holding one suite dict with SpecReports.
specs = []
def collect(item):
    if isinstance(item, dict) and "SpecReports" in item:
        specs.extend(item["SpecReports"])
    elif isinstance(item, dict) and "specs" in item:
        specs.extend(item["specs"])
    elif isinstance(item, dict) and ("State" in item or "state" in item):
        specs.append(item)
if isinstance(data, list):
    for item in data:
        collect(item)
elif isinstance(data, dict):
    collect(data)
def state_of(s):
    return str(s.get("State") or s.get("state") or "?").lower()
def name_of(s):
    texts = [t for t in (s.get("ContainerHierarchyTexts") or s.get("text") or []) if isinstance(t, str) and t.strip()]
    leaf = s.get("LeafNodeText") or ""
    return " / ".join(texts + ([leaf] if leaf else []))
counts = collections.Counter(state_of(s) for s in specs)
print(f"RUN_LABEL summary: reports={len(specs)} " + " ".join(f"{k}={v}" for k, v in sorted(counts.items())))
for state in ("failed", "pending"):
    for s in specs:
        if state_of(s) == state:
            print(f"{state}: {name_of(s)[-300:]}")
PY
cat "$WORK/summary.txt"

# --- G6: post-suite cleanup proof -------------------------------------------
step "G6 post-suite cleanup proof"
: > "$WORK/cleanup.txt"
{
  echo "post-suite crictl ps -a:"; "${CRICTL[@]}" ps -a 2>&1 || true
  echo "post-suite crictl pods:"; "${CRICTL[@]}" pods 2>&1 || true
  echo "post-suite crictl info:"; "${CRICTL[@]}" info 2>&1 | head -c 2000; echo
} | tee -a "$WORK/cleanup.txt"
# Remove any test-created leftovers through the normal CRI paths.
for id in $("${CRICTL[@]}" ps -aq 2>/dev/null); do
  "${CRICTL[@]}" stop "$id" 10 >/dev/null 2>&1 || true
  "${CRICTL[@]}" rm "$id" >/dev/null 2>&1 || true
done
for id in $("${CRICTL[@]}" pods -q 2>/dev/null); do
  "${CRICTL[@]}" stopp "$id" >/dev/null 2>&1 || true
  "${CRICTL[@]}" rmp "$id" >/dev/null 2>&1 || true
done
{
  echo "after cleanup crictl ps -a:"; "${CRICTL[@]}" ps -a 2>&1 || true
  echo "after cleanup crictl pods:"; "${CRICTL[@]}" pods 2>&1 || true
  echo "kiri processes:"; pgrep -a -x kiri || echo "  none"
  echo "kiri-init processes:"; pgrep -a -x kiri-init || echo "  none"
  echo "cgroup dirs (kiri*):"; find /sys/fs/cgroup -maxdepth 4 -type d -name '*kiri*' 2>/dev/null | head -50 || true
  echo "cgroup root listing:"; ls /sys/fs/cgroup 2>/dev/null | head -40 || true
  echo "kiri mounts:"; findmnt 2>/dev/null | grep -i kiri | head -30 || echo "  none"
  echo "final version/info:"; "${CRICTL[@]}" version 2>&1 || true
  "${CRICTL[@]}" info 2>&1 | head -c 2000; echo
  echo "daemon log tail:"; tail -30 "$DLOG" 2>/dev/null || true
} | tee -a "$WORK/cleanup.txt"
cp "$DLOG" "$WORK/daemon.log" 2>/dev/null || true
echo "RESULT_OK label=$RUN_LABEL critest_exit=$RC duration=$((END-START))s"
exit 0
