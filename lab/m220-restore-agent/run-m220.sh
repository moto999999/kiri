#!/usr/bin/env bash
# Host orchestrator for M2.20 (agent CRIU restore execution):
# build HEAD binaries (fast), boot the disposable lab VM (fresh overlay
# via the 1a harness), build CRIU 4.3.1 in-guest, run the guest script
# (eligible capture, S1 success+concurrency, S2/S3 negatives, S4-S7
# agent-death at each barrier, S8 guardian death, S9 escaping helper,
# S10 corrupt+retry, S11 systemd KillMode=mixed), collect evidence,
# tear down. REQUIRES APPROVAL: KIRI_LAB_APPROVED=1 (VM only; nothing on
# the host kernel/runtime is touched beyond QEMU + the seed HTTP
# server). CRIU runs only inside the guest.
set -uo pipefail
M_ROOT=$(cd -- "$(dirname -- "$0")" && pwd)
LAB_ROOT=/home/juanr/Proyectos/kiri-cri/lab/1a-netns
REPO=/home/juanr/Proyectos/kiri-cri/kiri
source "$LAB_ROOT/config.env"
mkdir -p "$M_ROOT/logs" "$M_ROOT/evidence" "$M_ROOT/state"

if [ "${KIRI_LAB_APPROVED:-0}" != "1" ]; then
  echo "REFUSED: set KIRI_LAB_APPROVED=1" >&2
  exit 2
fi
if [ "${SKIP_BUILD:-0}" != "1" ]; then
  echo "=== host build (fast profile) ==="
  (cd "$REPO" && cargo build --profile fast -p kiri -p kiri-init) || exit 3
  (cd "$REPO" && cargo test -p kiri --bin kiri restore_execute_vm_client --no-run 2>&1 | tee "$M_ROOT/logs/client-build.log" | tail -3)
else
  echo "=== SKIP_BUILD=1: reusing existing binaries ==="
  (cd "$REPO" && cargo test -p kiri --bin kiri restore_execute_vm_client --no-run 2>&1 | tee "$M_ROOT/logs/client-build.log" | tail -3)
fi
CLIENT_BIN=$(grep -o 'target/debug/deps/kiri-[a-z0-9]*' "$M_ROOT/logs/client-build.log" | tail -1)
echo "client bin: $CLIENT_BIN"
[ -n "$CLIENT_BIN" ] && [ -x "$REPO/$CLIENT_BIN" ] || { echo "CLIENT_BIN_NOT_FOUND"; exit 3; }

echo "=== VM bootstrap (fresh disposable overlay if missing) ==="
if [ ! -f "$OVERLAY" ]; then
  KIRI_LAB_APPROVED=1 "$LAB_ROOT/scripts/10-bootstrap-vm.sh" || exit 3
fi
echo "overlay: $OVERLAY"

echo "=== seed HTTP server (loopback only) ==="
if kill -0 "$(cat "$HTTP_PID" 2>/dev/null)" 2>/dev/null; then
  echo "seed already running"
else
  setsid nohup python3 -m http.server "$HTTP_PORT" --bind 127.0.0.1 --directory "$SEED_DIR" \
    </dev/null >>"$LAB_ROOT/logs/seed-http.log" 2>&1 &
  echo $! > "$HTTP_PID"
fi

KIRI_LAB_APPROVED=1 "$LAB_ROOT/scripts/20-start-vm.sh" || exit 3
echo "Waiting for SSH..."
ok=0
for _ in $(seq 1 180); do
  if ssh $SSH_OPTS -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=/dev/null -p "$SSH_PORT" "$SSH_USER@127.0.0.1" true 2>/dev/null; then ok=1; break; fi
  sleep 2
done
[ "$ok" = 1 ] || { echo "SSH did not come up"; exit 4; }
echo "SSH up."

SSH_CMD=(ssh $SSH_OPTS -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=/dev/null -p "$SSH_PORT" "$SSH_USER@127.0.0.1")
SCP_CMD=(scp $SSH_OPTS -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=/dev/null -P "$SSH_PORT")

echo "=== install binaries + scripts into guest ==="
"${SSH_CMD[@]}" "sudo install -d -m 0755 /opt/m220/bin /tmp/m220/scripts /tmp/m220/logs /tmp/m220/state && sudo chmod 755 /tmp/m220"
"${SCP_CMD[@]}" "$REPO/target/fast/kiri" "$REPO/target/fast/kiri-init" "$SSH_USER@127.0.0.1:/tmp/" || exit 4
"${SCP_CMD[@]}" "$REPO/$CLIENT_BIN" "$SSH_USER@127.0.0.1:/tmp/client-bin" || exit 4
"${SCP_CMD[@]}" "$M_ROOT/scripts/guest-01-criu-build.sh" "$M_ROOT/scripts/guest-02-run220.sh" "$M_ROOT/scripts/workload.c" "$M_ROOT/scripts/workload-locks.c" "$SSH_USER@127.0.0.1:/tmp/" || exit 4
"${SSH_CMD[@]}" "sudo install -m 0755 /tmp/kiri /tmp/kiri-init /opt/m220/bin/ && sudo install -m 0755 /tmp/client-bin /tmp/m220/ckpt-client && sudo install -m 0755 /tmp/client-bin /tmp/m220/exec-client && sudo install -m 0755 /tmp/guest-01-criu-build.sh /tmp/guest-02-run220.sh /tmp/m220/scripts/ && sudo install -m 0644 /tmp/workload.c /tmp/workload-locks.c /tmp/m220/scripts/ && sudo ls -lh /opt/m220/bin /tmp/m220/ckpt-client /tmp/m220/exec-client /tmp/m220/scripts/" || exit 4
"${SSH_CMD[@]}" "test -x /opt/m220/bin/kiri && test -x /opt/m220/bin/kiri-init && test -x /tmp/m220/ckpt-client && test -x /tmp/m220/exec-client && echo INSTALL_OK" || { echo "INSTALL_FAILED"; exit 4; }

if [ "${SKIP_CRIU_BUILD:-0}" != "1" ]; then
  echo "=== guest: build CRIU 4.3.1 (guest-only install) ==="
  "${SSH_CMD[@]}" "sudo bash /tmp/m220/scripts/guest-01-criu-build.sh" 2>&1 | tee "$M_ROOT/logs/guest-01-criu.log"
  echo "guest-01 done (see log)"
else
  echo "=== SKIP_CRIU_BUILD=1: assuming CRIU 4.3.1 already in guest ==="
fi

echo "=== guest: M2.20 run ==="
set +e
"${SSH_CMD[@]}" "sudo bash /tmp/m220/scripts/guest-02-run220.sh" 2>&1 | tee "$M_ROOT/logs/guest-02-run220.log"
RC=${PIPESTATUS[0]}
set -e
echo "guest-02 exit=$RC"

echo "=== collect guest evidence ==="
"${SSH_CMD[@]}" "sudo tar -cf - /tmp/m220/state /tmp/m220/logs /var/log/kiri-m220-daemon.log 2>/dev/null" > "$M_ROOT/logs/guest-evidence.tar" 2>/dev/null || true
mkdir -p "$M_ROOT/evidence"
"${SSH_CMD[@]}" "sudo cp /tmp/m220/state/summary-none.json /tmp/m220/logs/*.log /tmp/ 2>/dev/null; sudo chmod 644 /tmp/*.log /tmp/summary-none.json 2>/dev/null; echo ok" >/dev/null 2>&1 || true
for f in summary-none.json; do
  "${SCP_CMD[@]}" "$SSH_USER@127.0.0.1:/tmp/$f" "$M_ROOT/evidence/$f" 2>/dev/null || true
done
for f in exec-s1.log exec-s2.log exec-s3.log exec-s4.log exec-s5.log exec-s6.log exec-s7.log exec-s8.log exec-s9.log exec-s10.log exec-s10r.log exec-s11.log agent-s1.log agent-s2.log agent-s3.log agent-s4.log agent-s5.log agent-s6.log agent-s7.log agent-s8.log agent-s9.log agent-s10.log agent-s10r.log agent-s11.log ckpt-none.log summary-none.log evidence.txt guardian-selftest.log journal-s11.log; do
  "${SCP_CMD[@]}" "$SSH_USER@127.0.0.1:/tmp/$f" "$M_ROOT/evidence/$f" 2>/dev/null || true
done
ls -lh "$M_ROOT/logs/" "$M_ROOT/evidence/"

if [ "${KEEP_VM:-0}" != "1" ]; then
  echo "=== teardown disposable VM ==="
  KIRI_LAB_APPROVED=1 "$LAB_ROOT/scripts/90-teardown.sh" || true
else
  echo "KEEP_VM=1: VM left running"
fi
exit "$RC"
