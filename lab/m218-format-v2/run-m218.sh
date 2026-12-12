#!/usr/bin/env bash
# Host orchestrator for M2.18 (format-v2 capture evidence): build HEAD binaries (fast), boot the
# disposable lab VM (fresh overlay via the 1a harness), build CRIU 4.3.1
# in-guest, run the safety guest script, collect evidence, tear down.
# REQUIRES APPROVAL: KIRI_LAB_APPROVED=1 (VM only; nothing on the host
# kernel/runtime is touched beyond QEMU + the seed HTTP server).
set -uo pipefail
M_ROOT=$(cd -- "$(dirname -- "$0")" && pwd)
LAB_ROOT=/home/juanr/Proyectos/kiri-cri/lab/1a-netns
REPO=/home/juanr/Proyectos/kiri-cri/kiri
source "$LAB_ROOT/config.env"
mkdir -p "$M_ROOT/logs"

if [ "${KIRI_LAB_APPROVED:-0}" != "1" ]; then
  echo "REFUSED: set KIRI_LAB_APPROVED=1" >&2
  exit 2
fi

echo "=== host build (fast profile) ==="
(cd "$REPO" && cargo build --profile fast -p kiri -p kiri-init) || exit 3
(cd "$REPO" && cargo test -p kiri --bin kiri checkpoint_container_vm_client --no-run 2>&1 | tee "$M_ROOT/logs/client-build.log" | tail -3)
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
"${SSH_CMD[@]}" "sudo install -d -m 0755 /opt/m218/bin /tmp/m218/scripts"
"${SCP_CMD[@]}" "$REPO/target/fast/kiri" "$REPO/target/fast/kiri-init" "$SSH_USER@127.0.0.1:/tmp/" || exit 4
"${SCP_CMD[@]}" "$REPO/$CLIENT_BIN" "$SSH_USER@127.0.0.1:/tmp/ckpt-client" || exit 4
"${SCP_CMD[@]}" "$M_ROOT/scripts/guest-01-criu-build.sh" "$M_ROOT/scripts/guest-02-run218.sh" "$M_ROOT/scripts/workload.c" "$SSH_USER@127.0.0.1:/tmp/" || exit 4
"${SSH_CMD[@]}" "sudo install -m 0755 /tmp/kiri /tmp/kiri-init /opt/m218/bin/ && sudo install -m 0755 /tmp/ckpt-client /tmp/m218/ckpt-client && sudo install -m 0755 /tmp/guest-01-criu-build.sh /tmp/guest-02-run218.sh /tmp/m218/scripts/ && sudo install -m 0644 /tmp/workload.c /tmp/m218/scripts/ && sudo ls -lh /opt/m218/bin /tmp/m218/ckpt-client /tmp/m218/scripts/" || exit 4
"${SSH_CMD[@]}" "test -x /opt/m218/bin/kiri && test -x /opt/m218/bin/kiri-init && test -x /tmp/m218/ckpt-client && echo INSTALL_OK" || { echo "INSTALL_FAILED"; exit 4; }

echo "=== guest: build CRIU 4.3.1 (guest-only install) ==="
"${SSH_CMD[@]}" "sudo bash /tmp/m218/scripts/guest-01-criu-build.sh" 2>&1 | tee "$M_ROOT/logs/guest-01-criu.log"
echo "guest-01 done (see log)"

echo "=== guest: M2.15.1 safety run ==="
set +e
"${SSH_CMD[@]}" "sudo bash /tmp/m218/scripts/guest-02-run218.sh" 2>&1 | tee "$M_ROOT/logs/guest-02-run218.log"
RC=${PIPESTATUS[0]}
set -e
echo "guest-02 exit=$RC"

echo "=== collect guest evidence ==="
"${SSH_CMD[@]}" "sudo tar -cf - /tmp/m218 /var/lib/kiri/checkpoints /var/log/kiri-m218-daemon.log 2>/dev/null" > "$M_ROOT/logs/guest-evidence.tar" 2>/dev/null || true
ls -lh "$M_ROOT/logs/"

if [ "${KEEP_VM:-0}" != "1" ]; then
  echo "=== teardown disposable VM ==="
  KIRI_LAB_APPROVED=1 "$LAB_ROOT/scripts/90-teardown.sh" || true
else
  echo "KEEP_VM=1: VM left running"
fi
exit "$RC"
