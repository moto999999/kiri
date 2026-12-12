#!/usr/bin/env bash
# Host orchestrator for M2.21 (daemon checkpoint-restore orchestration):
# build HEAD binaries (fast), boot the disposable lab VM (fresh overlay
# via the 1a harness if missing), build CRIU 4.3.1 in-guest if absent,
# run the guest script (real eligible capture + the actual
# /kiri/checkpoints/{id}/restore endpoint over the daemon unix socket,
# lifecycle, Exec rejection, idempotency, daemon-restart semantics,
# agent/guardian/daemon-death injection), collect evidence, tear down.
# REQUIRES APPROVAL: KIRI_LAB_APPROVED=1 (VM only; nothing on the host
# kernel/runtime is touched beyond QEMU + the seed HTTP server). CRIU
# runs only inside the guest.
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
  (cd "$REPO" && cargo test -p kiri --bin kiri checkpoint_container_vm_client --no-run 2>&1 | tee "$M_ROOT/logs/client-build.log" | tail -3)
else
  echo "=== SKIP_BUILD=1: reusing existing binaries ==="
  (cd "$REPO" && cargo test -p kiri --bin kiri checkpoint_container_vm_client --no-run 2>&1 | tee "$M_ROOT/logs/client-build.log" | tail -3)
fi
CLIENT_BIN=$(grep -o 'target/debug/deps/kiri-[a-z0-9]*' "$M_ROOT/logs/client-build.log" | tail -1)
echo "client bin: $CLIENT_BIN"
[ -n "$CLIENT_BIN" ] && [ -x "$REPO/$CLIENT_BIN" ] || { echo "CLIENT_BIN_NOT_FOUND"; exit 3; }

echo "=== VM bootstrap (fresh disposable overlay if missing) ==="
if [ ! -f "$OVERLAY" ] && [ "${KEEP_VM:-0}" != "1" ]; then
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
"${SSH_CMD[@]}" "sudo install -d -m 0755 /opt/m221/bin /tmp/m221/scripts /tmp/m221/logs /tmp/m221/state && sudo chmod 755 /tmp/m221"
"${SCP_CMD[@]}" "$REPO/target/fast/kiri" "$REPO/target/fast/kiri-init" "$SSH_USER@127.0.0.1:/tmp/" || exit 4
"${SCP_CMD[@]}" "$REPO/$CLIENT_BIN" "$SSH_USER@127.0.0.1:/tmp/client-bin" || exit 4
"${SCP_CMD[@]}" "$M_ROOT/scripts/guest-01-criu-build.sh" "$M_ROOT/scripts/guest-02-m221.sh" "$M_ROOT/scripts/workload.c" "$SSH_USER@127.0.0.1:/tmp/" || exit 4
"${SSH_CMD[@]}" "sudo install -m 0755 /tmp/kiri /tmp/kiri-init /opt/m221/bin/ && sudo install -m 0755 /tmp/client-bin /tmp/m221/ckpt-client && sudo install -m 0755 /tmp/guest-01-criu-build.sh /tmp/guest-02-m221.sh /tmp/m221/scripts/ && sudo install -m 0644 /tmp/workload.c /tmp/m221/scripts/ && sudo ls -lh /opt/m221/bin /tmp/m221/ckpt-client /tmp/m221/scripts/" || exit 4
"${SSH_CMD[@]}" "test -x /opt/m221/bin/kiri && test -x /opt/m221/bin/kiri-init && test -x /tmp/m221/ckpt-client && echo INSTALL_OK" || { echo "INSTALL_FAILED"; exit 4; }

echo "=== guest CRIU 4.3.1 (build if absent) ==="
if "${SSH_CMD[@]}" "criu --version 2>/dev/null | grep -q '4.3.1'"; then
  echo "CRIU 4.3.1 already in guest"
else
  "${SSH_CMD[@]}" "sudo bash /tmp/m221/scripts/guest-01-criu-build.sh" 2>&1 | tee "$M_ROOT/logs/guest-01-criu.log"
  echo "guest-01 done (see log)"
fi

echo "=== guest: M2.21 run ==="
set +e
"${SSH_CMD[@]}" "sudo bash /tmp/m221/scripts/guest-02-m221.sh" 2>&1 | tee "$M_ROOT/logs/guest-02-m221.log"
RC=${PIPESTATUS[0]}
set -e
echo "guest-02 exit=$RC"

echo "=== collect guest evidence ==="
"${SSH_CMD[@]}" "sudo tar -cf - /tmp/m221/state /tmp/m221/logs /var/log/kiri-m221-daemon.log /var/lib/kiri-lab-home/.kiri/logs 2>/dev/null" > "$M_ROOT/logs/guest-evidence.tar" 2>/dev/null || true
mkdir -p "$M_ROOT/evidence/unpacked"
tar -xf "$M_ROOT/logs/guest-evidence.tar" -C "$M_ROOT/evidence/unpacked" 2>/dev/null || true
for f in summary-none.json summary-always.json summary-bridge.json evidence.txt; do
  cp "$M_ROOT/evidence/unpacked/tmp/m221/state/$f" "$M_ROOT/evidence/$f" 2>/dev/null || true
  cp "$M_ROOT/evidence/unpacked/tmp/m221/logs/$f" "$M_ROOT/evidence/$f" 2>/dev/null || true
done
for f in ckpt-none.log ckpt-always.log ckpt-bridge.log summary-none.log restored1-logs.txt pol-logs.txt; do
  cp "$M_ROOT/evidence/unpacked/tmp/m221/logs/$f" "$M_ROOT/evidence/$f" 2>/dev/null || true
done
cp "$M_ROOT/evidence/unpacked/var/log/kiri-m221-daemon.log" "$M_ROOT/evidence/daemon.log" 2>/dev/null || true
cp "$M_ROOT/evidence/unpacked/var/lib/kiri-lab-home/.kiri/logs/guest-console.log" "$M_ROOT/evidence/guest-console.log" 2>/dev/null || true
ls -lh "$M_ROOT/logs/" "$M_ROOT/evidence/"

if [ "${KEEP_VM:-0}" != "1" ]; then
  echo "=== teardown disposable VM ==="
  KIRI_LAB_APPROVED=1 "$LAB_ROOT/scripts/90-teardown.sh" || true
else
  echo "KEEP_VM=1: VM left running"
fi
exit "$RC"
