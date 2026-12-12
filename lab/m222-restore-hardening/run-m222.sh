#!/usr/bin/env bash
# Host orchestrator for M2.22 (checkpoint restore hardening): build HEAD
# binaries WITH restore-fault-hooks (disposable lab only), boot the lab
# VM, build CRIU 4.3.1 in-guest if absent, run the guest script
# (correlation under concurrency, restored lifecycle, daemon fault-hook
# crash matrix, agent+guardian loss with daemon fallback, randomized
# C3 trials, perf), collect evidence, tear down.
# REQUIRES APPROVAL: KIRI_LAB_APPROVED=1. CRIU runs only inside the guest.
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
  echo "=== host build (fast profile, restore-fault-hooks) ==="
  (cd "$REPO" && cargo build --profile fast -p kiri --features restore-fault-hooks) || exit 3
  (cd "$REPO" && cargo build --profile fast -p kiri-init --features restore-fault-hooks) || exit 3
  (cd "$REPO" && cargo test -p kiri --bin kiri checkpoint_container_vm_client --no-run 2>&1 | tee "$M_ROOT/logs/client-build.log" | tail -3)
else
  echo "=== SKIP_BUILD=1: reusing existing binaries (must already carry restore-fault-hooks) ==="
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
"${SSH_CMD[@]}" "sudo install -d -m 0755 /opt/m222/bin /tmp/m222/scripts /tmp/m222/logs /tmp/m222/state && sudo chmod 755 /tmp/m222"
"${SCP_CMD[@]}" "$REPO/target/fast/kiri" "$REPO/target/fast/kiri-init" "$SSH_USER@127.0.0.1:/tmp/" || exit 4
"${SCP_CMD[@]}" "$REPO/$CLIENT_BIN" "$SSH_USER@127.0.0.1:/tmp/client-bin" || exit 4
"${SCP_CMD[@]}" "$M_ROOT/scripts/guest-01-criu-build.sh" "$M_ROOT/scripts/guest-02-m222.sh" "$M_ROOT/scripts/workload.c" "$M_ROOT/scripts/workload-big.c" "$SSH_USER@127.0.0.1:/tmp/" || exit 4
"${SSH_CMD[@]}" "sudo install -m 0755 /tmp/kiri /tmp/kiri-init /opt/m222/bin/ && sudo install -m 0755 /tmp/client-bin /tmp/m222/ckpt-client && sudo install -m 0755 /tmp/guest-01-criu-build.sh /tmp/guest-02-m222.sh /tmp/m222/scripts/ && sudo install -m 0644 /tmp/workload.c /tmp/workload-big.c /tmp/m222/scripts/ && sudo ls -lh /opt/m222/bin /tmp/m222/ckpt-client /tmp/m222/scripts/" || exit 4
"${SSH_CMD[@]}" "test -x /opt/m222/bin/kiri && test -x /opt/m222/bin/kiri-init && test -x /tmp/m222/ckpt-client && echo INSTALL_OK" || { echo "INSTALL_FAILED"; exit 4; }

echo "=== guest CRIU 4.3.1 (build if absent) ==="
if "${SSH_CMD[@]}" "criu --version 2>/dev/null | grep -q '4.3.1'"; then
  echo "CRIU 4.3.1 already in guest"
else
  "${SSH_CMD[@]}" "sudo bash /tmp/m222/scripts/guest-01-criu-build.sh" 2>&1 | tee "$M_ROOT/logs/guest-01-criu.log"
  echo "guest-01 done (see log)"
fi

echo "=== guest: M2.22 run ==="
set +e
"${SSH_CMD[@]}" "sudo bash /tmp/m222/scripts/guest-02-m222.sh" 2>&1 | tee "$M_ROOT/logs/guest-02-m222.log"
RC=${PIPESTATUS[0]}
set -e
echo "guest-02 exit=$RC"

echo "=== collect guest evidence ==="
"${SSH_CMD[@]}" "sudo tar -cf - /tmp/m222/state /tmp/m222/logs /var/log/kiri-m222-daemon.log /var/lib/kiri-lab-home/.kiri/logs 2>/dev/null" > "$M_ROOT/logs/guest-evidence.tar" 2>/dev/null || true
mkdir -p "$M_ROOT/evidence/unpacked"
tar -xf "$M_ROOT/logs/guest-evidence.tar" -C "$M_ROOT/evidence/unpacked" 2>/dev/null || true
for f in summary-none.json summary-big.json evidence.txt; do
  cp "$M_ROOT/evidence/unpacked/tmp/m222/state/$f" "$M_ROOT/evidence/$f" 2>/dev/null || true
  cp "$M_ROOT/evidence/unpacked/tmp/m222/logs/$f" "$M_ROOT/evidence/$f" 2>/dev/null || true
done
for f in ckpt-none.log ckpt-big.log summary-none.log restored-logs.txt stress.txt perf.txt fault-matrix.txt; do
  cp "$M_ROOT/evidence/unpacked/tmp/m222/logs/$f" "$M_ROOT/evidence/$f" 2>/dev/null || true
done
cp "$M_ROOT/evidence/unpacked/var/log/kiri-m222-daemon.log" "$M_ROOT/evidence/daemon.log" 2>/dev/null || true
cp "$M_ROOT/evidence/unpacked/var/lib/kiri-lab-home/.kiri/logs/guest-console.log" "$M_ROOT/evidence/guest-console.log" 2>/dev/null || true
ls -lh "$M_ROOT/logs/" "$M_ROOT/evidence/"

if [ "${KEEP_VM:-0}" != "1" ]; then
  echo "=== teardown disposable VM ==="
  KIRI_LAB_APPROVED=1 "$LAB_ROOT/scripts/90-teardown.sh" || true
else
  echo "KEEP_VM=1: VM left running"
fi
exit "$RC"
