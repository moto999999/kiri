#!/usr/bin/env bash
# Host orchestrator for M2.17: build HEAD binaries (fast, only when the
# real-artifact phase runs), boot the disposable lab VM (fresh overlay
# if M217_FRESH=1 or missing), build CRIU 4.3.1 in-guest, run the guest
# driver, collect evidence, tear down. REQUIRES APPROVAL:
# KIRI_LAB_APPROVED=1 (VM only; CRIU never runs on the host kernel).
#
# Env:
#   M217_PHASES="clone synth real systemd" (guest phases)
#   M217_FRESH=1    delete the disposable overlay first (fresh VM)
#   M217_SKIP_BUILD=1  reuse target/fast binaries (developer iterations)
#   M217_SKIP_CRIU_BUILD=1  reuse in-guest CRIU on a kept overlay
#   KEEP_VM=1       leave VM running for iteration; rerun guest-02 via ssh
set -uo pipefail
M_ROOT=$(cd -- "$(dirname -- "$0")" && pwd)
LAB_ROOT=/home/juanr/Proyectos/kiri-cri/lab/1a-netns
REPO=/home/juanr/Proyectos/kiri-cri/kiri
source "$LAB_ROOT/config.env"
mkdir -p "$M_ROOT/logs" "$M_ROOT/evidence"

if [ "${KIRI_LAB_APPROVED:-0}" != "1" ]; then
  echo "REFUSED: set KIRI_LAB_APPROVED=1" >&2
  exit 2
fi
PHASES=${M217_PHASES:-clone synth real systemd}
case " $PHASES " in *" real "*) NEED_KIRI=1;; *) NEED_KIRI=0;; esac

if [ "$NEED_KIRI" = "1" ] && [ "${M217_SKIP_BUILD:-0}" != "1" ]; then
  echo "=== host build (fast profile) ==="
  (cd "$REPO" && cargo build --profile fast -p kiri -p kiri-init) || exit 3
  (cd "$REPO" && cargo test -p kiri --bin kiri checkpoint_container_vm_client --no-run 2>&1 | tee "$M_ROOT/logs/client-build.log" | tail -3)
fi

echo "=== VM bootstrap ==="
if [ "${M217_FRESH:-0}" = "1" ]; then
  # A still-running QEMU from a KEEP_VM dev iteration would otherwise be
  # reused by 20-start-vm.sh despite the overlay file being replaced.
  if [ -f "$QEMU_PID" ] && kill -0 "$(cat "$QEMU_PID")" 2>/dev/null; then
    echo "M217_FRESH=1: tearing down running VM first"
    KIRI_LAB_APPROVED=1 "$LAB_ROOT/scripts/90-teardown.sh" || true
  fi
  if [ -f "$OVERLAY" ]; then
    echo "M217_FRESH=1: removing disposable overlay $OVERLAY"
    rm -f "$OVERLAY"
  fi
fi
if [ ! -f "$OVERLAY" ]; then
  KIRI_LAB_APPROVED=1 "$LAB_ROOT/scripts/10-bootstrap-vm.sh" || exit 3
fi
echo "overlay: $OVERLAY"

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

echo "=== install scripts/binaries into guest ==="
"${SSH_CMD[@]}" "sudo install -d -m 0755 /tmp/m217/scripts /tmp/m217/state /opt/m215/bin /tmp/m2151" || exit 4
"${SCP_CMD[@]}" "$M_ROOT/scripts/guest-01-criu-build.sh" "$M_ROOT/scripts/guest-02-m217.sh" \
  "$M_ROOT/scripts/m217_harness.py" "$M_ROOT/scripts/clone_parent_poc.py" \
  "$M_ROOT/scripts/synth_dump.py" "$M_ROOT/scripts/m217_launcher.c" \
  "$M_ROOT/scripts/workload2.c" "$M_ROOT/scripts/umount_helper.c" "$M_ROOT/scripts/set_sid_exec.c" "$M_ROOT/scripts/fast_stop.c" "$SSH_USER@127.0.0.1:/tmp/" || exit 4
"${SSH_CMD[@]}" "sudo install -m 0755 /tmp/guest-01-criu-build.sh /tmp/guest-02-m217.sh /tmp/m217/scripts/ && sudo install -m 0644 /tmp/m217_harness.py /tmp/clone_parent_poc.py /tmp/synth_dump.py /tmp/m217_launcher.c /tmp/workload2.c /tmp/umount_helper.c /tmp/set_sid_exec.c /tmp/fast_stop.c /tmp/m217/scripts/" || exit 4

if [ "$NEED_KIRI" = "1" ]; then
  CLIENT_BIN=$(grep -o 'target/debug/deps/kiri-[a-z0-9]*' "$M_ROOT/logs/client-build.log" 2>/dev/null | tail -1)
  if [ -z "$CLIENT_BIN" ]; then
    (cd "$REPO" && cargo test -p kiri --bin kiri checkpoint_container_vm_client --no-run 2>&1 | tee "$M_ROOT/logs/client-build.log" | tail -3)
    CLIENT_BIN=$(grep -o 'target/debug/deps/kiri-[a-z0-9]*' "$M_ROOT/logs/client-build.log" | tail -1)
  fi
  echo "client bin: $CLIENT_BIN"
  [ -n "$CLIENT_BIN" ] && [ -x "$REPO/$CLIENT_BIN" ] || { echo "CLIENT_BIN_NOT_FOUND"; exit 3; }
  "${SCP_CMD[@]}" "$REPO/target/fast/kiri" "$REPO/target/fast/kiri-init" "$SSH_USER@127.0.0.1:/tmp/" || exit 4
  "${SCP_CMD[@]}" "$REPO/$CLIENT_BIN" "$SSH_USER@127.0.0.1:/tmp/ckpt-client" || exit 4
  "${SSH_CMD[@]}" "sudo install -m 0755 /tmp/kiri /tmp/kiri-init /opt/m215/bin/ && sudo install -m 0755 /tmp/ckpt-client /tmp/m2151/ckpt-client && sudo ls -lh /opt/m215/bin /tmp/m2151/ckpt-client" || exit 4
fi

echo "=== guest: build CRIU 4.3.1 + harness pieces ==="
"${SSH_CMD[@]}" "sudo M217_SKIP_CRIU_BUILD=${M217_SKIP_CRIU_BUILD:-0} bash /tmp/m217/scripts/guest-01-criu-build.sh" 2>&1 | tee "$M_ROOT/logs/guest-01-criu.log"

echo "=== guest: M2.17 driver (phases: $PHASES) ==="
set +e
"${SSH_CMD[@]}" "sudo M217_PHASES='$PHASES' bash /tmp/m217/scripts/guest-02-m217.sh" 2>&1 | tee "$M_ROOT/logs/guest-02-m217.log"
RC=${PIPESTATUS[0]}
set -e
echo "guest-02 exit=$RC"

echo "=== collect guest evidence (logs+results, no images) ==="
"${SSH_CMD[@]}" "sudo tar -cf - -C /tmp/m217 logs results state synth/state 2>/dev/null || sudo tar -cf - /tmp/m217/logs /tmp/m217/results 2>/dev/null" > "$M_ROOT/logs/guest-evidence.tar" 2>/dev/null || true
ls -lh "$M_ROOT/logs/"

if [ "${KEEP_VM:-0}" != "1" ]; then
  echo "=== teardown disposable VM ==="
  KIRI_LAB_APPROVED=1 "$LAB_ROOT/scripts/90-teardown.sh" || true
else
  echo "KEEP_VM=1: VM left running (overlay kept: $OVERLAY)"
fi
exit "$RC"
