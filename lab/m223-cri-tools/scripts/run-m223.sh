#!/usr/bin/env bash
# Host orchestrator for M2.23 (native CRI conformance vs official
# cri-tools critest v1.37.0): build HEAD Kiri binaries, stage the pinned
# official critest/crictl + CNI plugins (all hash-verified), boot the
# fresh disposable lab VM, run the guest script, collect evidence,
# tear the VM down (unless KEEP_VM=1).
#
# Usage:
#   KIRI_LAB_APPROVED=1 scripts/run-m223.sh baseline
#   KIRI_LAB_APPROVED=1 scripts/run-m223.sh final
#   KIRI_LAB_APPROVED=1 scripts/run-m223.sh focused '<ginkgo focus regex>'
# Env: KEEP_VM=1 (focused iterations), SKIP_BUILD=1 (reuse target/fast).
# REQUIRES APPROVAL: KIRI_LAB_APPROVED=1. The suite runs only in the VM.
set -uo pipefail
M_ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
REPO=$(cd -- "$M_ROOT/../.." && pwd)
LAB_ROOT=/home/juanr/Proyectos/kiri-cri/lab/1a-netns
source "$LAB_ROOT/config.env"
mkdir -p "$M_ROOT/logs" "$M_ROOT/evidence" "$M_ROOT/state" "$M_ROOT/downloads"

LABEL="${1:-}"
FOCUS="${2:-}"
case "$LABEL" in
  baseline|final) [ -z "$FOCUS" ] || { echo "REFUSED: no focus filters for full $LABEL runs" >&2; exit 2; } ;;
  focused) [ -n "$FOCUS" ] || { echo "REFUSED: focused runs need a focus regex argument" >&2; exit 2; } ;;
  *) echo "usage: run-m223.sh baseline|final|focused [focus-regex]" >&2; exit 2 ;;
esac
if [ "${KIRI_LAB_APPROVED:-0}" != "1" ]; then
  echo "REFUSED: set KIRI_LAB_APPROVED=1" >&2
  exit 2
fi
EV_SUB="$LABEL"
[ "$LABEL" = focused ] && EV_SUB="focused-$(date +%Y%m%d%H%M%S)"
mkdir -p "$M_ROOT/evidence/$EV_SUB"

# --- pinned official artifacts (M2.23 §2) ---------------------------------
CRITEST_VERSION=v1.37.0
CRITEST_TAR=critest-$CRITEST_VERSION-linux-amd64.tar.gz
CRITEST_SHA256=e39780b83deac72e3d70599a6641f4db7661b63ebe15aa6d9f6d46dde06a4c05
CRICTL_TAR=crictl-$CRITEST_VERSION-linux-amd64.tar.gz
CRICTL_SHA256=67c983ee8a6bbce73d39a186e633c5fe4f8a70e62171ac3bd92a9c1b2c601670
CNI_VERSION=v1.10.0
CNI_TAR=cni-plugins-linux-amd64-$CNI_VERSION.tgz
CNI_SHA256=ce8603d6a1bd448efba5bd6dc44f38dce349f821aa57e1bb354b52628ebf1853
DL="$M_ROOT/downloads"
fetch_verified() { # url file sha256
  local url=$1 file=$2 want=$3
  if [ ! -f "$DL/$file" ]; then
    echo "downloading $url"
    curl -fL --retry 3 -o "$DL/$file.part" "$url" || return 1
    mv "$DL/$file.part" "$DL/$file"
  fi
  local got; got=$(sha256sum "$DL/$file" | awk '{print $1}')
  if [ "$got" != "$want" ]; then
    echo "SHA256 MISMATCH for $file: got $got want $want" >&2; return 1
  fi
  echo "verified $file sha256=$got"
}
REL=https://github.com/kubernetes-sigs/cri-tools/releases/download/$CRITEST_VERSION
fetch_verified "$REL/$CRITEST_TAR" "$CRITEST_TAR" "$CRITEST_SHA256" || exit 3
fetch_verified "$REL/$CRICTL_TAR" "$CRICTL_TAR" "$CRICTL_SHA256" || exit 3
fetch_verified "https://github.com/containernetworking/plugins/releases/download/$CNI_VERSION/$CNI_TAR" "$CNI_TAR" "$CNI_SHA256" || exit 3
# Cross-check against the official published .sha256 sidecar assets
# (bare hex digest + newline, no filename — verified against the
# v1.37.0 assets during M2.23 setup).
for pair in "$CRITEST_TAR:$CRITEST_SHA256" "$CRICTL_TAR:$CRICTL_SHA256"; do
  base=${pair%%:*}; want=${pair##*:}
  curl -fsSL -o "$DL/$base.sha256" "$REL/$base.sha256" || exit 3
  sidecar=$(tr -d ' \r\n' < "$DL/$base.sha256")
  if [ "$sidecar" != "$want" ]; then
    echo "SIDECAR MISMATCH for $base: sidecar=$sidecar want=$want" >&2; exit 3
  fi
  echo "sidecar verified $base.sha256 = $sidecar"
done
mkdir -p "$DL/critest-bin" "$DL/cni-bin"
tar -xzf "$DL/$CRITEST_TAR" -C "$DL/critest-bin" || exit 3
tar -xzf "$DL/$CRICTL_TAR" -C "$DL/critest-bin" || exit 3
tar -xzf "$DL/$CNI_TAR" -C "$DL/cni-bin" || exit 3
[ -x "$DL/critest-bin/critest" ] && [ -x "$DL/critest-bin/crictl" ] || { echo "extracted binaries missing"; exit 3; }
CRITEST_BIN_SHA=$(sha256sum "$DL/critest-bin/critest" | awk '{print $1}')
CRICTL_BIN_SHA=$(sha256sum "$DL/critest-bin/crictl" | awk '{print $1}')
echo "critest binary sha256=$CRITEST_BIN_SHA"
echo "crictl  binary sha256=$CRICTL_BIN_SHA"
"$DL/critest-bin/critest" --version 2>&1 | head -3 | tee "$M_ROOT/evidence/$EV_SUB/critest-version.txt" || true

# --- record provenance ------------------------------------------------------
{
  echo "label=$LABEL"
  echo "date=$(date -Is)"
  echo "Kiri HEAD: $(git -C "$REPO" rev-parse HEAD)"
  echo "Kiri branch: $(git -C "$REPO" branch --show-current)"
  echo "protected daemon/mod.rs sha256: $(sha256sum "$REPO/crates/kiri/src/daemon/mod.rs" | awk '{print $1}')"
  echo "protected xtask/src/main.rs sha256: $(sha256sum "$REPO/xtask/src/main.rs" | awk '{print $1}')"
  echo "cri-tools release: https://github.com/kubernetes-sigs/cri-tools/releases/tag/$CRITEST_VERSION"
  echo "critest archive sha256: $CRITEST_SHA256 ($CRITEST_TAR)"
  echo "critest binary sha256: $CRITEST_BIN_SHA"
  echo "crictl archive sha256: $CRICTL_SHA256 ($CRICTL_TAR)"
  echo "crictl binary sha256: $CRICTL_BIN_SHA"
  echo "cni-plugins archive sha256: $CNI_SHA256 ($CNI_TAR, guest networking tooling)"
  echo "host: $(uname -a)"
} | tee "$M_ROOT/evidence/$EV_SUB/provenance.txt"

# --- build Kiri from the exact checkout ------------------------------------
if [ "${SKIP_BUILD:-0}" != "1" ]; then
  echo "=== host build (fast profile, no fault-hooks) ==="
  (cd "$REPO" && cargo build --profile fast -p kiri -p kiri-init) || exit 3
else
  echo "=== SKIP_BUILD=1: reusing target/fast binaries ==="
fi
[ -x "$REPO/target/fast/kiri" ] && [ -x "$REPO/target/fast/kiri-init" ] || { echo "build outputs missing"; exit 3; }
sha256sum "$REPO/target/fast/kiri" "$REPO/target/fast/kiri-init" | tee -a "$M_ROOT/evidence/$EV_SUB/provenance.txt"

# --- VM lifecycle (stock 1A harness; fresh overlay when missing) -----------
echo "=== VM bootstrap (fresh disposable overlay if missing) ==="
if [ ! -f "$OVERLAY" ] && [ "${KEEP_VM:-0}" != "1" ]; then
  KIRI_LAB_APPROVED=1 "$LAB_ROOT/scripts/10-bootstrap-vm.sh" || exit 3
fi
[ -f "$OVERLAY" ] || { echo "overlay missing (KEEP_VM reuse requires an existing overlay)"; exit 3; }
echo "overlay: $OVERLAY"
if kill -0 "$(cat "$HTTP_PID" 2>/dev/null)" 2>/dev/null; then
  echo "seed HTTP server already running"
else
  setsid nohup python3 -m http.server "$HTTP_PORT" --bind 127.0.0.1 --directory "$SEED_DIR" \
    </dev/null >>"$LAB_ROOT/logs/seed-http.log" 2>&1 &
  echo $! > "$HTTP_PID"
fi
KIRI_LAB_APPROVED=1 "$LAB_ROOT/scripts/20-start-vm.sh" || exit 3
echo "Waiting for SSH..."
ok=0
for _ in $(seq 1 360); do
  if ssh $SSH_OPTS -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=/dev/null -p "$SSH_PORT" "$SSH_USER@127.0.0.1" true 2>/dev/null; then ok=1; break; fi
  sleep 1
done
[ "$ok" = 1 ] || { echo "SSH did not come up"; exit 4; }
echo "SSH up."
SSH_CMD=(ssh $SSH_OPTS -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=/dev/null -p "$SSH_PORT" "$SSH_USER@127.0.0.1")
SCP_CMD=(scp $SSH_OPTS -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=/dev/null -P "$SSH_PORT")

# --- install binaries, CNI, conflist, guest script --------------------------
echo "=== install into guest ==="
"${SSH_CMD[@]}" "sudo install -d -m 0755 /opt/m223/bin /opt/cni/bin /etc/cni/net.d /tmp/m223/scripts /var/tmp/m223/$LABEL/report" || exit 4
"${SCP_CMD[@]}" "$REPO/target/fast/kiri" "$REPO/target/fast/kiri-init" "$SSH_USER@127.0.0.1:/tmp/" || exit 4
"${SCP_CMD[@]}" "$DL/critest-bin/critest" "$DL/critest-bin/crictl" "$SSH_USER@127.0.0.1:/tmp/" || exit 4
tar -czf "$DL/cni-list.tgz" -C "$DL/cni-bin" . || exit 4
"${SCP_CMD[@]}" "$DL/cni-list.tgz" "$SSH_USER@127.0.0.1:/tmp/cni-plugins.tgz" || exit 4
"${SCP_CMD[@]}" "$M_ROOT/scripts/10-bridge.conflist" "$SSH_USER@127.0.0.1:/tmp/10-bridge.conflist" || exit 4
"${SCP_CMD[@]}" "$M_ROOT/scripts/guest-run-m223.sh" "$SSH_USER@127.0.0.1:/tmp/guest-run-m223.sh" || exit 4
"${SSH_CMD[@]}" "sudo install -m 0755 /tmp/kiri /tmp/kiri-init /opt/m223/bin/ \
  && sudo install -m 0755 /tmp/critest /tmp/crictl /usr/local/bin/ \
  && sudo tar -xzf /tmp/cni-plugins.tgz -C /opt/cni/bin \
  && sudo install -m 0644 /tmp/10-bridge.conflist /etc/cni/net.d/10-bridge.conflist \
  && sudo install -m 0755 /tmp/guest-run-m223.sh /tmp/m223/scripts/guest-run-m223.sh \
  && sudo sysctl -w net.ipv4.ip_forward=1 \
  && sha256sum /opt/m223/bin/kiri /usr/local/bin/critest" || exit 4

echo "=== guest dependencies (apt, only if missing) ==="
"${SSH_CMD[@]}" "missing=''; for c in ip iptables jq curl python3; do command -v \"\$c\" >/dev/null 2>&1 || missing=\"\$missing \$c\"; done; if [ -n \"\$missing\" ]; then echo \"installing:\$missing\"; sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iproute2 iptables jq curl python3; else echo 'guest deps present'; fi" || exit 4

# --- guest run ----------------------------------------------------------------
echo "=== guest: M2.23 $LABEL run ==="
set +e
"${SSH_CMD[@]}" "sudo env RUN_LABEL='$LABEL' FOCUS='$FOCUS' bash /tmp/m223/scripts/guest-run-m223.sh" 2>&1 | tee "$M_ROOT/logs/run-$LABEL.log"
RC=${PIPESTATUS[0]}
set -e
echo "guest exit=$RC"

# --- collect evidence -----------------------------------------------------------
echo "=== collect guest evidence ==="
"${SSH_CMD[@]}" "sudo tar -cf - /var/tmp/m223/$LABEL /var/log/kiri-m223-daemon.log 2>/dev/null" > "$M_ROOT/logs/guest-evidence-$LABEL.tar" 2>/dev/null || true
mkdir -p "$M_ROOT/evidence/unpacked-$EV_SUB"
tar -xf "$M_ROOT/logs/guest-evidence-$LABEL.tar" -C "$M_ROOT/evidence/unpacked-$EV_SUB" 2>/dev/null || true
SRC="$M_ROOT/evidence/unpacked-$EV_SUB/var/tmp/m223/$LABEL"
for f in critest.json critest.junit.xml summary.txt env.txt exclusivity.txt smoke.txt cleanup.txt command.txt critest-version.txt critest-help.txt critest.log critest-exit.txt; do
  [ -f "$SRC/$f" ] && cp "$SRC/$f" "$M_ROOT/evidence/$EV_SUB/$f" || true
done
[ -f "$SRC/daemon.log" ] && cp "$SRC/daemon.log" "$M_ROOT/evidence/$EV_SUB/daemon.log" || true
[ -d "$SRC/report" ] && cp -r "$SRC/report/." "$M_ROOT/evidence/$EV_SUB/report/" 2>/dev/null || true
ls -lh "$M_ROOT/evidence/$EV_SUB/" || true

if [ "${KEEP_VM:-0}" != "1" ]; then
  echo "=== teardown disposable VM (overlay removed; next run is fresh) ==="
  KIRI_LAB_APPROVED=1 "$LAB_ROOT/scripts/90-teardown.sh" || true
else
  echo "KEEP_VM=1: VM left running"
fi
exit "$RC"
