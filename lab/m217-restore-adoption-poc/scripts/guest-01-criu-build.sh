#!/usr/bin/env bash
# GUEST (root): M2.17 env record, CRIU 4.3.1 build (guest-only install,
# /usr/local), protoc generation for rpc.proto, launcher/workload builds.
set -uo pipefail
echo "=== guest env ==="
id; uname -a; uname -m; uname -r
grep -E 'CONFIG_CHECKPOINT_RESTORE|CONFIG_NAMESPACES|CONFIG_PID_NS|CONFIG_NET_NS|CONFIG_IPC_NS|CONFIG_UTS_NS|CONFIG_USER_NS|CONFIG_MEMCG=|CONFIG_CGROUP_FREEZER|CONFIG_FHANDLE|CONFIG_EVENTFD|CONFIG_EPOLL|CONFIG_OVERLAY_FS|CONFIG_USERFAULTFD|CONFIG_MEM_SOFT_DIRTY|CONFIG_SECCOMP|CONFIG_SECCOMP_FILTER|DIAG' /boot/config-$(uname -r) 2>/dev/null || true
echo "--- cgroup ---"; mount | grep cgroup | head -5; stat -fc %T /sys/fs/cgroup
cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || true
echo "--- fs ---"; stat -f -c '%T %n' / /var /tmp 2>/dev/null; grep -i overlay /proc/filesystems || true

if [ "${M217_SKIP_CRIU_BUILD:-0}" = "1" ] && [ -x /usr/local/sbin/criu ]; then
  echo "SKIP_CRIU_BUILD requested; existing:"
  /usr/local/sbin/criu --version || true
else
echo "=== apt deps (guest only) ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends build-essential pkg-config curl ca-certificates \
  libprotobuf-dev libprotobuf-c-dev protobuf-c-compiler protobuf-compiler python3-protobuf \
  uuid-dev libcap-dev libnl-3-dev libnl-route-3-dev libnet-dev iproute2 kmod asciidoc xmlto libbsd-dev python3 python3-pip 2>&1 | tail -5
mkdir -p /opt/m217/src /opt/m217/bin /opt/m217/pylib
cd /opt/m217/src
if [ ! -f criu-4.3.1.tar.gz ]; then
  curl -fL -o criu-4.3.1.tar.gz https://github.com/checkpoint-restore/criu/archive/refs/tags/v4.3.1.tar.gz
fi
sha256sum criu-4.3.1.tar.gz
rm -rf criu-4.3.1
tar xzf criu-4.3.1.tar.gz
cd criu-4.3.1
echo "=== build criu 4.3.1 ==="
make -j"$(nproc)" 2>&1 | tail -8
echo "build rc=${PIPESTATUS[0]}"
make install PREFIX=/usr/local 2>&1 | tail -5
fi

export PATH=/usr/local/sbin:/usr/local/bin:$PATH
mkdir -p /opt/m217/bin /opt/m217/pylib /tmp/m217/logs /tmp/m217/results /tmp/m217/state
which criu; criu --version || true
echo "=== criu check ==="
criu check 2>&1; echo "criu check exit=$?"

echo "=== protoc rpc.proto (from built source tree) ==="
SRC=/opt/m217/src/criu-4.3.1/images/rpc.proto
if [ -f "$SRC" ]; then
  sha256sum "$SRC" | tee /tmp/m217/results/rpc-proto.sha256
  protoc -I /opt/m217/src/criu-4.3.1/images --python_out=/opt/m217/pylib "$SRC" && echo PROTOC_OK || echo PROTOC_FAIL
  ls -lh /opt/m217/pylib/
  cp "$SRC" /tmp/m217/results/rpc.proto
  cp /opt/m217/pylib/rpc_pb2.py /tmp/m217/results/rpc_pb2.py 2>/dev/null || true
else
  echo "rpc.proto source missing (skip-build path): cannot generate rpc_pb2"
fi

echo "=== build launcher + workloads ==="
gcc -O2 -Wall -o /opt/m217/bin/m217_launcher /tmp/m217/scripts/m217_launcher.c && echo LAUNCHER_OK
gcc -static -O2 -o /opt/m217/bin/umount-helper /tmp/m217/scripts/umount_helper.c && echo UMOUNT_HELPER_OK
gcc -static -O2 -o /opt/m217/bin/set-sid-exec /tmp/m217/scripts/set_sid_exec.c && echo SETSID_OK
gcc -O2 -Wall -o /opt/m217/bin/fast_stop /tmp/m217/scripts/fast_stop.c && echo FASTSTOP_OK
gcc -static -O2 -o /tmp/m217/synth-workload-static /tmp/m217/scripts/workload2.c 2>&1 | tail -3; echo "static workload rc=$?"
ls -lh /opt/m217/bin/m217_launcher /tmp/m217/synth-workload-static 2>/dev/null
echo "=== criu restore --help (relevant, recorded verbatim) ==="
criu restore --help 2>&1 | grep -iE 'inherit|rst|root|external|manage-cgroups|action|file-locks' | head -20 || true
echo "GUEST01_DONE"
