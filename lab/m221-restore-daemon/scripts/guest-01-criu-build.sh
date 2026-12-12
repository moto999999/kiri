#!/usr/bin/env bash
# GUEST (run as root): record env, install build deps, build CRIU 4.3.1 from source, criu check.
set -uo pipefail
echo "=== guest env ==="
id; uname -a; uname -m; uname -r
echo "--- kernel config relevant ---"
grep -E 'CONFIG_CHECKPOINT_RESTORE|CONFIG_NAMESPACES|CONFIG_PID_NS|CONFIG_NET_NS|CONFIG_IPC_NS|CONFIG_UTS_NS|CONFIG_USER_NS|CONFIG_MEMCG=|CONFIG_CGROUP_FREEZER|CONFIG_FHANDLE|CONFIG_EVENTFD|CONFIG_EPOLL|CONFIG_OVERLAY_FS|CONFIG_USERFAULTFD|CONFIG_MEM_SOFT_DIRTY|CONFIG_SECCOMP|CONFIG_SECCOMP_FILTER|DIAG' /boot/config-$(uname -r) || true
echo "--- cgroup ---"; mount | grep cgroup; stat -fc %T /sys/fs/cgroup
echo "--- ptrace_scope ---"; cat /proc/sys/kernel/yama/ptrace_scope
echo "--- fs features ---"; stat -f -c '%T %n' / /var /tmp 2>/dev/null; grep -i overlay /proc/filesystems; lsmod 2>/dev/null | grep overlay || echo "overlay module not loaded (may be builtin/module)"
echo "--- distro criu candidate ---"; apt-cache policy criu 2>/dev/null | head -10 || true

echo "=== apt deps (guest only) ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends build-essential pkg-config curl ca-certificates \
  libprotobuf-dev libprotobuf-c-dev protobuf-c-compiler protobuf-compiler python3-protobuf \
  uuid-dev libcap-dev libnl-3-dev libnl-route-3-dev libnet-dev iproute2 kmod asciidoc xmlto libbsd-dev python3 python3-pip 2>&1 | tail -5
echo "apt done rc=$?"

mkdir -p /opt/m221/src /tmp/m221/logs /tmp/m221/images /tmp/m221/state
chmod 700 /tmp/m221 /tmp/m221/logs /tmp/m221/images
cd /opt/m221/src
if [ ! -f criu-4.3.1.tar.gz ]; then
  curl -fL -o criu-4.3.1.tar.gz https://github.com/checkpoint-restore/criu/archive/refs/tags/v4.3.1.tar.gz
fi
sha256sum criu-4.3.1.tar.gz
rm -rf criu-4.3.1
tar xzf criu-4.3.1.tar.gz
cd criu-4.3.1
echo "=== build criu 4.3.1 ==="
make -j"$(nproc)" 2>&1 | tail -20
echo "build rc=${PIPESTATUS[0]}"
make install PREFIX=/usr/local 2>&1 | tail -20
echo "install rc=$?"
export PATH=/usr/local/sbin:/usr/local/bin:$PATH
which criu; criu --version || true
echo "=== criu check ==="
criu check 2>&1; echo "criu check exit=$?"
echo "=== criu dump --help (relevant) ==="
criu dump --help 2>&1 | grep -iE 'tree|leave|freeze|action|external|empty-ns|join-ns|manage-cgroups|inherit|pidfile' | head -60
echo "=== criu restore --help (relevant) ==="
criu restore --help 2>&1 | grep -iE 'tree|leave|freeze|action|external|empty-ns|join-ns|manage-cgroups|inherit|pidfile' | head -60
echo "=== effective caps (root shell) ==="
grep Cap /proc/self/status || true
command -v capsh >/dev/null && capsh --print 2>&1 | head -20 || echo "capsh absent"
