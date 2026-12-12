#!/usr/bin/env python3
"""Synthetic M2.17 dump driver (guest-only).

Runs workload2 inside a private pid/mount/uts/ipc namespace whose root
is a bind of a small prepared rootdir, waits for ticks, CRIU-dumps it
(--leave-stopped --file-locks), then kills the original tree. Writes:
  <state-dir>/orig-fd1.txt , orig-fd2.txt  (pipe inodes at dump time)
  <state-dir>/dump-counter.txt             (state.txt value at dump)
Images land in <images-dir>.
"""
import os
import signal
import subprocess
import sys
import time

ROOT = sys.argv[1] if len(sys.argv) > 1 else "/tmp/m217/synth/root"
IMAGES = sys.argv[2] if len(sys.argv) > 2 else "/tmp/m217/synth/images"
STATEDIR = sys.argv[3] if len(sys.argv) > 3 else "/tmp/m217/synth/state"
WORKLOAD_HOST = sys.argv[4] if len(sys.argv) > 4 else "/tmp/m217/synth/workload"

def log(m):
    print(f"{time.time():.6f} [synth-dump] {m}", flush=True)

def find_workload_pid(proc_pid):
    # workload is pid1 in its ns; host pid = descendant of unshare tree
    # with comm workload, or the direct child chain. Scan /proc ppids.
    for _ in range(100):
        cands = []
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            try:
                with open(f"/proc/{name}/stat", "rb") as f:
                    data = f.read().decode(errors="replace")
                rp = data.rfind(") ")
                fields = data[rp + 2:].split()
                comm = data[data.find("(") + 1:rp]
                if comm.startswith("workload"):
                    cands.append(int(name))
            except Exception:
                continue
        if cands:
            return cands[0]
        time.sleep(0.1)
    return None

def tree_pids(root):
    kids = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as f:
                data = f.read().decode(errors="replace")
            rp = data.rfind(") ")
            fields = data[rp + 2:].split()
            kids.setdefault(int(fields[1]), []).append(int(name))
        except Exception:
            continue
    out, stack = [], [root]
    while stack:
        p = stack.pop()
        out.append(p)
        stack.extend(kids.get(p, []))
    return out

def main():
    os.makedirs(IMAGES, exist_ok=True)
    os.makedirs(STATEDIR, exist_ok=True)
    os.makedirs(ROOT, exist_ok=True)
    # prepared root: /workload (static), /state.txt seeded 0
    subprocess.run(["cp", WORKLOAD_HOST, os.path.join(ROOT, "workload")], check=True)
    subprocess.run(["cp", "/opt/m217/bin/umount-helper", os.path.join(ROOT, "umount-helper")], check=False)
    subprocess.run(["cp", "/opt/m217/bin/set-sid-exec", os.path.join(ROOT, "set-sid-exec")], check=False)
    with open(os.path.join(ROOT, "state.txt"), "w") as f:
        f.write("0\n")
    with open(os.path.join(ROOT, "child.txt"), "w") as f:
        f.write("0\n")
    # pivot_root into the prepared root (a bind over / silently no-ops
    # in this guest's mount setup - observed 2026-12-12).
    os.makedirs(os.path.join(ROOT, ".oldroot"), exist_ok=True)
    os.makedirs(os.path.join(ROOT, "proc"), exist_ok=True)
    os.makedirs(os.path.join(ROOT, "dev"), exist_ok=True)
    os.makedirs(os.path.join(ROOT, "tmp"), exist_ok=True)
    launcher = (
        "mount --make-rprivate /; "
        f"mount --bind {ROOT} {ROOT}; "
        f"mount -t proc proc {ROOT}/proc; "
        f"mount -t tmpfs tmpfs {ROOT}/dev; mknod {ROOT}/dev/null c 1 3; chmod 666 {ROOT}/dev/null; "
        f"cd {ROOT}; pivot_root . .oldroot; "
        "/umount-helper /.oldroot; "
        "cd /; exec /set-sid-exec /workload </dev/null"
    )
    log("starting workload in private ns")
    proc = subprocess.Popen(
        ["unshare", "--mount", "--pid", "--fork", "--uts", "--ipc", "--net",
         "bash", "-c", launcher],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=False)  # workload must not be a session leader created outside its pid ns (CRIU refuses)
    pid = find_workload_pid(proc.pid)
    if pid is None:
        log("FAIL workload pid not found")
        return 1
    log(f"workload host pid={pid} unshare pid={proc.pid}")
    def inode(fdno):
        return os.readlink(f"/proc/{pid}/fd/{fdno}")
    fds = {1: inode(1), 2: inode(2)}
    log(f"fds={fds}")
    # wait ticks
    deadline = time.monotonic() + 20
    val = 0
    while time.monotonic() < deadline:
        try:
            val = int(open(os.path.join(ROOT, "state.txt")).read().strip())
        except Exception:
            val = 0
        if val >= 3:
            break
        time.sleep(0.1)
    log(f"pre-dump state.txt={val}")
    # drain pipes a bit (ignore)
    os.set_blocking(proc.stdout.fileno(), False)
    try:
        proc.stdout.read()
    except Exception:
        pass
    cmd = ["/usr/local/sbin/criu", "dump", "-t", str(pid),
           "-D", IMAGES, "--leave-stopped", "--file-locks",
           "-W", STATEDIR, "-o", "dump.log", "-v2"]
    log("criu cmd: " + " ".join(cmd))
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    log(f"criu dump rc={r.returncode} out={r.stdout[-500:]} err={r.stderr[-500:]}")
    if r.returncode != 0:
        log("dump failed; log tail:")
        try:
            log(open(os.path.join(STATEDIR, "dump.log")).read()[-3000:])
        except Exception as e:
            log(str(e))
        # kill tree anyway
        for p in tree_pids(pid):
            try: os.kill(p, signal.SIGKILL)
            except Exception: pass
        return 1
    dump_val = None
    try:
        dump_val = open(os.path.join(ROOT, "state.txt")).read().strip()
    except Exception:
        pass
    with open(os.path.join(STATEDIR, "orig-fd1.txt"), "w") as f:
        f.write(fds[1].split("[")[1].rstrip("]") + "\n")
    with open(os.path.join(STATEDIR, "orig-fd2.txt"), "w") as f:
        f.write(fds[2].split("[")[1].rstrip("]") + "\n")
    with open(os.path.join(STATEDIR, "dump-counter.txt"), "w") as f:
        f.write(str(dump_val) + "\n")
    log(f"dump ok state_at_dump={dump_val} fds={fds}")
    # kill original tree (still stopped from leave-stopped)
    for p in sorted(tree_pids(pid), reverse=True):
        try: os.kill(p, signal.SIGKILL)
        except Exception: pass
    time.sleep(0.5)
    log(f"original gone={not os.path.exists(f'/proc/{pid}')}")
    try:
        proc.wait(timeout=5)
    except Exception:
        try: proc.kill()
        except Exception: pass
    log("SYNTH_DUMP_OK")
    return 0

if __name__ == "__main__":
    sys.exit(main())
