#!/usr/bin/env python3
"""M2.17 restore-adoption PoC harness (guest-only, root, disposable VM).

Agent-like parent + guardian child + CRIU 4.3.1 swrk RPC restore.

Topology tested (primary candidate, task section 3.1):
    agent (this process, "agent-like parent")
     |- guardian (fork child; control socketpair, SEQPACKET)
     |     `- clone3(CLONE_PARENT|CLONE_PIDFD|CLONE_INTO_CGROUP|CLONE_NEWNS)
     |            `- pre-exec launcher -> exec criu swrk <fd>
     `- restored root (CRIU rst_sibling: sibling of CRIU => child of agent)

The guardian receives the pidfd as part of clone3 and releases the
launcher gate only after storing it, so CRIU cannot execute before the
guardian owns it. The agent holds the RPC client end (passed by the
guardian over SCM_RIGHTS before CRIU exists, ACKed before clone), so
agent death closes the RPC socket as well as the control socket.

This is a lab harness emulating production primitives (see report
section 2 mapping). It is not product code.
"""
import argparse
import ctypes
import errno
import json
import os
import select
import signal
import socket
import struct
import sys
import time

# ---------------------------------------------------------------- utilities

def wall():
    return time.time()

def log(where, msg):
    line = f"{wall():.6f} [{where}] {msg}"
    sys.stdout.write(line + "\n")
    sys.stdout.flush()

def parse_stat(pid):
    with open(f"/proc/{pid}/stat", "rb") as f:
        data = f.read().decode(errors="replace")
    rp = data.rfind(") ")
    if rp < 0:
        raise ValueError("bad stat")
    fields = data[rp + 2:].split()
    # fields[0]=state(3) fields[1]=ppid(4) fields[19]=starttime(22)
    return {
        "pid": pid,
        "state": fields[0],
        "ppid": int(fields[1]),
        "starttime": int(fields[19]),
        "comm": data[data.find("(") + 1:rp],
    }

def read_cgroup_rel(pid):
    with open(f"/proc/{pid}/cgroup") as f:
        txt = f.read()
    for ln in txt.splitlines():
        parts = ln.split(":")
        if parts[0] == "0":
            return parts[2]
    return txt.strip()

def _fdlinks(pid):
    out = {}
    for fd in ("0", "1", "2"):
        try:
            out[fd] = os.readlink(f"/proc/{pid}/fd/{fd}")
        except Exception as e:
            out[fd] = f"ERR:{e}"
    return out

def census_all():
    """Complete /proc census. Returns (by_pid, errors, vanished).
    Vanished = entry disappeared mid-scan (recorded, not silently ok
    for frozen-tree purposes: callers log it)."""
    by = {}
    errors = []
    vanished = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            st = parse_stat(pid)
            st["cgroup"] = read_cgroup_rel(pid)
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    st["cmdline"] = f.read().replace(b"\0", b" ").decode(errors="replace")[:200]
            except FileNotFoundError:
                raise
            except Exception as e:
                errors.append(f"cmdline {pid}: {e}")
                st["cmdline"] = ""
            by[pid] = st
        except FileNotFoundError:
            vanished.append(pid)
        except Exception as e:
            errors.append(f"{pid}: {e}")
    return by, errors, vanished

def descendants(by, root):
    kids = {}
    for pid, info in by.items():
        kids.setdefault(info["ppid"], []).append(pid)
    out = []
    stack = [root]
    seen = set()
    while stack:
        p = stack.pop()
        if p in seen:
            continue
        seen.add(p)
        out.append(p)
        for c in kids.get(p, []):
            stack.append(c)
    return out

def cgroup_events(path):
    out = {}
    try:
        with open(os.path.join(path, "cgroup.events")) as f:
            for ln in f:
                k, _, v = ln.strip().partition(" ")
                out[k] = v
    except Exception as e:
        out["error"] = str(e)
    return out

def cgroup_procs(path):
    try:
        with open(os.path.join(path, "cgroup.procs")) as f:
            return [int(x) for x in f.read().split() if x.strip().isdigit()]
    except Exception:
        return []

def freeze_cgroup(path, frozen, timeout=5.0, where="agent"):
    val = "1" if frozen else "0"
    want_key = "frozen"
    want_val = val
    t0 = wall()
    try:
        with open(os.path.join(path, "cgroup.freeze"), "w") as f:
            f.write(val)
    except Exception as e:
        log(where, f"FREEZE_WRITE_FAIL frozen={frozen} err={e}")
        return False
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ev = cgroup_events(path)
        if ev.get(want_key) == want_val:
            log(where, f"FREEZE_OK frozen={frozen} after_ms={(wall()-t0)*1000:.1f} events={ev}")
            return True
        time.sleep(0.005)
    log(where, f"FREEZE_TIMEOUT frozen={frozen} events={cgroup_events(path)} after_ms={(wall()-t0)*1000:.1f}")
    return False

def proof_empty(dest_path, dest_rel, where):
    ev = cgroup_events(dest_path)
    procs = cgroup_procs(dest_path)
    by, errors, vanished = census_all()
    in_dest = sorted(p for p, i in by.items() if i.get("cgroup") == dest_rel)
    empty = (ev.get("populated") == "0" and not procs and not in_dest and not errors)
    res = {
        "populated": ev.get("populated"),
        "cgroup_procs": procs,
        "census_in_dest": in_dest,
        "census_errors": errors[:5],
        "census_vanished_count": len(vanished),
        "empty": empty,
    }
    log(where, f"EMPTY_PROOF {json.dumps(res)}")
    return res

# pidfd syscalls (asm-generic numbers; x86_64 and aarch64 agree here)
SYS_pidfd_open = 434
SYS_pidfd_send_signal = 424
SYS_clone3 = 435
_libc = ctypes.CDLL(None, use_errno=True)

def pidfd_open(pid):
    r = _libc.syscall(SYS_pidfd_open, pid, 0)
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return r

def pidfd_send_signal(fd, sig):
    r = _libc.syscall(SYS_pidfd_send_signal, fd, sig, None, 0)
    if r < 0:
        return -ctypes.get_errno()
    return 0

def pidfd_exited(fd):
    if fd is None or fd < 0:
        return False
    p = select.poll()
    p.register(fd, select.POLLIN)
    return len(p.poll(0)) > 0

class CloneArgs(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in (
        "flags", "pidfd", "child_tid", "parent_tid", "exit_signal",
        "stack", "stack_size", "tls", "set_tid", "set_tid_size", "cgroup")]

CLONE_PARENT = 0x00008000
CLONE_PIDFD = 0x00001000
CLONE_INTO_CGROUP = 0x200000000
CLONE_NEWNS = 0x00020000

def clone3_call(flags, exit_signal, cgroup_fd, pidfd_out):
    """Returns pid in parent, 0 in child, raises OSError on error.
    Caller child branch must exec/_exit immediately."""
    args = CloneArgs()
    args.flags = flags
    args.pidfd = ctypes.cast(pidfd_out, ctypes.c_void_p).value or 0
    args.exit_signal = exit_signal
    args.cgroup = cgroup_fd
    # stack=0: child gets a copy of the parent stack (fork semantics),
    # as in production sys::clone3 (single-threaded caller).
    r = _libc.syscall(SYS_clone3, ctypes.byref(args), ctypes.sizeof(args))
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, f"clone3 errno={e} {os.strerror(e)}")
    return r

def send_msg(sock, obj, fds=()):
    data = json.dumps(obj).encode()
    if fds:
        packed = array_fds(fds)
        sock.sendmsg([data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, packed)])
    else:
        sock.sendall(data)

def array_fds(fds):
    import array
    return array.array("i", fds).tobytes()

def recv_msg(sock, timeout=None):
    """SEQPACKET recvmsg -> (obj_or_None_on_EOF, [fds]). Raises socket.timeout."""
    if timeout is not None:
        sock.settimeout(timeout)
    try:
        data, anc, flags, addr = sock.recvmsg(65536, socket.CMSG_SPACE(16 * 4))
    except socket.timeout:
        raise
    except BlockingIOError:
        raise socket.timeout("would block")
    if not data:
        return None, []
    fds = []
    for level, typ, adata in anc:
        if level == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
            n = len(adata) // 4
            fds.extend(struct.unpack("i" * n, adata[:n * 4]))
    return json.loads(data.decode()), fds

def write_result(path, obj):
    if not path:
        return
    try:
        with open(path, "a") as f:
            f.write(json.dumps(obj) + "\n")
            f.flush()
            os.fsync(f.fileno())
    except Exception as e:
        log("result", f"write fail {path}: {e}")

# ---------------------------------------------------------------- guardian

class Guardian:
    def __init__(self, ctrl, cfg):
        self.ctrl = ctrl
        self.cfg = cfg
        self.pid = os.getpid()
        self.armed = True
        self.criu_pid = None
        self.criu_start = None
        self.criu_pidfd = None
        self.criu_exited = False
        self.t_pidfd = None
        self.log_r = None
        self.log_buf = b""
        self.dest = cfg["dest_cgroup"]
        self.dest_rel = cfg["dest_rel"]
        self.result_path = cfg["guardian_result"]
        self.role = "guardian"
        self.fast_chan = None
        self.fast_pid = None
        self.fast_reaped = False

    def ev(self, obj):
        obj.setdefault("who", "guardian")
        obj["pid"] = self.pid
        obj["wall"] = wall()
        obj["mono"] = time.monotonic()
        write_result(self.result_path, obj)
        log("guardian", json.dumps(obj))

    def send(self, obj):
        try:
            send_msg(self.ctrl, obj)
        except Exception as e:
            self.ev({"event": "ctrl_send_fail", "err": str(e)})

    def spawn_fast_stop(self):
        path = self.cfg.get("fast_stop", "/opt/m217/bin/fast_stop")
        if not os.path.exists(path):
            self.ev({"event": "FASTSTOP_MISSING", "path": path})
            return
        chan_g, chan_s = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        resfd = os.open(self.result_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        pid = os.fork()
        if pid == 0:
            try:
                os.dup2(self.ctrl.fileno(), 50)
                os.dup2(chan_s.fileno(), 51)
                os.dup2(resfd, 52)
                for fd in (50, 51, 52):
                    os.set_inheritable(fd, True)
                os.execv(path, [path, "50", "51", "52"])
            except BaseException:
                os._exit(127)
            os._exit(127)
        chan_s.close()
        os.close(resfd)
        self.fast_chan = chan_g
        self.fast_pid = pid
        self.ev({"event": "FASTSTOP_SPAWNED", "fast_pid": pid})

    def fast_send_pidfd(self):
        if self.fast_chan is None or self.criu_pidfd is None or self.criu_pidfd < 0:
            return
        try:
            import array as _arr
            data = f"PIDFD {self.dest}\n".encode()
            self.fast_chan.sendmsg([data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                             _arr.array("i", [self.criu_pidfd]).tobytes())])
            self.ev({"event": "FASTSTOP_PIDFD_SENT", "criu_pidfd": self.criu_pidfd})
        except Exception as e:
            self.ev({"event": "FASTSTOP_SEND_FAIL", "err": str(e)})

    def fast_disarm(self):
        if self.fast_chan is not None:
            try:
                self.fast_chan.sendall(b"DISARM")
            except Exception:
                pass

    def do_recovery(self, reason):
        t0 = wall()
        # 1) SIGSTOP CRIU through its pidfd FIRST (single syscall, before
        #    any logging/fsync): on
        #    agent death CRIU's RPC socket EOFs and 4.3.1 proceeds to
        #    resume tasks (pre-resume fail-open), so stopping the master
        #    before anything else closes that window tightest. Then
        #    freeze the cgroup, then SIGKILL.
        stop_res = None
        if self.criu_pidfd is not None and not self.criu_exited:
            stop_res = pidfd_send_signal(self.criu_pidfd, signal.SIGSTOP)
        self.ev({"event": "RECOVERY_START", "reason": reason, "criu_pidfd_sigstop_res": stop_res,
                 "criu_pid": self.criu_pid, "criu_pidfd": self.criu_pidfd,
                 "criu_exited": self.criu_exited})
        self.ev({"event": "CRIU_PIDFD_SIGSTOP", "res": stop_res})
        # 2) freeze the destination cgroup.
        frozen = False
        if os.path.isdir(self.dest):
            frozen = freeze_cgroup(self.dest, True, timeout=3.0, where="guardian")
        # 3) SIGKILL CRIU through retained pidfd (if not already exited).
        kill_res = None
        if self.criu_pidfd is not None and not self.criu_exited:
            kill_res = pidfd_send_signal(self.criu_pidfd, signal.SIGKILL)
            self.ev({"event": "CRIU_PIDFD_SIGKILL", "res": kill_res})
        # 3) cgroup.kill: every remaining process in the destination cgroup.
        ck = None
        try:
            with open(os.path.join(self.dest, "cgroup.kill"), "w") as f:
                f.write("1")
            ck = 0
        except Exception as e:
            ck = str(e)
        self.ev({"event": "CGROUP_KILL_WRITTEN", "res": ck, "frozen_first": frozen})
        # 4) wait: pidfd exit + populated 0 (bounded observation, not a
        #    permission to proceed unproven: result records reality).
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if self.criu_pidfd is not None and pidfd_exited(self.criu_pidfd):
                self.criu_exited = True
            ev = cgroup_events(self.dest)
            if ev.get("populated") == "0" and self.criu_exited:
                break
            if ev.get("populated") == "0" and self.criu_pid is None:
                break
            time.sleep(0.01)
        # Guardian cannot reap CRIU (not its parent). Record exactly that.
        reap_attempt = None
        if self.criu_pid is not None:
            try:
                r = os.waitpid(self.criu_pid, os.WNOHANG)
                reap_attempt = f"waitpid returned {r}"
            except ChildProcessError as e:
                reap_attempt = f"ChildProcessError errno={e.errno} (not guardian's child)"
            except OSError as e:
                reap_attempt = f"OSError errno={e.errno}"
        res = proof_empty(self.dest, self.dest_rel, "guardian")
        out = {"event": "RECOVERY_DONE", "reason": reason, "elapsed_ms": (wall() - t0) * 1000,
               "frozen_first": frozen, "criu_pidfd_sigstop_res": stop_res, "criu_pidfd_sigkill_res": kill_res,
               "criu_pidfd_exited": self.criu_exited, "guardian_reap_attempt": reap_attempt,
               "empty_proof": res}
        self.ev(out)
        return out

def guardian_main(ctrl, cfg):
    g = Guardian(ctrl, cfg)
    # subreaper: record whether it helps (expected: sibling orphans do NOT
    # reparent here; agent/ancestor does). Set it to test exactly that.
    try:
        r = _libc.prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER=36
    except Exception:
        r = -999
    g.spawn_fast_stop()
    hello = {"event": "HELLO_GUARDIAN", "ppid": os.getppid(),
             "guardian_pid": os.getpid(),
             "cgroup": read_cgroup_rel(os.getpid()), "subreaper_prctl_res": r}
    g.ev(dict(hello))
    g.send(dict(hello))
    # Spawn path: _guardian_spawn (assigned as handle_spawn_real below).
    g.main_loop()

# The Guardian class gains its real methods here (kept in one file, defined
# after the class for readability of the spawn sequence).

def _guardian_spawn(self, req, fds):
    launcher = self.cfg["launcher"]
    criu_path = self.cfg["criu"]
    mode = req.get("launcher_mode", "criu")
    heartbeat = req.get("heartbeat_file", "")
    stdio_log = req.get("stdio_log", "")
    self.ev({"event": "SPAWN_REQ", "mode": mode, "n_fds": len(fds)})
    cg_fd = os.open(self.dest, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    gate_r, gate_w = os.pipe()
    log_r, log_w = os.pipe()
    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    os.dup2(server.fileno(), 45)
    server.close()  # fd 45 is now the only server copy in this process
    os.dup2(log_w, 46)
    os.dup2(gate_r, 47)
    lf = os.open(stdio_log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    os.dup2(lf, 48)
    dn = os.open("/dev/null", os.O_RDONLY)
    os.dup2(dn, 49)
    for fd in (45, 46, 47, 48, 49):
        os.set_inheritable(fd, True)
    # RPC client end -> agent (SCM_RIGHTS), before CRIU exists AND before
    # any dup2 onto low fixed numbers (11/12 below can collide with the
    # client/server socket numbers in this process - observed bug).
    # Guardian closes its own copy so agent death EOFs the RPC socket.
    send_msg(self.ctrl, {"event": "RPC_FD"}, fds=[client.fileno()])
    self.ev({"event": "RPC_FD_SENT_TO_AGENT", "guardian_client_fd": client.fileno()})
    client.close()
    # Received inherit fds -> CRIU fd 11/12 via high temp numbers first
    # (direct dup2 onto 11 can clobber the source of the second dup2 when
    # the received fds are themselves low numbers).
    for i, fd in enumerate(fds[:2]):
        os.dup2(fd, 70 + i)
    for fd in fds:
        try: os.close(fd)
        except OSError: pass
    for i in range(min(2, len(fds))):
        os.dup2(70 + i, 11 + i)
        os.set_inheritable(11 + i, True)
        os.close(70 + i)
    # Wait for agent ACK (agent holds the fd before we clone).
    obj, _ = recv_msg(self.ctrl, timeout=30)
    if obj is None:
        self.ev({"event": "SPAWN_ABORT_AGENT_GONE_BEFORE_CLONE"})
        os._exit(0)
    self.ev({"event": "RPC_ACK_RCVD", "ack": obj.get("event")})
    # Pre-build child exec argv (launcher mode criu*)
    if mode.startswith("criu"):
        child_argv = [launcher, "46", "47", mode, criu_path, "45"]
        if "helper" in mode:
            child_argv.append(heartbeat)
    else:
        child_argv = [launcher, "46", "47", mode]
    launcher_path = launcher
    flags = CLONE_PARENT | CLONE_PIDFD | CLONE_INTO_CGROUP | CLONE_NEWNS
    pidfd_buf = ctypes.c_int(-1)
    t_before = wall()
    self.ev({"event": "CLONE3_ABOUT_TO_CALL", "flags": hex(flags),
             "exit_signal": 0, "into_cgroup": self.dest_rel})
    try:
        r = clone3_call(flags, 0, cg_fd, ctypes.byref(pidfd_buf))
    except OSError as e:
        self.ev({"event": "CLONE3_FAIL", "err": str(e)})
        self.send({"event": "SPAWN_FAIL", "err": str(e)})
        return
    if r == 0:
        # Child (copy of guardian): exec the launcher immediately.
        try:
            os.write(46, f"PYCHILD_PREEXEC pid={os.getpid()} ppid={os.getppid()} launcher={launcher_path} argv={child_argv}\n".encode())
            os.execv(launcher_path, child_argv)
        except BaseException as _e:
            try:
                os.write(46, f"PYCHILD_EXEC_FAIL {_e!r}\n".encode())
            except BaseException:
                pass
            os._exit(127)
        os._exit(127)
    # Parent (guardian): pidfd is ours NOW, before gate release.
    self.criu_pid = r
    self.criu_pidfd = pidfd_buf.value
    self.t_pidfd = wall()
    try:
        st = parse_stat(r)
        self.criu_start = st["starttime"]
        ppid = st["ppid"]
        cgroup_now = read_cgroup_rel(r)
    except Exception as e:
        self.criu_start = None
        ppid = f"err:{e}"
        cgroup_now = "?"
    self.ev({"event": "CRIU_PIDFD_ACQUIRED", "criu_pid": r,
             "criu_pidfd": self.criu_pidfd, "criu_starttime": self.criu_start,
             "criu_ppid_at_acquire": ppid, "criu_cgroup_at_acquire": cgroup_now,
             "agent_pid": os.getppid(), "t_before_clone": t_before,
             "delta_ms": (self.t_pidfd - t_before) * 1000})
    self.fast_send_pidfd()
    # Release the launcher gate only now.
    os.write(gate_w, b"G")
    self.ev({"event": "GATE_RELEASED"})
    for _fd in (log_w, 46):
        try: os.close(_fd)
        except OSError: pass
    self.log_r = log_r
    # Read the launcher-started line (proof ordered after pidfd acquire).
    buf = b""
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline and buf.count(b"\n") < 2:
        rl, _, _ = select.select([log_r], [], [], 1.0)
        if rl:
            chunk = os.read(log_r, 4096)
            if not chunk:
                break
            buf += chunk
    self.log_buf = buf
    lines = buf.decode(errors="replace").splitlines()
    self.ev({"event": "LAUNCHER_LINES_AFTER_GATE", "lines": lines,
             "t_lines": wall()})
    self.send({"event": "CRIU_STARTED", "criu_pid": r,
               "criu_starttime": self.criu_start,
               "criu_pidfd": self.criu_pidfd,
               "t_pidfd_acquired": self.t_pidfd,
               "launcher_lines": lines})
    # parent copies no longer needed; the child's inherited copies (45/46/
    # 48/49) must be the ONLY ones left so CRIU death EOFs the RPC socket
    # and the log pipe. Close guardian's fixed-number copies now.
    for fd in (gate_r, log_w, cg_fd, 45, 46, 48, 49):
        try: os.close(fd)
        except OSError: pass
    server.close()

def _guardian_main_loop(self):
    while True:
        if self.fast_pid and not self.fast_reaped:
            try:
                _p, _st = os.waitpid(self.fast_pid, os.WNOHANG)
                if _p == self.fast_pid:
                    self.fast_reaped = True
                    self.ev({"event": "FASTSTOP_REAPED", "status": _st})
            except ChildProcessError:
                self.fast_reaped = True
            except OSError:
                pass
        fds = [self.ctrl.fileno()]
        pollmap = {self.ctrl.fileno(): "ctrl"}
        p = select.poll()
        p.register(self.ctrl.fileno(), select.POLLIN)
        if self.criu_pidfd is not None and self.criu_pidfd >= 0:
            p.register(self.criu_pidfd, select.POLLIN)
            pollmap[self.criu_pidfd] = "pidfd"
        if self.log_r is not None:
            p.register(self.log_r, select.POLLIN)
            pollmap[self.log_r] = "log"
        events = p.poll(200)
        if not events:
            continue
        for fd, evmask in events:
            kind = pollmap.get(fd)
            if kind == "log":
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    data = b""
                if data:
                    self.log_buf += data
                    while b"\n" in self.log_buf:
                        line, self.log_buf = self.log_buf.split(b"\n", 1)
                        txt = line.decode(errors="replace")
                        if txt.strip():
                            self.ev({"event": "LAUNCHER_LOG", "line": txt})
                            self.send({"event": "LAUNCHER_LOG", "line": txt})
            elif kind == "pidfd":
                if not self.criu_exited:
                    self.criu_exited = True
                    self.ev({"event": "CRIU_PIDFD_EXITED", "criu_pid": self.criu_pid})
                    self.send({"event": "CRIU_EXITED", "criu_pid": self.criu_pid,
                               "criu_starttime": self.criu_start})
            elif kind == "ctrl":
                try:
                    obj, fds = recv_msg(self.ctrl, timeout=5)
                except (socket.timeout, BlockingIOError):
                    continue
                except OSError as e:
                    obj, fds = None, []
                    self.ev({"event": "CTRL_RECV_ERR", "err": str(e)})
                if obj is None:
                    # Agent gone.
                    if self.armed and self.criu_pid is not None:
                        self.do_recovery("agent-dead-ctrl-eof")
                    else:
                        self.ev({"event": "AGENT_GONE_NOT_ARMED"})
                    self.ev({"event": "GUARDIAN_EXIT", "reason": "ctrl-eof"})
                    os._exit(0)
                cmd = obj.get("event")
                if cmd == "SPAWN":
                    self.handle_spawn_real(obj, fds)
                elif cmd == "KILL_TREE":
                    res = self.do_recovery("agent-kill-tree")
                    self.send({"event": "TREE_KILL_RESULT", "result": res})
                elif cmd == "KILL_CRIU":
                    rr = None
                    if self.criu_pidfd is not None:
                        rr = pidfd_send_signal(self.criu_pidfd, signal.SIGKILL)
                    self.ev({"event": "KILL_CRIU_REQ", "res": rr})
                    self.send({"event": "KILL_CRIU_ACK", "res": rr})
                elif cmd == "PING":
                    self.send({"event": "PONG", "criu_exited": self.criu_exited,
                               "criu_pid": self.criu_pid})
                elif cmd == "DISARM":
                    exited = self.criu_exited or (
                        self.criu_pidfd is not None and pidfd_exited(self.criu_pidfd))
                    if self.criu_pid is None or exited:
                        self.armed = False
                        self.fast_disarm()
                        self.ev({"event": "DISARMED", "criu_exited": exited})
                        self.send({"event": "DISARMED"})
                    else:
                        self.ev({"event": "DISARM_REFUSED_CRiu_ALIVE",
                                 "criu_pid": self.criu_pid})
                        self.send({"event": "DISARM_REFUSED"})
                elif cmd == "EXIT":
                    self.ev({"event": "GUARDIAN_EXIT", "reason": "agent-exit"})
                    os._exit(0)
                else:
                    self.ev({"event": "UNKNOWN_CTRL", "cmd": cmd})

Guardian.handle_spawn_real = _guardian_spawn
Guardian.main_loop = _guardian_main_loop

# ---------------------------------------------------------------- agent

class Agent:
    def __init__(self, cfg):
        self.cfg = cfg
        self.pid = os.getpid()
        self.guardian_pid = None
        self.ctrl = None
        self.rpc = None
        self.criu_pid = None
        self.criu_start = None
        self.criu_reaped = {}   # pid -> (wall, status, code, how)
        self.reaped = {}        # pid -> info
        self.restored_root = None
        self.registration = None
        self.out_r = None
        self.err_r = None
        self.out_buf = b""
        self.err_buf = b""
        self.guardian_events = []
        self.dest = cfg["dest_cgroup"]
        self.dest_rel = cfg["dest_rel"]
        self.result_path = cfg["agent_result"]
        self.scenario = cfg["scenario"]
        self.frozen = False

    def ev(self, obj):
        obj.setdefault("who", "agent")
        obj["pid"] = self.pid
        obj["wall"] = wall()
        obj["mono"] = time.monotonic()
        write_result(self.result_path, obj)
        log("agent", json.dumps(obj))

    def reap_generic(self):
        """Production-like: waitpid(-1, WNOHANG) loop, no __WALL.
        Records every reap + classification (the misclassification probe)."""
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            except OSError as e:
                self.ev({"event": "REAP_GENERIC_ERR", "errno": e.errno})
                return
            if pid <= 0:
                return
            if os.WIFEXITED(status):
                code = os.WEXITSTATUS(status)
            elif os.WIFSIGNALED(status):
                code = 128 + os.WTERMSIG(status)
            else:
                code = -1
            cls = "unknown"
            if pid == self.criu_pid:
                cls = "criu"
            elif pid == self.guardian_pid:
                cls = "guardian"
            elif self.restored_root and pid == self.restored_root:
                cls = "restored-root"
            self.reaped[pid] = {"wall": wall(), "status": status, "code": code,
                                "by": "generic-WNOHANG", "class": cls}
            self.ev({"event": "REAPED_GENERIC", "reaped_pid": pid,
                     "status": status, "code": code, "class": cls})
            if pid == self.criu_pid:
                self.criu_reaped["generic"] = self.reaped[pid]

    def reap_criu_wall(self, timeout=10.0):
        """Dedicated __WALL reap for the CLONE_PARENT CRIU child."""
        if self.criu_pid in self.reaped and self.reaped[self.criu_pid].get("class") == "criu":
            return self.reaped[self.criu_pid]
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            # first let generic have its (documented) chance in this path?
            # No: this dedicated path is called after guardian notice; we
            # still run generic once to see if it races, then __WALL.
            self.reap_generic()
            if self.criu_pid in self.reaped:
                return self.reaped[self.criu_pid]
            try:
                pid, status = os.waitpid(self.criu_pid, os.WNOHANG | 0x40000000)  # __WALL
            except ChildProcessError as e:
                self.ev({"event": "REAP_WALL_ECHILD", "errno": e.errno})
                return None
            if pid == self.criu_pid:
                code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else (
                    128 + os.WTERMSIG(status) if os.WIFSIGNALED(status) else -1)
                info = {"wall": wall(), "status": status, "code": code,
                        "by": "waitpid(criu,WNOHANG|__WALL)", "class": "criu"}
                self.reaped[pid] = info
                self.criu_reaped["wall"] = info
                self.ev({"event": "REAPED_WALL", "reaped_pid": pid,
                         "status": status, "code": code})
                return info
            time.sleep(0.01)
        self.ev({"event": "REAP_WALL_TIMEOUT"})
        return None

    def drain_outputs(self):
        for fd, attr in ((self.out_r, "out_buf"), (self.err_r, "err_buf")):
            if fd is None:
                continue
            while True:
                try:
                    data = os.read(fd, 65536)
                except BlockingIOError:
                    break
                except OSError:
                    break
                if not data:
                    break
                setattr(self, attr, getattr(self, attr) + data)

    def counters(self):
        txt = self.out_buf.decode(errors="replace")
        import re
        vals = [int(m) for m in re.findall(r"counter=(\d+)", txt)]
        child = [int(m) for m in re.findall(r"child=(\d+)", txt)]
        return vals, child

    def census_dest(self):
        by, errors, vanished = census_all()
        in_dest = sorted(p for p, i in by.items() if i.get("cgroup") == self.dest_rel)
        return by, in_dest, errors, vanished

    def identify_and_register(self, stage, notify_pid=None):
        by, in_dest, errors, vanished = self.census_dest()
        criu_tree = descendants(by, self.criu_pid) if self.criu_pid in by else []
        root = None
        cands = [p for p in in_dest if by[p]["ppid"] == self.pid and p != self.criu_pid]
        if notify_pid and notify_pid in by and notify_pid != self.criu_pid:
            root = notify_pid
        elif len(cands) == 1:
            root = cands[0]
        tree = descendants(by, root) if root else []
        helpers = [p for p in in_dest if p != self.criu_pid and p not in tree]
        # helpers may also sit outside dest cgroup (escape variant):
        criu_desc_outside = [p for p in criu_tree if p != self.criu_pid]
        reg = {
            "stage": stage,
            "notify_pid": notify_pid,
            "in_dest": in_dest,
            "criu_pid": self.criu_pid,
            "criu_in_dest": self.criu_pid in in_dest if self.criu_pid else None,
            "criu_ppid": by[self.criu_pid]["ppid"] if self.criu_pid in by else None,
            "root_candidates_ppid_agent": cands,
            "restored_root": root,
            "root_ppid": by[root]["ppid"] if root in by else None,
            "root_cgroup": by[root].get("cgroup") if root in by else None,
            "tree": sorted(tree),
            "tree_detail": {str(p): {"ppid": by[p]["ppid"], "starttime": by[p]["starttime"],
                                     "state": by[p]["state"], "cgroup": by[p].get("cgroup"),
                                     "cmdline": by[p].get("cmdline", "")[:120],
                                     "fdlinks": _fdlinks(p)} for p in sorted(tree)},
            "helpers_in_dest": sorted(helpers),
            "criu_descendants": sorted(criu_desc_outside),
            "criu_desc_detail": {str(p): {"ppid": by[p]["ppid"], "starttime": by[p]["starttime"],
                                          "cgroup": by[p].get("cgroup")} for p in sorted(criu_desc_outside)},
            "census_errors": errors,
            "census_vanished": vanished,
        }
        if root:
            self.restored_root = root
            self.registration = reg
        self.ev({"event": "CENSUS_REGISTER", "registration": reg})
        return reg

    def state_file_value(self):
        p = self.cfg.get("state_file", "")
        if not p:
            return None
        try:
            with open(p) as f:
                return f.read().strip()
        except Exception as e:
            return f"ERR:{e}"

    def ctrl_send(self, obj, fds=()):
        send_msg(self.ctrl, obj, fds=fds)

    def ctrl_drain(self):
        while True:
            try:
                obj, fds = recv_msg(self.ctrl, timeout=0)
            except (socket.timeout, BlockingIOError):
                return
            except OSError as e:
                self.ev({"event": "CTRL_DRAIN_ERR", "err": str(e)})
                return
            if obj is None:
                self.ev({"event": "GUARDIAN_CTRL_EOF"})
                self.guardian_events.append({"event": "EOF"})
                return
            self.guardian_events.append(obj)
            self.ev({"event": "GUARDIAN_EVENT", "g": obj})

    def guardian_wait_event(self, names, timeout=30.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for g in self.guardian_events:
                if g.get("event") in names:
                    return g
            self.ctrl_drain()
            self.reap_generic()
            self.drain_outputs()
            time.sleep(0.01)
        return None

    # ---------------- scenario helpers

    def self_kill(self, why):
        self.ev({"event": "AGENT_SELF_KILL", "why": why, "scenario": self.scenario})
        sys.stdout.flush()
        os.kill(self.pid, signal.SIGKILL)
        time.sleep(5)  # unreachable unless SIGKILL fails
        os._exit(137)

    def verify_start(self, pid, start):
        try:
            return parse_stat(pid)["starttime"] == start
        except Exception:
            return False

    def freeze_sample_hold(self, stage):
        """Freeze dest cgroup, census+register, drain baseline, hold,
        sample again. Returns registration dict. Assumes agent outside
        the dest cgroup (guardian too)."""
        sc = self.scenario
        self.drain_outputs()
        base_counters = self.counters()
        base_len = len(self.out_buf)
        state1 = self.state_file_value()
        ok = freeze_cgroup(self.dest, True, timeout=5.0, where="agent")
        self.frozen = ok
        reg = self.identify_and_register(stage)
        t_freeze = wall()
        state_f = self.state_file_value()
        self.drain_outputs()
        base_len2 = len(self.out_buf)
        counters_f = self.counters()
        hold = float(self.cfg.get("freeze_hold", 2.5))
        self.ev({"event": "FREEZE_HOLD_START", "stage": stage, "freeze_ok": ok,
                 "state_at_freeze": state_f, "hold_s": hold})
        time.sleep(hold)
        self.drain_outputs()
        state_a = self.state_file_value()
        reg2 = self.identify_and_register(stage + "-after-hold")
        proof = {
            "stage": stage,
            "freeze_ok": ok,
            "t_freeze": t_freeze,
            "hold_s": hold,
            "state_before_freeze": state1,
            "state_at_freeze": state_f,
            "state_after_hold": state_a,
            "state_unchanged": state_f == state_a,
            "output_bytes_during_hold": len(self.out_buf) - base_len2,
            "counters_at_freeze": counters_f,
            "counters_after_hold": self.counters(),
            "tree_unchanged": (reg.get("tree") == reg2.get("tree") and
                               reg.get("restored_root") == reg2.get("restored_root")),
        }
        self.ev({"event": "FREEZE_PROOF", "proof": proof})
        self.cfg["_proof_" + stage] = proof
        self.cfg["_reg_" + stage] = reg
        return reg

    def thaw(self):
        if self.frozen:
            freeze_cgroup(self.dest, False, timeout=5.0, where="agent")
            self.frozen = False

    def kill_tree_via_guardian(self, reason):
        self.ctrl_send({"event": "KILL_TREE", "reason": reason})
        g = self.guardian_wait_event({"TREE_KILL_RESULT"}, timeout=30)
        return g

    def agent_kill_cgroup(self):
        """Agent-side cgroup kill (guardian-dead / negative-freeze paths)."""
        t0 = wall()
        frozen = self.frozen
        try:
            with open(os.path.join(self.dest, "cgroup.kill"), "w") as f:
                f.write("1")
            res = 0
        except Exception as e:
            res = str(e)
        self.ev({"event": "AGENT_CGROUP_KILL", "res": res, "was_frozen": frozen,
                 "elapsed_ms": (wall() - t0) * 1000})
        # CRIU-CRIU exit may be a zombie until agent/wait reaps it; reap
        # concurrently so populated can reach 0.
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            self.reap_generic()
            if self.criu_pid not in [i["pid"] for i in census_all()[0].values()]:
                break
            evs = cgroup_events(self.dest)
            if evs.get("populated") == "0":
                break
            time.sleep(0.01)
        self.frozen = False

    # ---------------- RPC notify policy

    def decide_notify(self, script, npid):
        """Returns notify_success bool. May freeze/census/self-kill.
        The response itself is sent by the RPC loop after this returns;
        after_notify() runs once it is sent."""
        sc = self.scenario
        self.ev({"event": "NOTIFY", "script": script, "notify_pid": npid})
        if script in ("pre-restore", "post-setup-namespaces"):
            return True
        if script == "setup-namespaces":
            if sc == "criu-kill-midrestore":
                self.ev({"event": "INJECT_KILL_CRIU_VIA_GUARDIAN_PIDFD"})
                self.ctrl_send({"event": "KILL_CRIU"})
                self.guardian_wait_event({"KILL_CRIU_ACK"}, timeout=10)
            return True
        if script == "post-restore":
            if sc == "postrestore-negative":
                self.freeze_sample_hold("post-restore")
                self.ev({"event": "POSTRESTORE_NEGATIVE_DECISION"})
                return False
            if sc == "happy-two-stage":
                self.freeze_sample_hold("post-restore")
                return True
            # record census at post-restore for happy paths too (no freeze)
            self.identify_and_register("post-restore-nofreeze", notify_pid=npid)
            return True
        if script == "pre-resume":
            if sc == "agent-die-preresume-before-freeze":
                self.drain_outputs()
                st = self.state_file_value()
                self.cfg["_state_at_notify"] = st
                self.ev({"event": "PRERESUME_RECEIVED_BEFORE_FREEZE",
                         "state_at_notify": st, "counters": self.counters()})
                self.self_kill("at pre-resume receipt, before freeze")
            if sc == "negative-nofreeze":
                self.drain_outputs()
                self.cfg["_state_at_notify"] = self.state_file_value()
                self.cfg["_counters_at_notify"] = self.counters()
                self.ev({"event": "PRERESUME_NEGATIVE_NO_FREEZE"})
                return False
            # all remaining scenarios freeze at pre-resume
            self.freeze_sample_hold("pre-resume")
            if sc == "agent-die-preresume-after-freeze":
                self.self_kill("after freeze+census at pre-resume, before response")
            if sc == "guardian-die-preresume":
                self.ev({"event": "INJECT_KILL_GUARDIAN", "guardian_pid": self.guardian_pid})
                os.kill(self.guardian_pid, signal.SIGKILL)
                time.sleep(0.5)
                self.ctrl_drain()
                self.reap_generic()
                self.ev({"event": "GUARDIAN_DEATH_CHECKED",
                         "guardian_reaped": self.guardian_pid in self.reaped,
                         "reaped_info": self.reaped.get(self.guardian_pid)})
                return False
            if sc == "negative-freeze-kill":
                return False
            return True
        if script == "post-resume":
            return True
        return True

    def after_notify(self, script, success):
        sc = self.scenario
        if script == "post-restore" and sc in ("postrestore-negative", "happy-two-stage"):
            if self.frozen:
                self.thaw()
            return
        if script != "pre-resume":
            return
        if sc == "agent-die-after-positive-before-thaw":
            # positive response already sent by the loop; cgroup still frozen
            self.self_kill("after positive response sent, before thaw")
        if sc == "negative-nofreeze":
            return  # deliberately no freeze/kill: observe CRIU fail-open
        if sc == "negative-freeze-kill":
            # keep frozen, kill everything in the cgroup (CRIU included)
            self.agent_kill_cgroup()
            return
        if sc == "guardian-die-preresume":
            # guardian dead; agent kills the frozen cgroup itself
            self.agent_kill_cgroup()
            return
        # positive paths
        self.thaw()
        if sc == "agent-die-after-thaw":
            self.self_kill("immediately after thaw, before DISARM")

    # ---------------- main flow

    def run(self):
        cfg = self.cfg
        sc = self.scenario
        os.makedirs(os.path.dirname(self.dest), exist_ok=True)
        # Never reuse a dest cgroup object: on this kernel a cgroup that
        # has been through freeze+cgroup.kill cycles SIGKILLs a child
        # cloned into it instantly (observed, even after thaw; fresh
        # rmdir+mkdir of the same path works). Remove and recreate.
        if os.path.isdir(self.dest):
            try:
                os.rmdir(self.dest)
                self.ev({"event": "DEST_CGROUP_RECREATED_RMDIR_OK"})
            except OSError as e:
                self.ev({"event": "DEST_CGROUP_RMDIR_FAIL", "errno": e.errno, "err": str(e)})
        os.makedirs(self.dest, exist_ok=True)
        try:
            with open(os.path.join(self.dest, "cgroup.freeze"), "w") as _f:
                _f.write("0")
        except Exception:
            pass
        self.ev({"event": "AGENT_START", "scenario": sc, "dest": self.dest,
                 "dest_rel": self.dest_rel, "images": cfg["images"],
                 "root": cfg["root"], "state_file_start": self.state_file_value(),
                 "cgroup_self": read_cgroup_rel(self.pid)})
        # guardian fork
        ctrl_a, ctrl_g = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        gpid = os.fork()
        if gpid == 0:
            try:
                ctrl_a.close()
                guardian_main(ctrl_g, {
                    "dest_cgroup": self.dest, "dest_rel": self.dest_rel,
                    "guardian_result": cfg["guardian_result"],
                    "launcher": cfg["launcher"], "criu": cfg["criu"],
                    "fast_stop": cfg.get("fast_stop", "/opt/m217/bin/fast_stop"),
                })
            except BaseException as e:
                try:
                    log("guardian", f"FATAL {e!r}")
                finally:
                    os._exit(99)
            os._exit(0)
        ctrl_g.close()
        self.ctrl = ctrl_a
        self.guardian_pid = gpid
        self.ev({"event": "GUARDIAN_FORKED", "guardian_pid": gpid})
        # wait HELLO
        g = self.guardian_wait_event({"HELLO_GUARDIAN"}, timeout=10)
        if g is None:
            self.ev({"event": "GUARDIAN_HELLO_TIMEOUT"})
            return 3
        # fresh output pipes
        self.out_r, out_w = os.pipe()
        self.err_r, err_w = os.pipe()
        os.set_blocking(self.out_r, False)
        os.set_blocking(self.err_r, False)
        spawn_req = {"event": "SPAWN", "launcher_mode": cfg.get("launcher_mode", "criu"),
                     "heartbeat_file": cfg.get("heartbeat_file", ""),
                     "stdio_log": cfg["stdio_log"]}
        self.ctrl_send(spawn_req, fds=[out_w, err_w])
        os.close(out_w)
        os.close(err_w)
        self.ev({"event": "SPAWN_SENT_FDS_CLOSED_AGENT_SIDE",
                 "out_w_was": out_w, "err_w_was": err_w})
        # RPC_FD with attached client fd (guardian sends before clone)
        rpc_fd = None
        t0 = time.monotonic()
        while rpc_fd is None and time.monotonic() - t0 < 15:
            try:
                obj, fds = recv_msg(self.ctrl, timeout=1)
            except (socket.timeout, BlockingIOError):
                self.reap_generic(); continue
            if obj is None:
                self.ev({"event": "CTRL_EOF_WAITING_RPC_FD"})
                return 3
            self.guardian_events.append(obj)
            if obj.get("event") == "RPC_FD" and fds:
                rpc_fd = fds[0]
                try:
                    _st = os.fstat(rpc_fd)
                    _mode = oct(_st.st_mode)
                    _link = os.readlink(f"/proc/self/fd/{rpc_fd}")
                except Exception as _e:
                    _mode, _link = f"err:{_e}", "?"
                self.ev({"event": "RPC_FD_RECEIVED_BEFORE_CLONE", "fd": rpc_fd,
                         "fds_all": fds, "fd_mode": _mode, "fd_link": _link,
                         "out_r": self.out_r, "err_r": self.err_r})
            elif fds:
                for fd in fds:
                    try: os.close(fd)
                    except OSError: pass
        if rpc_fd is None:
            self.ev({"event": "RPC_FD_TIMEOUT"})
            return 3
        self.rpc = socket.fromfd(rpc_fd, socket.AF_UNIX, socket.SOCK_SEQPACKET)
        os.close(rpc_fd)
        self.ctrl_send({"event": "RPC_ACK"})
        self.ev({"event": "RPC_ACK_SENT_AGENT_HOLDS_RPC_CLIENT"})
        started = self.guardian_wait_event({"CRIU_STARTED", "SPAWN_FAIL"}, timeout=20)
        if started is None or started.get("event") != "CRIU_STARTED":
            self.ev({"event": "SPAWN_NOT_STARTED", "started": started})
            return 3
        self.criu_pid = started["criu_pid"]
        self.criu_start = started["criu_starttime"]
        self.ev({"event": "CRIU_STARTED_AGENT_SIDE",
                 "criu_pid": self.criu_pid, "criu_starttime": self.criu_start,
                 "t_pidfd_acquired_guardian": started.get("t_pidfd_acquired"),
                 "criu_ppid_now": (parse_stat(self.criu_pid)["ppid"]
                                   if os.path.exists(f"/proc/{self.criu_pid}") else None),
                 "criu_cgroup_now": (read_cgroup_rel(self.criu_pid)
                                     if os.path.exists(f"/proc/{self.criu_pid}") else None)})
        final = self.rpc_loop()
        return self.finish(final)

    def rpc_loop(self):
        sys.path.insert(0, self.cfg["pylib"])
        import rpc_pb2
        req = rpc_pb2.criu_req()
        req.type = getattr(rpc_pb2, "RESTORE", 2)  # CRIU_REQ_TYPE__RESTORE
        o = req.opts
        o.images_dir_fd = -1  # required proto2 field; string path used below
        o.images_dir = self.cfg["images"]
        o.log_level = 4
        o.log_file = "restore.log"
        o.notify_scripts = True
        o.rst_sibling = True
        o.manage_cgroups_mode = getattr(rpc_pb2, "IGNORE", 0)  # CRIU_CG_MODE__IGNORE
        o.root = self.cfg["root"]
        o.file_locks = True
        exts = []
        for key, path in (("hostname", self.cfg["ext_hostname"]),
                          ("hosts", self.cfg["ext_hosts"]),
                          ("resolvconf", self.cfg["ext_resolvconf"])):
            if path:
                exts.append(f"mnt[{key}]:{path}")
        for e in exts:
            o.external.append(e)
        for fdno, ino in ((11, self.cfg.get("orig_fd1", "")),
                          (12, self.cfg.get("orig_fd2", ""))):
            if ino:
                ih = o.inherit_fd.add()
                ih.key = f"pipe:[{ino}]"
                ih.fd = fdno
        blob = req.SerializeToString()
        self.ev({"event": "RPC_RESTORE_REQUEST", "bytes_len": len(blob),
                 "bytes_hex_prefix": blob[:48].hex(),
                 "images_dir": o.images_dir, "root": o.root,
                 "rst_sibling": True, "manage_cgroups_mode": "IGNORE(0)",
                 "notify_scripts": True, "file_locks": True,
                 "external": exts,
                 "inherit_fd": [(i.fd, i.key) for i in o.inherit_fd]})
        self.rpc.sendall(blob)
        self.rpc.settimeout(0.05)
        self.rpc.setblocking(True)
        self.rpc.settimeout(0.05)
        deadline = time.monotonic() + float(self.cfg.get("rpc_timeout", 120))
        final = None
        killed_locally = False
        while time.monotonic() < deadline:
            self.reap_generic()
            self.ctrl_drain()
            self.drain_outputs()
            # guardian death (non-injected) detection: ctrl EOF handled in
            # scenarios; generic reap classifies guardian exit.
            try:
                data, anc, _fl, _a = self.rpc.recvmsg(65536, socket.CMSG_SPACE(64))
            except (socket.timeout, BlockingIOError):
                continue
            except OSError as e:
                self.ev({"event": "RPC_RECV_ERR", "err": str(e), "errno": getattr(e, "errno", None)})
                break
            for level, typ, adata in anc:
                if typ == socket.SCM_RIGHTS:
                    n = len(adata) // 4
                    for fd in struct.unpack("i" * n, adata[:n * 4]):
                        try: os.close(fd)
                        except OSError: pass
            if not data:
                self.ev({"event": "RPC_EOF", "killed_locally": killed_locally,
                         "criu_reaped_so_far": dict(self.criu_reaped)})
                break
            resp = rpc_pb2.criu_resp()
            resp.ParseFromString(data)
            rtype = resp.type
            self.ev({"event": "RPC_RESP", "type": int(rtype),
                     "type_name": {0:"EMPTY",1:"DUMP",2:"RESTORE",3:"CHECK",4:"PRE_DUMP",5:"PAGE_SERVER",6:"NOTIFY"}.get(int(rtype), str(rtype)),
                     "success": bool(resp.success),
                     "cr_errno": int(resp.cr_errno) if resp.HasField("cr_errno") else None,
                     "cr_errmsg": resp.cr_errmsg if resp.HasField("cr_errmsg") else None})
            if int(rtype) == 6:  # NOTIFY
                script = resp.notify.script if resp.HasField("notify") else ""
                npid = resp.notify.pid if (resp.HasField("notify") and resp.notify.HasField("pid")) else None
                success = self.decide_notify(script, npid)
                nreq = rpc_pb2.criu_req()
                nreq.type = getattr(rpc_pb2, "NOTIFY", 6)  # CRIU_REQ_TYPE__NOTIFY
                nreq.notify_success = bool(success)
                try:
                    self.rpc.sendall(nreq.SerializeToString())
                    self.ev({"event": "NOTIFY_RESP_SENT", "script": script, "success": bool(success)})
                except OSError as e:
                    self.ev({"event": "NOTIFY_RESP_SEND_FAIL", "script": script,
                             "success": bool(success), "errno": getattr(e, "errno", None),
                             "err": str(e)})
                    break
                self.after_notify(script, bool(success))
                if self.scenario in ("negative-freeze-kill", "guardian-die-preresume") and script == "pre-resume":
                    killed_locally = True
                continue
            if int(rtype) == 2:  # RESTORE final
                final = {
                    "success": bool(resp.success),
                    "pid": int(resp.restore.pid) if resp.HasField("restore") else None,
                    "cr_errno": int(resp.cr_errno) if resp.HasField("cr_errno") else None,
                    "cr_errmsg": resp.cr_errmsg if resp.HasField("cr_errmsg") else None,
                }
                self.ev({"event": "RPC_FINAL", "final": final})
                break
            self.ev({"event": "RPC_UNEXPECTED_TYPE", "type": int(rtype)})
        if final is None:
            self.ev({"event": "RPC_NO_FINAL_RESP", "killed_locally": killed_locally})
        # keep the flag reachable for finish()
        self.cfg["_rpc_killed_locally"] = killed_locally
        self.cfg["_rpc_final"] = final
        return final

    def finish(self, final):
        sc = self.scenario
        verdict = "FAIL"
        detail = {}
        empty = None
        try:
            if sc == "negative-nofreeze":
                # observe fail-open: final success + workload advances
                self.drain_outputs()
                time.sleep(2.0)
                self.drain_outputs()
                vals, child = self.counters()
                base = self.cfg.get("_counters_at_notify", ([], []))
                advanced = (len(vals) > len(base[0]) and vals[-1] > (base[0][-1] if base[0] else -1))
                # kill tree via guardian for cleanup before verdict
                self.kill_tree_via_guardian("cleanup-after-negative-nofreeze")
                self.reap_criu_wall(timeout=5)
                empty = proof_empty(self.dest, self.dest_rel, "agent")
                detail = {"final": final, "advanced_after_negative": advanced,
                          "counters_at_notify": base, "counters_final": (vals, child),
                          "empty": empty}
                verdict = "EXPECTED_FAILOPEN_OBSERVED" if (advanced and final and final.get("success")) else "NEGATIVE_UNEXPECTED"
            elif sc in ("negative-freeze-kill", "guardian-die-preresume"):
                # tree already killed frozen; reap CRIU (agent child)
                self.reap_generic()
                self.drain_outputs()
                if self.criu_pid not in self.reaped:
                    self.reap_criu_wall(timeout=8)
                empty = proof_empty(self.dest, self.dest_rel, "agent")
                proof = self.cfg.get("_proof_pre-resume", {})
                detail = {"final": final, "freeze_proof": proof, "empty": empty,
                          "criu_reaped": self.criu_reaped,
                          "state_after": self.state_file_value()}
                ok = (bool(empty and empty["empty"]) and proof.get("state_unchanged")
                      and proof.get("output_bytes_during_hold") == 0)
                verdict = "PASS" if ok else "FAIL"
            elif sc == "postrestore-negative":
                if final and final.get("success") is False:
                    # CRIU aborted and killed tasks itself; verify emptiness
                    self.reap_criu_wall(timeout=10)
                    empty = proof_empty(self.dest, self.dest_rel, "agent")
                    proof = self.cfg.get("_proof_post-restore", {})
                    detail = {"final": final, "freeze_proof": proof, "empty": empty,
                              "criu_reaped": self.criu_reaped,
                              "state_after": self.state_file_value()}
                    ok = bool(empty and empty["empty"]) and proof.get("state_unchanged")
                    verdict = "PASS" if ok else "FAIL"
                else:
                    detail = {"final": final}
                    verdict = "FAIL_FINAL_NOT_ABORTED"
                    self.kill_tree_via_guardian("cleanup-postrestore-negative-unexpected")
            elif sc == "criu-kill-midrestore":
                self.reap_generic()
                self.reap_criu_wall(timeout=8)
                self.kill_tree_via_guardian("cleanup-after-criu-kill")
                empty = proof_empty(self.dest, self.dest_rel, "agent")
                detail = {"final": final, "empty": empty, "criu_reaped": self.criu_reaped,
                          "state_after": self.state_file_value()}
                verdict = "PASS" if (empty and empty["empty"] and self.criu_pid in self.reaped) else "FAIL"
            else:
                # happy family: happy, happy-two-stage, helper-*, (others positive)
                ok_final = bool(final and final.get("success"))
                # CRIU exit confirmation: guardian event and/or reap
                gev = self.guardian_wait_event({"CRIU_EXITED"}, timeout=15)
                reap_info = self.reap_criu_wall(timeout=15)
                # observe workload advancing
                self.drain_outputs()
                time.sleep(float(self.cfg.get("observe_seconds", 3.0)))
                self.drain_outputs()
                counters_after = self.counters()
                reg = self.cfg.get("_reg_pre-resume") or self.registration or {}
                proof = self.cfg.get("_proof_pre-resume", {})
                root = self.restored_root
                root_alive = False
                root_ppid = None
                if root:
                    try:
                        st = parse_stat(root)
                        root_alive = True
                        root_ppid = st["ppid"]
                    except Exception:
                        root_alive = False
                helper_detail = {}
                if "helper" in sc and reg:
                    helper_detail = self.cleanup_helper(reg)
                    # workload must still advance after helper kill
                    self.drain_outputs()
                    time.sleep(1.0)
                    self.drain_outputs()
                # terminate adopted tree: pidfd SIGKILL root (starttime-verified)
                term_detail = {}
                if root and root_alive:
                    exp_start = None
                    td = reg.get("tree_detail", {}).get(str(root), {})
                    exp_start = td.get("starttime")
                    verify = self.verify_start(root, exp_start) if exp_start else False
                    term_detail["root_starttime_verified"] = verify
                    if verify:
                        try:
                            pfd = pidfd_open(root)
                            rr = pidfd_send_signal(pfd, signal.SIGKILL)
                            term_detail["root_pidfd_sigkill_res"] = rr
                            os.close(pfd)
                        except Exception as e:
                            term_detail["root_pidfd_sigkill_err"] = str(e)
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline and root not in self.reaped:
                        self.reap_generic()
                        time.sleep(0.01)
                    term_detail["root_reaped"] = self.reaped.get(root)
                # guardian kills any remainder (descendants) in cgroup
                self.kill_tree_via_guardian("cleanup-adopted-tree")
                self.reap_generic()
                empty = proof_empty(self.dest, self.dest_rel, "agent")
                # DISARM gate: only now (CRIU exited+reaped, tree cleanup done)
                disarm = None
                if self.guardian_pid not in self.reaped:
                    self.ctrl_send({"event": "DISARM"})
                    disarm = self.guardian_wait_event({"DISARMED", "DISARM_REFUSED"}, timeout=10)
                    if disarm and disarm.get("event") == "DISARMED":
                        self.ctrl_send({"event": "EXIT"})
                        deadline = time.monotonic() + 5
                        while time.monotonic() < deadline and self.guardian_pid not in self.reaped:
                            self.reap_generic(); time.sleep(0.01)
                detail = {"final": final, "gev_criu_exited": gev, "criu_reap": reap_info,
                          "out_buf_len": len(self.out_buf), "err_buf_len": len(self.err_buf),
                          "err_buf_head": self.err_buf[:300].decode(errors="replace"),
                          "out_buf_head": self.out_buf[:300].decode(errors="replace"),
                          "freeze_proof": proof, "registration_root": root,
                          "root_alive_after_final": root_alive, "root_ppid": root_ppid,
                          "counters_after": counters_after, "helper": helper_detail,
                          "terminate": term_detail, "empty": empty, "disarm": disarm,
                          "registration": reg}
                counters_ok = bool(counters_after[0]) and len(counters_after[0]) >= 2
                ok = (ok_final and root_alive and root_ppid == self.pid
                      and proof.get("state_unchanged") and proof.get("output_bytes_during_hold") == 0
                      and counters_ok and bool(empty and empty["empty"])
                      and self.criu_pid in self.reaped
                      and bool(term_detail.get("root_reaped")))
                if "helper" in sc:
                    ok = ok and bool(helper_detail.get("killed_and_gone"))
                verdict = "PASS" if ok else "FAIL"
        except Exception as e:
            import traceback
            detail["exception"] = traceback.format_exc()
            verdict = "FAIL_EXCEPTION"
        self.ev({"event": "M217_RESULT", "scenario": sc, "verdict": verdict,
                 "detail_keys": sorted(detail.keys())})
        write_result(self.cfg["agent_result"], {"event": "VERDICT", "scenario": sc,
                                                "verdict": verdict, "detail": detail})
        # best-effort exit guardian if still linked (agent alive paths)
        try:
            if self.guardian_pid and self.guardian_pid not in self.reaped:
                self.ctrl_send({"event": "EXIT"})
        except Exception:
            pass
        return 0 if verdict in ("PASS", "EXPECTED_FAILOPEN_OBSERVED") else 3

    def cleanup_helper(self, reg):
        """Kill the launcher helper (CRIU descendant at census) via its
        pidfd, prove gone, workload unaffected. Returns detail dict."""
        out = {"killed_and_gone": False}
        cands = reg.get("criu_desc_detail", {})
        if not cands:
            out["err"] = "no criu-descendant helper in registration"
            return out
        # helper = descendant that is not part of restored tree; usually one.
        pid_s, info = next(iter(cands.items()))
        pid = int(pid_s)
        start = info.get("starttime")
        out["helper_pid"] = pid
        out["helper_starttime"] = start
        try:
            st = parse_stat(pid)
            out["helper_alive_at_cleanup"] = True
            out["helper_ppid_now"] = st["ppid"]
            out["helper_cgroup_now"] = read_cgroup_rel(pid)
            out["helper_starttime_verified"] = (st["starttime"] == start)
        except Exception as e:
            out["helper_alive_at_cleanup"] = False
            out["err"] = f"helper already gone: {e}"
            out["killed_and_gone"] = True
            return out
        if out.get("helper_starttime_verified"):
            try:
                pfd = pidfd_open(pid)
                rr = pidfd_send_signal(pfd, signal.SIGKILL)
                out["pidfd_sigkill_res"] = rr
                os.close(pfd)
            except Exception as e:
                out["pidfd_sigkill_err"] = str(e)
        deadline = time.monotonic() + 5
        gone = False
        while time.monotonic() < deadline:
            try:
                st = parse_stat(pid)
                if st["starttime"] != start:
                    gone = True; break
            except FileNotFoundError:
                gone = True; break
            except Exception:
                break
            time.sleep(0.01)
        out["killed_and_gone"] = gone
        self.ev({"event": "HELPER_CLEANUP", "helper": out})
        return out

# ---------------------------------------------------------------- modes

def supervisor_main(cfg):
    log("supervisor", f"fork agent scenario={cfg['scenario']} dest={cfg['dest_cgroup']}")
    pid = os.fork()
    if pid == 0:
        a = Agent(cfg)
        rc = 3
        try:
            rc = a.run() or 0
        except BaseException as e:
            log("agent", f"fatal {e!r}")
            rc = 3
        os._exit(rc if isinstance(rc, int) else 0)
    # wait/reap agent like a daemon-like MainPID parent
    _, status = os.waitpid(pid, 0)
    log("supervisor", f"agent reaped pid={pid} status={status} wall={wall():.3f}")
    # find guardian pid from agent result (first GUARDIAN_FORKED)
    gpid = None
    try:
        with open(cfg["agent_result"]) as f:
            for ln in f:
                o = json.loads(ln)
                if o.get("event") == "GUARDIAN_FORKED":
                    gpid = o.get("guardian_pid"); break
    except Exception:
        pass
    log("supervisor", f"guardian_pid={gpid}")
    if gpid:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and os.path.exists(f"/proc/{gpid}"):
            time.sleep(0.05)
        log("supervisor", f"guardian gone={not os.path.exists(f'/proc/{gpid}')} after_ms_total")
    # read guardian result tail
    try:
        with open(cfg["guardian_result"]) as f:
            lines = f.readlines()
        for ln in lines[-5:]:
            log("supervisor", "guardian-result: " + ln.strip()[:400])
    except Exception as e:
        log("supervisor", f"no guardian result {e}")
    return 0

def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["agent", "supervisor"])
    p.add_argument("--scenario", required=True, help="behavior key (policy)")
    p.add_argument("--label", default="", help="result-file label (default: scenario)")
    p.add_argument("--images", required=True)
    p.add_argument("--root", required=True)
    p.add_argument("--dest-cgroup", required=True, help="absolute path under /sys/fs/cgroup")
    p.add_argument("--ext-hostname", default="")
    p.add_argument("--ext-hosts", default="")
    p.add_argument("--ext-resolvconf", default="")
    p.add_argument("--orig-fd1", default="")
    p.add_argument("--orig-fd2", default="")
    p.add_argument("--state-file", default="")
    p.add_argument("--launcher", default="/opt/m217/bin/m217_launcher")
    p.add_argument("--fast-stop", default="/opt/m217/bin/fast_stop")
    p.add_argument("--criu", default="/usr/local/sbin/criu")
    p.add_argument("--pylib", default="/opt/m217/pylib")
    p.add_argument("--result-dir", required=True)
    p.add_argument("--launcher-mode", default="criu")
    p.add_argument("--heartbeat-file", default="")
    p.add_argument("--freeze-hold", type=float, default=2.5)
    p.add_argument("--observe-seconds", type=float, default=3.0)
    p.add_argument("--rpc-timeout", type=float, default=120)
    a = p.parse_args()
    os.makedirs(a.result_dir, exist_ok=True)
    dest = a.dest_cgroup.rstrip("/")
    rel = dest[len("/sys/fs/cgroup"):] if dest.startswith("/sys/fs/cgroup") else dest
    label = a.label or a.scenario
    cfg = {
        "scenario": a.scenario, "label": label, "images": a.images, "root": a.root,
        "dest_cgroup": dest, "dest_rel": rel,
        "ext_hostname": a.ext_hostname, "ext_hosts": a.ext_hosts,
        "ext_resolvconf": a.ext_resolvconf,
        "orig_fd1": a.orig_fd1, "orig_fd2": a.orig_fd2,
        "state_file": a.state_file, "launcher": a.launcher, "criu": a.criu,
        "fast_stop": a.fast_stop,
        "pylib": a.pylib,
        "agent_result": os.path.join(a.result_dir, label + ".agent.jsonl"),
        "guardian_result": os.path.join(a.result_dir, label + ".guardian.jsonl"),
        "stdio_log": os.path.join(a.result_dir, label + ".criu-stdio.log"),
        "launcher_mode": a.launcher_mode, "heartbeat_file": a.heartbeat_file,
        "freeze_hold": a.freeze_hold, "observe_seconds": a.observe_seconds,
        "rpc_timeout": a.rpc_timeout,
    }
    if a.mode == "supervisor":
        return supervisor_main(cfg)
    agent = Agent(cfg)
    try:
        return agent.run() or 0
    except BaseException as e:
        import traceback
        log("agent", f"FATAL {traceback.format_exc()}")
        return 3

if __name__ == "__main__":
    sys.exit(main())

