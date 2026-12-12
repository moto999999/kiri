/* M2.17 fast-stop sidecar (lab only).
 *
 * Polls the agent<->guardian control socket (dup, never reads it) and a
 * guardian channel socket. The guardian sends the channel the CRIU pidfd
 * (SCM_RIGHTS) + destination cgroup path right after clone3 acquires it.
 * If the control socket HANGs up (agent death) before a DISARM byte
 * arrives on the channel, the sidecar immediately:
 *   pidfd_send_signal(SIGSTOP)  -- stop CRIU master before it can resume tasks
 *   write cgroup.freeze=1
 *   pidfd_send_signal(SIGKILL)
 *   write cgroup.kill=1
 * then exits. This measures whether a native-speed guardian wins the
 * race against CRIU 4.3.1's EOF-proceeds-to-resume path at pre-resume
 * (the Python guardian loses by exactly one workload tick).
 *
 * Usage: fast_stop <ctrl-fd> <channel-fd> <result-fd>
 * Channel protocol (SEQPACKET):
 *   guardian -> sidecar: "PIDFD <dest-cgroup-path>" + pidfd attached
 *   guardian -> sidecar: "DISARM" (no fd)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif

static int pidfd_send(int fd, int sig) {
  int r = (int)syscall(SYS_pidfd_send_signal, fd, sig, NULL, 0);
  return r < 0 ? -errno : 0;
}

static void result_line(int fd, const char *s) {
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  char buf[1024];
  int n = snprintf(buf, sizeof(buf), "%ld.%09ld FASTSTOP %s\n",
                   (long)ts.tv_sec, ts.tv_nsec, s);
  ssize_t r = write(fd, buf, (size_t)n);
  (void)r;
}

static void write_file(const char *path, const char *val) {
  int f = open(path, O_WRONLY);
  if (f >= 0) { ssize_t r = write(f, val, strlen(val)); (void)r; close(f); }
}

int main(int argc, char **argv) {
  if (argc != 4) return 2;
  int ctrl = atoi(argv[1]);
  int chan = atoi(argv[2]);
  int resfd = atoi(argv[3]);
  int pidfd = -1;
  char dest[512] = "";
  result_line(resfd, "ARMED_WAITING_PIDFD");
  for (;;) {
    struct pollfd fds[2] = {
      { .fd = chan, .events = POLLIN },
      { .fd = ctrl, .events = POLLIN },
    };
    int pr = poll(fds, 2, -1);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return 1;
    }
    short ce = fds[1].revents;
    if (ce & (POLLHUP | POLLERR)) {
      char line[1024];
      int stop_res = -999, kill_res = -999;
      if (pidfd >= 0) {
        stop_res = pidfd_send(pidfd, 19 /*SIGSTOP*/);
        char frz[600];
        snprintf(frz, sizeof(frz), "%s/cgroup.freeze", dest);
        write_file(frz, "1");
        kill_res = pidfd_send(pidfd, 9 /*SIGKILL*/);
        char kl[600];
        snprintf(kl, sizeof(kl), "%s/cgroup.kill", dest);
        write_file(kl, "1");
      }
      snprintf(line, sizeof(line),
               "ACTED ctrl_revents=0x%x pidfd=%d sigstop_res=%d sigkill_res=%d dest=%s",
               ce, pidfd, stop_res, kill_res, dest);
      result_line(resfd, line);
      return 0;
    }
    if (fds[0].revents & POLLIN) {
      char buf[1024];
      char cbuf[CMSG_SPACE(sizeof(int))];
      struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) - 1 };
      struct msghdr msg = {0};
      msg.msg_iov = &iov;
      msg.msg_iovlen = 1;
      msg.msg_control = cbuf;
      msg.msg_controllen = sizeof(cbuf);
      ssize_t n = recvmsg(chan, &msg, 0);
      if (n <= 0) return 0; /* guardian gone: nothing to protect from */
      buf[n] = 0;
      if (!strncmp(buf, "DISARM", 6)) {
        result_line(resfd, "DISARMED_BY_GUARDIAN");
        return 0;
      }
      if (!strncmp(buf, "PIDFD ", 6)) {
        snprintf(dest, sizeof(dest), "%s", buf + 6);
        char *nl = strchr(dest, '\n');
        if (nl) *nl = 0;
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
          if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
            memcpy(&pidfd, CMSG_DATA(c), sizeof(int));
          }
        }
        char line[1024];
        snprintf(line, sizeof(line), "PIDFD_RECEIVED pidfd=%d dest=%s", pidfd, dest);
        result_line(resfd, line);
      }
    }
    if (fds[0].revents & (POLLHUP | POLLERR)) return 0;
  }
}
