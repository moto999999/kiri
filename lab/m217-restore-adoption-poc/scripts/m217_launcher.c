/* M217 pre-exec launcher (lab only, guest-only binary).
 *
 * Runs in the clone3 child between clone and exec of the real target.
 * Order of operations is the PoC's ownership evidence:
 *   1. make "/" rprivate in this (already private) mount namespace;
 *   2. write a "pre-gate" line is NOT written: the process blocks reading
 *      one gate byte. The guardian writes that byte only after clone3 has
 *      returned and the pidfd is stored, so no target code can run before
 *      the guardian owns the pidfd;
 *   3. write LAUNCHER_STARTED (pid, ppid, cgroup, mnt ns, starttime) to the
 *      log fd;
 *   4. optionally fork a heartbeat helper (criu-helper / criu-helper-escape);
 *   5. redirect stdio and exec the target (criu swrk <fd> or sleep).
 *
 * Inherited fds (all non-CLOEXEC, fixed numbers chosen by the guardian):
 *   11,12  fresh pipe write ends for CRIU inherit_fd (criu modes only)
 *   45     RPC socketpair server end (criu modes); argv carries its number
 *   46     log pipe (line writes to guardian)
 *   47     gate pipe read end (one byte from guardian)
 *   48     stdio log file (becomes CRIU stdout/stderr)
 *   49     /dev/null (becomes CRIU stdin)
 *
 * Usage: m217_launcher <logfd> <gatefd> <mode> <target...> 
 *   mode sleep:  m217_launcher 46 47 sleep <seconds> <exit-code>
 *   mode sleep-fork: ... sleep-fork <grandchild-file> <pid-file>
 *                    (fork a grandchild that writes its pid+ppid, then exit)
 *   mode criu:   m217_launcher 46 47 criu <criu-path> <swrk-fd>
 *   mode criu-helper:         + <heartbeat-file>           (helper stays in cgroup)
 *   mode criu-helper-escape:  + <heartbeat-file>           (helper moves to root cgroup)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static void wlog(int fd, const char *s) {
  ssize_t r = write(fd, s, strlen(s));
  (void)r;
}

static void read_self_info(char *buf, size_t n) {
  char cg[256] = "?";
  int f = open("/proc/self/cgroup", O_RDONLY);
  if (f >= 0) {
    ssize_t r = read(f, cg, sizeof(cg) - 1);
    if (r > 0) cg[r] = 0;
    close(f);
    cg[strcspn(cg, "\n")] = 0;
  }
  char mnt[128] = "?";
  ssize_t r = readlink("/proc/self/ns/mnt", mnt, sizeof(mnt) - 1);
  if (r > 0) mnt[r] = 0;
  char statbuf[1024] = "?";
  f = open("/proc/self/stat", O_RDONLY);
  unsigned long long start = 0;
  if (f >= 0) {
    ssize_t rr = read(f, statbuf, sizeof(statbuf) - 1);
    if (rr > 0) {
      statbuf[rr] = 0;
      char *rp = strrchr(statbuf, ')');
      if (rp) {
        /* fields after comm: state ppid ... starttime is field 22 overall,
         * i.e. index 19 of the post-comm fields. */
        char *save = NULL;
        char *tok = strtok_r(rp + 2, " ", &save);
        int idx = 0;
        while (tok && idx < 19) { tok = strtok_r(NULL, " ", &save); idx++; }
        if (tok) start = strtoull(tok, NULL, 10);
      }
    }
    close(f);
  }
  snprintf(buf, n, "pid=%ld ppid=%ld starttime=%llu cgroup=%s mnt=%s",
           (long)getpid(), (long)getppid(), start, cg, mnt);
}

static void heartbeat_helper(const char *path, int escape) {
  /* runs in the forked helper; never returns */
  int logfd = 46;
  char info[1024];
  read_self_info(info, sizeof(info));
  if (escape) {
    int f = open("/sys/fs/cgroup/cgroup.progs", O_WRONLY);
    if (f < 0) f = open("/sys/fs/cgroup/cgroup.procs", O_WRONLY);
    char msg[64];
    int result = -1;
    if (f >= 0) {
      snprintf(msg, sizeof(msg), "%ld", (long)getpid());
      result = (write(f, msg, strlen(msg)) == (ssize_t)strlen(msg)) ? 0 : -errno;
      close(f);
    }
    char line[1200];
    snprintf(line, sizeof(line), "HELPER_ESCAPE_ATTEMPT result=%d %s\n", result, info);
    wlog(logfd, line);
  } else {
    char line[1200];
    snprintf(line, sizeof(line), "HELPER_SPAWNED %s\n", info);
    wlog(logfd, line);
  }
  for (;;) {
    int f = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (f >= 0) {
      char b[64];
      struct timespec ts;
      clock_gettime(CLOCK_REALTIME, &ts);
      int n = snprintf(b, sizeof(b), "%ld.%09ld\n", (long)ts.tv_sec, ts.tv_nsec);
      ssize_t r = write(f, b, (size_t)n);
      (void)r;
      close(f);
    }
    struct timespec ts = {0, 200 * 1000 * 1000L};
    nanosleep(&ts, NULL);
  }
}

int main(int argc, char **argv) {
  if (argc < 4) { fprintf(stderr, "launcher usage\n"); return 2; }
  int logfd = atoi(argv[1]);
  int gatefd = atoi(argv[2]);
  const char *mode = argv[3];

  /* Private propagation in this mount namespace copy. */
  if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
    char b[256];
    int n = snprintf(b, sizeof(b), "LAUNCHER_RPRIVATE_FAIL errno=%d %s\n", errno, strerror(errno));
    ssize_t r = write(logfd, b, (size_t)n); (void)r;
    return 3;
  }
  { char pre[64]; int pn = snprintf(pre, sizeof(pre), "LAUNCHER_PREGATE pid=%ld\n", (long)getpid()); ssize_t r = write(logfd, pre, (size_t)pn); (void)r; }
  /* Gate: block until the guardian releases us (pidfd already stored). */
  char g;
  ssize_t gr = read(gatefd, &g, 1);
  if (gr != 1) {
    char b[128];
    int n = snprintf(b, sizeof(b), "LAUNCHER_GATE_FAIL gr=%zd errno=%d\n", gr, errno);
    ssize_t r = write(logfd, b, (size_t)n); (void)r;
    return 4;
  }
  char info[1024];
  read_self_info(info, sizeof(info));
  char line[1200];
  snprintf(line, sizeof(line), "LAUNCHER_STARTED mode=%s %s\n", mode, info);
  wlog(logfd, line);
  close(gatefd);

  if (!strcmp(mode, "sleep") || !strcmp(mode, "sleep-fork")) {
    if (!strcmp(mode, "sleep-fork")) {
      /* argv: sleep-fork <pid-file> <seconds> <exit-code> */
      pid_t gc = fork();
      if (gc == 0) {
        char gi[1024];
        read_self_info(gi, sizeof(gi));
        char gl[1200];
        snprintf(gl, sizeof(gl), "GRANDCHILD %s\n", gi);
        wlog(logfd, gl);
        int pf = open(argv[4], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (pf >= 0) {
          char pb[64];
          int n = snprintf(pb, sizeof(pb), "%ld\n", (long)getpid());
          ssize_t r = write(pf, pb, (size_t)n); (void)r;
          close(pf);
        }
        /* Grandchild lives until killed by the test; the parent exits now. */
        for (;;) { struct timespec ts = {3600, 0}; nanosleep(&ts, NULL); }
        _exit(0);
      }
      if (gc < 0) return 5;
      /* parent exits after a long sleep unless it is the short-lived child;
       * controlled by argv seconds in the plain sleep mode. For sleep-fork
       * the parent exits immediately with the given code so the grandchild
       * is orphaned for the reparenting check. */
      int code = (argc > 6) ? atoi(argv[6]) : 0;
      return code;
    }
    /* sleep <seconds> <exit-code> */
    double secs = (argc > 4) ? atof(argv[4]) : 5.0;
    int code = (argc > 5) ? atoi(argv[5]) : 0;
    struct timespec ts;
    ts.tv_sec = (time_t)secs;
    ts.tv_nsec = (long)((secs - (double)ts.tv_sec) * 1e9);
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
    return code;
  }

  if (!strncmp(mode, "criu", 4)) {
    /* argv: criu* <criu-path> <swrk-fd> [heartbeat-file] */
    if (argc < 6) return 2;
    const char *criu_path = argv[4];
    const char *swrk_fd = argv[5];
    if (strcmp(mode, "criu-helper") == 0 || strcmp(mode, "criu-helper-escape") == 0) {
      if (argc < 7) return 2;
      pid_t h = fork();
      if (h == 0) {
        /* Keep logfd: the guardian reads lines until it has the started
         * record; it never waits for pipe EOF (the helper outlives CRIU
         * in the helper scenarios by design). */
        heartbeat_helper(argv[6], !strcmp(mode, "criu-helper-escape"));
        _exit(0);
      }
      if (h < 0) return 6;
      char hb[256];
      (void)snprintf(hb, sizeof(hb), "HELPER_FORKED pid=%ld ppid=%ld\n", (long)h, (long)getpid());
      wlog(logfd, hb);
    }
    /* stdio: stdin /dev/null (49), stdout+stderr -> stdio log (48) */
    int dn = open("/dev/null", O_RDONLY);
    if (dn >= 0) { dup2(dn, 0); if (dn > 2) close(dn); }
    dup2(48, 1);
    dup2(48, 2);
    close(logfd);
    char *args[4];
    args[0] = "criu";
    args[1] = "swrk";
    args[2] = (char *)swrk_fd;
    args[3] = NULL;
    execv(criu_path, args);
    return 127;
  }

  return 2;
}
