/* M2.17 workload: parent+child tickers (M2.15 shape).
 * argv[1] optional state prefix; default "" writes /state.txt /child.txt
 * (the Kiri container shape). With a prefix (synthetic host dump) writes
 * <prefix>/state.txt and <prefix>/child.txt. argv[2] "exit-after N":
 * parent exits with code 3 after ~N ticks (for reap checks); child keeps
 * ticking as an orphan descendant (still in the tree census). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>

static int g_exit_after = -1;
static unsigned long long g_counter = 0;

static void write_state(const char *path, unsigned long long n) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) return;
  char b[64];
  int len = snprintf(b, sizeof(b), "%llu\n", n);
  ssize_t w = write(fd, b, (size_t)len);
  (void)w;
  fsync(fd);
  close(fd);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  const char *prefix = (argc > 1 && argv[1][0] != '-') ? argv[1] : "";
  if (argc > 3 && !strcmp(argv[2], "exit-after")) g_exit_after = atoi(argv[3]);
  char state_path[512], child_path[512];
  snprintf(state_path, sizeof(state_path), "%s/state.txt", prefix);
  snprintf(child_path, sizeof(child_path), "%s/child.txt", prefix);
  if (prefix[0] == 0) {
    snprintf(state_path, sizeof(state_path), "/state.txt");
    snprintf(child_path, sizeof(child_path), "/child.txt");
  }

  pid_t child = fork();
  if (child == 0) {
    unsigned long long n = 0;
    struct timespec ts = {0, 200 * 1000 * 1000L};
    for (;;) {
      char buf[128];
      int nch = snprintf(buf, sizeof(buf), "child=%llu pid=%d\n", n, (int)getpid());
      ssize_t w = write(STDOUT_FILENO, buf, (size_t)nch);
      (void)w;
      write_state(child_path, n);
      n++;
      nanosleep(&ts, NULL);
    }
    return 0;
  }
  struct timespec ts = {0, 200 * 1000 * 1000L};
  for (;;) {
    char buf[128];
    int n = snprintf(buf, sizeof(buf), "counter=%llu pid=%d\n", g_counter, (int)getpid());
    ssize_t w = write(STDOUT_FILENO, buf, (size_t)n);
    (void)w;
    write_state(state_path, g_counter);
    if (g_exit_after >= 0 && g_counter >= (unsigned long long)g_exit_after) {
      /* exit-after is on the *next* tick value; keep state==counter written */
      _exit(3);
    }
    g_counter++;
    nanosleep(&ts, NULL);
  }
  return 0;
}
