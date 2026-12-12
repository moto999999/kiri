/* Static setsid+exec sleeve for synth_dump: after pivot_root, become a
 * session leader (in the new pid namespace) and exec the workload in
 * the same pid. CRIU refuses to dump a pid-ns init whose session
 * leader is outside the namespace (sid translates to 0). */
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  if (setsid() == (pid_t)-1) { perror("setsid"); return 1; }
  execv(argv[1], argv + 1);
  perror("execv");
  return 127;
}
