/* Static umount(2) helper for synth_dump pivot_root setup.
 * After pivot_root the old root's dynamic binaries cannot exec (their
 * loader lives in the old root), so the synth launcher runs this
 * static helper to MNT_DETACH the old root before exec'ing workload.
 * Usage: umount-helper <path> */
#include <stdio.h>
#include <sys/mount.h>
int main(int argc, char **argv) {
  if (argc != 2) return 2;
  if (umount2(argv[1], MNT_DETACH) != 0) { perror("umount2"); return 1; }
  return 0;
}
