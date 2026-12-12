// M2.19 lock workload for overlay captures: like the M2.18 counter
// workload (state.txt ticker in upper), plus a lock taken from the
// LOCKMODE environment variable at startup and held forever:
//   (unset)/none, flock, posix, ofd, flockdir, bigfile
// bigfile writes a 256MiB patterned file into the upper first (for
// the agent-kill-during-preparation timing window), no lock.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static void write_state(unsigned long long n) {
    int fd = open("/state.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    char buf[64];
    int len = snprintf(buf, sizeof(buf), "%llu\n", n);
    (void)!write(fd, buf, (size_t)len);
    (void)fsync(fd);
    close(fd);
}

static int lock_range(int fd, int ofd) {
    struct flock fl = {0};
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    return fcntl(fd, ofd ? F_OFD_SETLK : F_SETLK, &fl);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    const char *mode = getenv("LOCKMODE");
    if (!mode) mode = "none";
    if (strcmp(mode, "bigfile") == 0) {
        int fd = open("/big.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            static char buf[65536];
            memset(buf, 'M', sizeof(buf));
            for (int i = 0; i < 4096; i++) {
                if (write(fd, buf, sizeof(buf)) < 0) break;
            }
            (void)fsync(fd);
            close(fd);
        }
    } else if (strcmp(mode, "flockdir") == 0) {
        (void)mkdir("/datadir", 0755);
        int fd = open("/datadir", O_RDONLY);
        if (fd >= 0) (void)flock(fd, LOCK_EX);
    } else if (strcmp(mode, "flock") == 0 || strcmp(mode, "posix") == 0
               || strcmp(mode, "ofd") == 0) {
        int fd = open("/lockfile", O_RDWR | O_CREAT, 0644);
        if (fd >= 0) {
            if (strcmp(mode, "flock") == 0) (void)flock(fd, LOCK_EX);
            else (void)lock_range(fd, strcmp(mode, "ofd") == 0);
        }
    }
    unsigned long long counter = 0;
    struct timespec ts = {0, 200 * 1000 * 1000L};
    char buf[128];
    for (;;) {
        int len = snprintf(buf, sizeof(buf), "counter=%llu pid=%d\n", counter, (int)getpid());
        (void)!write(STDOUT_FILENO, buf, (size_t)len);
        write_state(counter);
        counter++;
        nanosleep(&ts, NULL);
    }
    return 0;
}
