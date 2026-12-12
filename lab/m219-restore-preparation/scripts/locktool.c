// Standalone CRIU file-lock experiment tool (M2.19 §3.1 VM evidence).
// Usage: locktool <mode> <dir>
// Modes: none, posix, flock, ofd, posix-child, flock-inherited,
//        flock-dir, open-nolock, ext-flock, ext-posix
// The process (tree root) takes the mode's lock, writes <dir>/ready,
// then sleeps forever. For ext-* modes it runs OUTSIDE the dumped
// tree as the external holder. Tree-side "open-nolock" opens the
// same lockfile without locking (external-holder experiments).
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int lock_range(int fd, int ofd) {
    struct flock fl = {0};
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 0;
    return fcntl(fd, ofd ? F_OFD_SETLK : F_SETLK, &fl);
}

static void ready(const char *dir) {
    char path[512];
    snprintf(path, sizeof(path), "%s/ready", dir);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { (void)!write(fd, "1\n", 2); close(fd); }
}

static void sleep_forever(void) {
    for (;;) pause();
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: locktool <mode> <dir>\n"); return 2; }
    const char *mode = argv[1];
    const char *dir = argv[2];
    char lockpath[512], dirpath[512];
    snprintf(lockpath, sizeof(lockpath), "%s/lockfile", dir);
    snprintf(dirpath, sizeof(dirpath), "%s/datadir", dir);
    mkdir(dirpath, 0755);

    if (strcmp(mode, "none") == 0 || strcmp(mode, "open-nolock") == 0) {
        int fd = open(lockpath, O_RDWR | O_CREAT, 0644);
        if (fd < 0) { perror("open"); return 1; }
        if (write(fd, "x", 1) < 0) perror("write");
        ready(dir);
        sleep_forever();
    }
    if (strcmp(mode, "posix") == 0 || strcmp(mode, "ext-posix") == 0) {
        int fd = open(lockpath, O_RDWR | O_CREAT, 0644);
        if (lock_range(fd, 0) != 0) { perror("posix lock"); return 1; }
        ready(dir);
        sleep_forever();
    }
    if (strcmp(mode, "flock") == 0 || strcmp(mode, "ext-flock") == 0) {
        int fd = open(lockpath, O_RDWR | O_CREAT, 0644);
        if (flock(fd, LOCK_EX) != 0) { perror("flock"); return 1; }
        ready(dir);
        sleep_forever();
    }
    if (strcmp(mode, "ofd") == 0) {
        int fd = open(lockpath, O_RDWR | O_CREAT, 0644);
        if (lock_range(fd, 1) != 0) { perror("ofd lock"); return 1; }
        ready(dir);
        sleep_forever();
    }
    if (strcmp(mode, "flock-dir") == 0) {
        int fd = open(dirpath, O_RDONLY);
        if (fd < 0 || flock(fd, LOCK_EX) != 0) { perror("dir flock"); return 1; }
        ready(dir);
        sleep_forever();
    }
    if (strcmp(mode, "posix-child") == 0) {
        pid_t child = fork();
        if (child == 0) {
            int fd = open(lockpath, O_RDWR | O_CREAT, 0644);
            if (lock_range(fd, 0) != 0) { perror("child posix lock"); _exit(1); }
            ready(dir);
            sleep_forever();
        }
        // Parent (tree root) waits; child holds the lock.
        for (;;) waitpid(child, NULL, 0);
    }
    if (strcmp(mode, "flock-inherited") == 0) {
        int fd = open(lockpath, O_RDWR | O_CREAT, 0644);
        if (flock(fd, LOCK_EX) != 0) { perror("flock"); return 1; }
        pid_t child = fork();
        if (child == 0) {
            // Child inherits the locked description; parent keeps fd too.
            ready(dir);
            sleep_forever();
        }
        ready(dir);
        sleep_forever();
    }
    fprintf(stderr, "unknown mode %s\n", mode);
    return 2;
}
