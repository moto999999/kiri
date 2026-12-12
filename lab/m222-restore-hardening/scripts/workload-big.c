// M2.22 perf variant of workload.c: writes a ~48 MiB patterned file to
// /big.bin at startup (so the checkpoint upper is realistically sized),
// then ticks exactly like workload.c. VM guest only.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static void write_state(const char *path, unsigned long long n) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    char buf[64];
    int len = snprintf(buf, sizeof(buf), "%llu\n", n);
    (void)!write(fd, buf, (size_t)len);
    (void)fsync(fd);
    close(fd);
}

static void write_big(void) {
    int fd = open("/big.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    static char buf[65536];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = (char)(i * 31u + 7u);
    for (int i = 0; i < 768; i++) { // 768 * 64KiB = 48 MiB
        ssize_t off = 0;
        while (off < (ssize_t)sizeof(buf)) {
            ssize_t n = write(fd, buf + off, sizeof(buf) - (size_t)off);
            if (n <= 0) { close(fd); return; }
            off += n;
        }
    }
    (void)fsync(fd);
    close(fd);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    write_big();
    pid_t child = fork();
    if (child == 0) {
        unsigned long long n = 0;
        struct timespec ts = {0, 200 * 1000 * 1000L};
        for (;;) {
            char buf[128];
            int len = snprintf(buf, sizeof(buf), "child=%llu pid=%d\n", n, (int)getpid());
            (void)!write(STDOUT_FILENO, buf, (size_t)len);
            write_state("/child.txt", n);
            n++;
            nanosleep(&ts, NULL);
        }
        return 0;
    }
    unsigned long long counter = 0;
    struct timespec ts = {0, 200 * 1000 * 1000L};
    char buf[128];
    for (;;) {
        int len = snprintf(buf, sizeof(buf), "counter=%llu pid=%d\n", counter, (int)getpid());
        (void)!write(STDOUT_FILENO, buf, (size_t)len);
        write_state("/state.txt", counter);
        counter++;
        nanosleep(&ts, NULL);
    }
    return 0;
}
