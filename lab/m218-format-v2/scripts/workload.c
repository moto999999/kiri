// M2.15 synthetic workload: main + child both tick (stdout lines),
// each persisting its tick count to its own upperdir file with fsync.
// Optional argv[1] == "tcp": hold an established loopback TCP pair open
// (CRIU dump must fail closed without --tcp-established), for the
// failure+resume VM case.
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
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

static void hold_tcp_pair(void) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) return;
    int one = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(19099);
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) < 0) return;
    if (listen(listener, 1) < 0) return;
    int client = socket(AF_INET, SOCK_STREAM, 0);
    if (client < 0) return;
    if (connect(client, (struct sockaddr *)&addr, sizeof(addr)) < 0) return;
    int server = accept(listener, NULL, NULL);
    (void)server;
    // Both ends intentionally leaked open for the process lifetime.
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc > 1 && strcmp(argv[1], "tcp") == 0) {
        hold_tcp_pair();
    }
    pid_t child = fork();
    if (child == 0) {
        // Child ticker.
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
