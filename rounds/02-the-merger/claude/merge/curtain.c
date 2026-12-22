/*
 * curtain.c — a dead-man switch for the terminal dashboard.
 *
 * Round-1 bug (found by Codex): if the UI froze or died while the terminal
 * showed an approved greeting, the greeting stayed on screen, because a
 * terminal cannot take text back once its writer stops. The browser panel
 * had a self-expiring lease; the terminal had nothing.
 *
 * The curtain is a separate process in its own session (so Ctrl-Z on the UI's
 * process group does not freeze it) holding its own descriptor to the
 * terminal. While the greeting is on screen, the UI renews a short lease
 * every frame:
 *
 *     LEASE <ttl_ms> <first_row> <last_row>      (1-based screen rows)
 *     DISARM                                      (greeting not on screen)
 *     BYE                                         (orderly exit, nothing to do)
 *
 * and the curtain acknowledges each record with "ARMED <n>" or "DISARMED <n>"
 * so the UI can tell the curtain is alive. If an armed lease expires, stdin
 * closes, the UI dies (PDEATHSIG delivers SIGTERM), or the curtain is told to
 * stop, it overwrites those rows with a withdrawal notice. It does this
 * BEFORE exiting, every time.
 *
 *     curtain <ppid> <tty_fd>
 */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t STOP = 0;
static void on_stop(int s) { (void)s; STOP = 1; }

static int TTY = -1, ARMED = 0, R1 = 0, R2 = 0;
static double DEADLINE = 0;

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void wipe(const char *why) {
    if (!ARMED || TTY < 0) return;
    char out[8192];
    size_t off = 0;
    off += (size_t)snprintf(out + off, sizeof out - off, "\0337");
    for (int r = R1; r <= R2 && off < sizeof out - 256; r++) {
        off += (size_t)snprintf(out + off, sizeof out - off, "\033[%d;1H\033[2K", r);
        if (r == (R1 + R2) / 2)
            off += (size_t)snprintf(out + off, sizeof out - off,
                                    "\033[1;31m  ░░░ GREETING WITHDRAWN BY THE CURTAIN: %s ░░░\033[0m", why);
    }
    off += (size_t)snprintf(out + off, sizeof out - off, "\0338");
    ssize_t w = write(TTY, out, off);
    (void)w;
    ARMED = 0;
}

/* On the way out: let the terminal take the wipe before the last descriptor closes. */
static void wipe_and_exit(const char *why) {
    int was = ARMED;
    wipe(why);
    if (was && TTY >= 0) {
        tcdrain(TTY);
        struct timespec ts = {0, 100 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    _exit(0);
}

static void reply(const char *what, unsigned long n) {
    char b[64];
    int k = snprintf(b, sizeof b, "%s %lu\n", what, n);
    if (write(1, b, (size_t)k) < 0) wipe_and_exit("lost contact with the UI");
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: curtain <ppid> <tty_fd>\n");
        return 64;
    }
    long ppid = strtol(argv[1], NULL, 10);
    TTY = atoi(argv[2]);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_stop;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    signal(SIGINT, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    if (prctl(PR_SET_PDEATHSIG, SIGTERM) != 0 || (long)getppid() != ppid) return 125;

    char buf[4096];
    size_t len = 0;
    unsigned long n = 0;
    for (;;) {
        if (STOP || (long)getppid() != ppid) wipe_and_exit("the UI died");
        double left = ARMED ? DEADLINE - now_s() : 1.0;
        if (ARMED && left <= 0) { wipe("the UI stopped renewing its lease (frozen?)"); continue; }
        struct pollfd pf = {0, POLLIN, 0};
        int pr = poll(&pf, 1, (int)(left * 1000) + 1);
        if (pr < 0 && errno == EINTR) continue;
        if (pr > 0) {
            ssize_t r = read(0, buf + len, sizeof buf - 1 - len);
            if (r <= 0) wipe_and_exit("lost contact with the UI");
            len += (size_t)r;
            char *nl;
            while ((nl = memchr(buf, '\n', len)) != NULL) {
                *nl = 0;
                int ttl, a, b;
                if (sscanf(buf, "LEASE %d %d %d", &ttl, &a, &b) == 3 && ttl > 0 && a > 0 && b >= a) {
                    ARMED = 1; R1 = a; R2 = b;
                    DEADLINE = now_s() + ttl / 1000.0;
                    reply("ARMED", ++n);
                } else if (!strcmp(buf, "DISARM")) {
                    ARMED = 0;
                    reply("DISARMED", ++n);
                } else if (!strcmp(buf, "BYE")) {
                    return 0;
                }
                size_t used = (size_t)(nl - buf) + 1;
                memmove(buf, nl + 1, len - used);
                len -= used;
            }
            if (len >= sizeof buf - 1) len = 0;
        }
    }
}
