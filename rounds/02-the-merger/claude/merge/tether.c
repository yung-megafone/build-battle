/*
 * tether.c — keeps every process of the merged mesh on a short leash.
 *
 *   tether exec   <ppid> <program> [args...]
 *       Arms PR_SET_PDEATHSIG(SIGKILL), confirms the parent is still <ppid>
 *       (closing the fork/prctl race), then execs <program>. This is
 *       greeting-control's original preexec_fn tether, moved out of the
 *       Python process: preexec_fn is unsafe once the parent has threads,
 *       and the merged parent always has threads.
 *
 *   tether warden <ppid> <program> [args...]
 *       Runs <program> (a compiler) in its own process group, as a child
 *       subreaper. If the parent dies (PDEATHSIG delivers SIGTERM), or the
 *       warden is told to stop, it SIGKILLs the whole process group and every
 *       orphaned descendant, so a killed UI never leaves `go build`,
 *       `rustc` or a linker running. Otherwise it exits with the program's
 *       own status. (Round-1 bug: build tools were outside the death cascade.)
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t STOP = 0;
static void on_stop(int s) { (void)s; STOP = 1; }

/* Kill every direct child of mine (after reparenting, that is every orphaned descendant). */
static void kill_my_children(void) {
    DIR *d = opendir("/proc");
    if (!d) return;
    struct dirent *e;
    pid_t me = getpid();
    while ((e = readdir(d)) != NULL) {
        char *end;
        long pid = strtol(e->d_name, &end, 10);
        if (*end || pid <= 0) continue;
        char path[64], buf[512];
        snprintf(path, sizeof path, "/proc/%ld/stat", pid);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        size_t n = fread(buf, 1, sizeof buf - 1, f);
        fclose(f);
        buf[n] = 0;
        char *rp = strrchr(buf, ')');
        if (!rp) continue;
        char state;
        long ppid;
        if (sscanf(rp + 1, " %c %ld", &state, &ppid) == 2 && ppid == me) kill((pid_t)pid, SIGKILL);
    }
    closedir(d);
}

static int warden(char **argv) {
    prctl(PR_SET_CHILD_SUBREAPER, 1);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_stop;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    pid_t child = fork();
    if (child < 0) return 127;
    if (child == 0) {
        setpgid(0, 0);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGHUP, SIG_DFL);
        execvp(argv[0], argv);
        _exit(127);
    }
    setpgid(child, child);
    int status = 0, have = 0;
    for (;;) {
        if (STOP) {
            kill(-child, SIGKILL);
            kill_my_children();
            while (waitpid(-1, NULL, 0) > 0 || errno == EINTR) {}
            return 143;
        }
        int st;
        pid_t w = waitpid(-1, &st, 0);
        if (w < 0) {
            if (errno == EINTR) continue;
            break; /* ECHILD: everything reaped */
        }
        if (w == child) {
            status = st;
            have = 1;
            kill(-child, SIGKILL); /* stragglers left in the build's group */
            kill_my_children();
        }
    }
    if (!have) return 127;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
}

int main(int argc, char **argv) {
    if (argc < 4 || (strcmp(argv[1], "exec") && strcmp(argv[1], "warden"))) {
        fprintf(stderr, "usage: tether exec|warden <ppid> <program> [args...]\n");
        return 64;
    }
    long ppid = strtol(argv[2], NULL, 10);
    int is_warden = strcmp(argv[1], "warden") == 0;
    /* The warden wants a catchable signal so it can clean up; an exec'd worker just dies. */
    if (prctl(PR_SET_PDEATHSIG, is_warden ? SIGTERM : SIGKILL) != 0) return 125;
    if ((long)getppid() != ppid) return 125;
    if (is_warden) return warden(argv + 3);
    execvp(argv[3], argv + 3);
    perror("tether: exec");
    return 127;
}
