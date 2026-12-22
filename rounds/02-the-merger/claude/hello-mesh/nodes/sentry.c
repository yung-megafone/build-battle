/*
 * sentry.c — the C node of hello-mesh.
 *
 * I am the C sentry. I trust no library, so I implement SHA-256 and
 * HMAC-SHA256 myself, and before I trust MY implementation I test it against
 * published known-answer vectors. Then I watch every other node in the mesh,
 * every 200 milliseconds, forever, and I only release my share of the greeting
 * while every single one of them checks out. If anything looks wrong, I keep
 * my share to myself, and without it, nobody can say hello. Nobody.
 *
 * Protocol, roles, and failure handling are documented in README.md.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#define LANG_NAME "C"
#define MAX_NODES 8
#define NAME_CAP 16
#define G_LEN 13
#define CANARY_LEN 16
#define MSG_CAP 1500

/* ======================================================================== */
/*  SHA-256 (FIPS 180-4), hand-rolled                                       */
/* ======================================================================== */
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

typedef struct {
    uint32_t h[8];
    uint64_t total;
    uint8_t buf[64];
    size_t blen;
} sha_ctx;

static uint32_t ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha_block(sha_ctx *c, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) |
               ((uint32_t)p[4 * i + 2] << 8) | (uint32_t)p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];
    uint32_t e = c->h[4], f = c->h[5], g = c->h[6], h = c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha_init(sha_ctx *c) {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(c->h, iv, sizeof iv);
    c->total = 0;
    c->blen = 0;
}

static void sha_update(sha_ctx *c, const uint8_t *d, size_t n) {
    c->total += n;
    while (n > 0) {
        size_t take = 64 - c->blen;
        if (take > n) take = n;
        memcpy(c->buf + c->blen, d, take);
        c->blen += take; d += take; n -= take;
        if (c->blen == 64) { sha_block(c, c->buf); c->blen = 0; }
    }
}

static void sha_final(sha_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->total * 8;
    uint8_t one = 0x80, zero = 0;
    sha_update(c, &one, 1);
    while (c->blen != 56) sha_update(c, &zero, 1);
    uint8_t lenb[8];
    for (int i = 0; i < 8; i++) lenb[i] = (uint8_t)(bits >> (56 - 8 * i));
    sha_update(c, lenb, 8);
    for (int i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(c->h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->h[i] >> 8);
        out[4 * i + 3] = (uint8_t)(c->h[i]);
    }
}

static void sha256(const uint8_t *d, size_t n, uint8_t out[32]) {
    sha_ctx c;
    sha_init(&c);
    sha_update(&c, d, n);
    sha_final(&c, out);
}

static void hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen,
                        uint8_t out[32]) {
    uint8_t k0[64] = {0}, pad[64], inner[32];
    if (klen > 64) sha256(key, klen, k0);
    else memcpy(k0, key, klen);
    sha_ctx c;
    for (int i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x36;
    sha_init(&c); sha_update(&c, pad, 64); sha_update(&c, msg, mlen); sha_final(&c, inner);
    for (int i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x5c;
    sha_init(&c); sha_update(&c, pad, 64); sha_update(&c, inner, 32); sha_final(&c, out);
}

/* Constant-time comparison. Timing attacks on a hello world. Yes. */
static int ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static void to_hex(const uint8_t *d, size_t n, char *out) {
    static const char *hx = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2 * i] = hx[d[i] >> 4]; out[2 * i + 1] = hx[d[i] & 15]; }
    out[2 * n] = 0;
}

static int hexval(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

/* Decodes exactly n bytes; returns 0 on success, -1 on anything suspicious. */
static int from_hex(const char *s, uint8_t *out, size_t n) {
    if (strlen(s) != 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void zeroize(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

/* ======================================================================== */
/*  Known-answer tests: verify the verifier before it verifies anything      */
/* ======================================================================== */
static int kat_sha(const char *msg, const char *expect) {
    uint8_t d[32];
    char hx[65];
    sha256((const uint8_t *)msg, strlen(msg), d);
    to_hex(d, 32, hx);
    return strcmp(hx, expect) == 0;
}

static int run_kats(const char **failed) {
    if (!kat_sha("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")) { *failed = "sha256-empty"; return 0; }
    if (!kat_sha("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) { *failed = "sha256-abc"; return 0; }
    if (!kat_sha("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                 "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")) { *failed = "sha256-448bit"; return 0; }
    /* RFC 4231 test case 2 */
    uint8_t mac[32];
    char hx[65];
    hmac_sha256((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, mac);
    to_hex(mac, 32, hx);
    if (strcmp(hx, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") != 0) { *failed = "hmac-rfc4231-2"; return 0; }
    /* RFC 4231 test case 6: key longer than the block size */
    uint8_t bigkey[131];
    memset(bigkey, 0xaa, sizeof bigkey);
    const char *m6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    hmac_sha256(bigkey, sizeof bigkey, (const uint8_t *)m6, strlen(m6), mac);
    to_hex(mac, 32, hx);
    if (strcmp(hx, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54") != 0) { *failed = "hmac-rfc4231-6"; return 0; }
    return 1;
}

/* ======================================================================== */
/*  Node state                                                               */
/* ======================================================================== */
enum { ST_OK = 0, ST_WAIT, ST_LATE, ST_DEAD, ST_TAMPER };
static const char *ST_NAME[] = {"OK", "WAIT", "LATE", "DEAD", "TAMPER"};

typedef struct {
    char name[NAME_CAP];
    uint8_t commit[32];
    int port;
    int heard;
    double last_seen;
    uint64_t last_seq;
    int tampered;
    char tamper_why[48];
    int consent;
    uint8_t share[G_LEN];
    int have_share;
    double share_at;
    int last_status;
} peer_t;

static peer_t P[MAX_NODES];
static int NP = 0, ME = -1, UI = -1;
static uint8_t KEY[32], PEXP[32], CHALLENGE[64];
static size_t CHALLENGE_LEN = 0;
static unsigned long EPOCH = 0;
static double BEAT = 0.2, LATE = 0.7, DEAD = 1.5, TTL = 0.8, ORPHAN = 15.0, ALARM_HOLD = 3.0;
static const double STALL = 0.6;
static int CERT = 5;

/* The vault: [canary][integrity copy][canary][release share][canary], contiguous,
 * so a stray write off either end of either secret lands on a canary. */
#define V_C1 0
#define V_INTEG (CANARY_LEN)
#define V_C2 (CANARY_LEN + G_LEN)
#define V_SHARE (2 * CANARY_LEN + G_LEN)
#define V_C3 (2 * CANARY_LEN + 2 * G_LEN)
#define V_SIZE (3 * CANARY_LEN + 2 * G_LEN)
static uint8_t VAULT[V_SIZE];
static uint8_t CANARY_REF[CANARY_LEN];

static volatile sig_atomic_t SIG_TERM = 0, SIG_TAMPER = 0, SIG_LIE = 0;
static int LIAR = 0;
static int SOCK = -1;
static long PPID_EXPECT = -1;
static uint64_t SEQ = 0;
static int CLEAN = 0, CONSENT = 0, RECON_FAIL = 0;
static double ALARM_UNTIL = 0;
static char ALARM_WHY[96] = "";
static char REASON[160] = "starting";
static double START_T = 0;
static unsigned long AUDITS = 0;

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void out_line(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r1 = vprintf(fmt, ap);
    va_end(ap);
    int r2 = putchar('\n');
    if (r1 < 0 || r2 == EOF || fflush(stdout) != 0) {
        /* Our only line to the UI is broken. The UI is gone. So are we. */
        zeroize(VAULT, sizeof VAULT);
        _exit(0);
    }
}

#define LOG(...) do { char _b[400]; snprintf(_b, sizeof _b, __VA_ARGS__); out_line("LOG %s", _b); } while (0)

static void bye(const char *why, int code) {
    zeroize(VAULT, sizeof VAULT);
    zeroize(KEY, sizeof KEY);
    printf("BYE %s\n", why);
    fflush(stdout);
    exit(code);
}

static void on_term(int s) { (void)s; SIG_TERM = 1; }
static void on_usr1(int s) { (void)s; SIG_TAMPER = 1; }
static void on_usr2(int s) { (void)s; SIG_LIE = 1; }

static void install_signals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = SIG_IGN;
    sigaction(SIGINT, &sa, NULL);  /* Ctrl-C belongs to the UI; it will tell me when to stop. */
    sigaction(SIGPIPE, &sa, NULL); /* broken pipes are detected and handled explicitly */
    sa.sa_handler = on_term; sigaction(SIGTERM, &sa, NULL);
    sa.sa_handler = on_usr1; sigaction(SIGUSR1, &sa, NULL);
    sa.sa_handler = on_usr2; sigaction(SIGUSR2, &sa, NULL);
}

/* ======================================================================== */
/*  stdin line handling                                                      */
/* ======================================================================== */
static char INBUF[8192];
static size_t INLEN = 0;

static int pop_line(char *out, size_t cap) {
    char *nl = memchr(INBUF, '\n', INLEN);
    if (!nl) {
        if (INLEN >= sizeof INBUF - 1) INLEN = 0; /* absurd line; discard */
        return 0;
    }
    size_t n = (size_t)(nl - INBUF);
    size_t c = n < cap - 1 ? n : cap - 1;
    memcpy(out, INBUF, c);
    out[c] = 0;
    if (c > 0 && out[c - 1] == '\r') out[c - 1] = 0;
    memmove(INBUF, nl + 1, INLEN - n - 1);
    INLEN -= n + 1;
    return 1;
}

/* returns 1 if data read, 0 if nothing / interrupted, -1 on EOF/error */
static int pump_stdin(void) {
    ssize_t r = read(0, INBUF + INLEN, sizeof INBUF - 1 - INLEN);
    if (r == 0) return -1;
    if (r < 0) return (errno == EINTR || errno == EAGAIN) ? 0 : -1;
    INLEN += (size_t)r;
    return 1;
}

static int wait_line(char *out, size_t cap, double timeout) {
    double deadline = now_s() + timeout;
    for (;;) {
        if (pop_line(out, cap)) return 1;
        if (SIG_TERM) bye("sigterm-during-handshake", 0);
        double left = deadline - now_s();
        if (left <= 0) return 0;
        struct pollfd pf = {0, POLLIN, 0};
        int r = poll(&pf, 1, (int)(left * 1000) + 1);
        if (r > 0 && pump_stdin() < 0) return -1;
    }
}

/* ======================================================================== */
/*  Configuration                                                            */
/* ======================================================================== */
/* XM1 state (the cross-mesh link; see the XM1 section below) */
#define XMAX 4
#define XISS 64
enum { XS_OK = 0, XS_WAIT, XS_LATE, XS_DEAD, XS_BYTES, XS_CLAIM, XS_SHARE, XS_FRAME, XS_SEQ, XS_RCPT };
static const char *XS_NAME[] = {"OK", "WAIT", "LATE", "DEAD", "BYTES", "CLAIM", "SHARE", "FRAME", "SEQ", "RCPT"};
typedef struct {
    char name[NAME_CAP];
    int port, heard, fault, last_status;
    double last_seen;
    uint64_t last_seq, rcpt;
    long long last_stamp;
    char native[8];
} xpeer_t;
static xpeer_t XP[XMAX];
static int NXP = 0, XM_ON = 0;
static unsigned long XGEN = 0;
static uint8_t XKEY[32];
static uint64_t XSEQ = 0;
static uint64_t XISS_SEQ[XISS];
static double XISS_T[XISS];
static double XALARM_UNTIL = 0;
static char XALARM_WHY[96] = "";

static int parse_xpeers(char *v) {
    char *save = NULL;
    NXP = 0;
    for (char *tok = strtok_r(v, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        char *colon = strchr(tok, ':');
        if (!colon || NXP >= XMAX) return -1;
        *colon = 0;
        if (!*tok || strlen(tok) >= NAME_CAP) return -1;
        memset(&XP[NXP], 0, sizeof XP[NXP]);
        strcpy(XP[NXP].name, tok);
        XP[NXP].port = atoi(colon + 1);
        XP[NXP].last_status = -1;
        if (XP[NXP].port <= 0) return -1;
        NXP++;
    }
    return NXP > 0 ? 0 : -1;
}

static int find_peer(const char *name) {
    for (int i = 0; i < NP; i++)
        if (strcmp(P[i].name, name) == 0) return i;
    return -1;
}

static int parse_nodes(char *v) {
    char *save = NULL;
    for (char *tok = strtok_r(v, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        char *colon = strchr(tok, ':');
        if (!colon || NP >= MAX_NODES) return -1;
        *colon = 0;
        if (strlen(tok) == 0 || strlen(tok) >= NAME_CAP) return -1;
        memset(&P[NP], 0, sizeof P[NP]);
        strcpy(P[NP].name, tok);
        if (from_hex(colon + 1, P[NP].commit, 32) != 0) return -1;
        P[NP].last_status = -1;
        NP++;
    }
    return NP >= 3 ? 0 : -1;
}

static int parse_config(char *line, const char *myname, char *ui_name, uint8_t *share_out) {
    if (strncmp(line, "CONFIG ", 7) != 0) return -1;
    char *save = NULL;
    int got_key = 0, got_pexp = 0, got_share = 0, got_nodes = 0, got_name = 0, got_xkey = 0, got_xpeers = 0;
    for (char *tok = strtok_r(line + 7, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
        char *eq = strchr(tok, '=');
        if (!eq) continue;
        *eq = 0;
        const char *k = tok;
        char *v = eq + 1;
        if (!strcmp(k, "name")) { if (strcmp(v, myname) != 0) return -1; got_name = 1; }
        else if (!strcmp(k, "epoch")) EPOCH = strtoul(v, NULL, 10);
        else if (!strcmp(k, "key")) got_key = from_hex(v, KEY, 32) == 0;
        else if (!strcmp(k, "pexp")) got_pexp = from_hex(v, PEXP, 32) == 0;
        else if (!strcmp(k, "share")) got_share = from_hex(v, share_out, G_LEN) == 0;
        else if (!strcmp(k, "ui")) { strncpy(ui_name, v, NAME_CAP - 1); ui_name[NAME_CAP - 1] = 0; }
        else if (!strcmp(k, "nodes")) got_nodes = parse_nodes(v) == 0;
        else if (!strcmp(k, "beat")) BEAT = atof(v) / 1000.0;
        else if (!strcmp(k, "late")) LATE = atof(v) / 1000.0;
        else if (!strcmp(k, "dead")) DEAD = atof(v) / 1000.0;
        else if (!strcmp(k, "ttl")) TTL = atof(v) / 1000.0;
        else if (!strcmp(k, "orphan")) ORPHAN = atof(v) / 1000.0;
        else if (!strcmp(k, "alarm")) ALARM_HOLD = atof(v) / 1000.0;
        else if (!strcmp(k, "cert")) CERT = atoi(v);
        else if (!strcmp(k, "xgen")) XGEN = strtoul(v, NULL, 10);
        else if (!strcmp(k, "xkey")) got_xkey = from_hex(v, XKEY, 32) == 0;
        else if (!strcmp(k, "xpeers")) got_xpeers = parse_xpeers(v) == 0;
        else if (!strcmp(k, "challenge")) {
            size_t n = strlen(v) / 2;
            if (n == 0 || n > sizeof CHALLENGE || from_hex(v, CHALLENGE, n) != 0) return -1;
            CHALLENGE_LEN = n;
        }
    }
    if (!(got_key && got_pexp && got_share && got_nodes && got_name && CHALLENGE_LEN)) return -1;
    if (BEAT <= 0 || LATE <= BEAT || DEAD <= LATE || CERT < 1) return -1;
    XM_ON = got_xkey && got_xpeers; /* merged system only */
    return 0;
}

/* ======================================================================== */
/*  The vault                                                                */
/* ======================================================================== */
static void fill_random(uint8_t *b, size_t n) {
    int fd = open("/dev/urandom", O_RDONLY);
    size_t got = 0;
    if (fd >= 0) {
        while (got < n) {
            ssize_t r = read(fd, b + got, n - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
    }
    if (got < n) { /* paranoid fallback; still better than a constant */
        uint64_t x = (uint64_t)(now_s() * 1e9) ^ ((uint64_t)getpid() << 32);
        for (size_t i = 0; i < n; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; b[i] = (uint8_t)x; }
    }
}

/* I derive the greeting myself, from raw character codes, and refuse to
 * participate unless my derivation matches the dealer's digest. */
static void derive_greeting(uint8_t *out) {
    static const int codes[G_LEN] = {72, 101, 108, 108, 111, 44, 32, 87, 111, 114, 108, 100, 33};
    for (int i = 0; i < G_LEN; i++) out[i] = (uint8_t)codes[i];
}

static int canaries_intact(void) {
    return ct_eq(VAULT + V_C1, CANARY_REF, CANARY_LEN) &&
           ct_eq(VAULT + V_C2, CANARY_REF, CANARY_LEN) &&
           ct_eq(VAULT + V_C3, CANARY_REF, CANARY_LEN);
}

/* ======================================================================== */
/*  Monitoring                                                               */
/* ======================================================================== */
static int peer_status(int i, double now) {
    if (P[i].tampered) return ST_TAMPER;
    if (!P[i].heard) return ST_WAIT;
    double age = now - P[i].last_seen;
    if (age > DEAD) return ST_DEAD;
    if (age > LATE) return ST_LATE;
    return ST_OK;
}

static void raise_alarm(double now, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(ALARM_WHY, sizeof ALARM_WHY, fmt, ap);
    va_end(ap);
    ALARM_UNTIL = now + ALARM_HOLD;
    LOG("ALARM: %s. Withholding my share and re-certifying everyone from scratch.", ALARM_WHY);
}

static void mark_tampered(int i, const char *why) {
    if (P[i].tampered) return;
    P[i].tampered = 1;
    snprintf(P[i].tamper_why, sizeof P[i].tamper_why, "%s", why);
    P[i].have_share = 0;
    LOG("%s is TAMPERED (%s). I will never trust %s again this epoch.", P[i].name, why, P[i].name);
}

static int split_fields(char *s, char sep, char **f, int maxf) {
    int n = 0;
    f[n++] = s;
    for (char *p = s; *p; p++) {
        if (*p == sep) {
            *p = 0;
            if (n >= maxf) return -1;
            f[n++] = p + 1;
        }
    }
    return n;
}

/* ======================================================================== */
/*  XM1: the cross-mesh link to the greeting-control crew (merged system).   */
/*  Optional: without xkey/xpeers in CONFIG this node is pure hello-mesh.    */
/*  XM1 = HB1's HMAC, generation and share evidence + HG1's monotonic        */
/*  stamps, actual payload bytes, vote rows and return receipts.             */
/* ======================================================================== */
static int xfind(const char *n) {
    for (int i = 0; i < NXP; i++)
        if (!strcmp(XP[i].name, n)) return i;
    return -1;
}

static void xraise(double now, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(XALARM_WHY, sizeof XALARM_WHY, fmt, ap);
    va_end(ap);
    XALARM_UNTIL = now + ALARM_HOLD;
    LOG("[XM1] ALARM: %s. Withholding my share until the cross-mesh link is clean again.", XALARM_WHY);
}

/* "XROSTER gen=N key=<hex> peers=pl:port,js:port": the other crew was replaced. */
static void xroster(char *s) {
    char *save = NULL;
    unsigned long gen = 0;
    int ok_key = 0, ok_peers = 0;
    uint8_t key[32];
    for (char *tok = strtok_r(s, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
        char *eq = strchr(tok, '=');
        if (!eq) continue;
        *eq = 0;
        if (!strcmp(tok, "gen")) gen = strtoul(eq + 1, NULL, 10);
        else if (!strcmp(tok, "key")) ok_key = from_hex(eq + 1, key, 32) == 0;
        else if (!strcmp(tok, "peers")) ok_peers = parse_xpeers(eq + 1) == 0;
    }
    if (!ok_key || !ok_peers) { LOG("[XM1] Ignoring a malformed XROSTER. Trust nothing."); return; }
    memcpy(XKEY, key, 32);
    zeroize(key, sizeof key);
    XGEN = gen;
    XM_ON = 1;
    XALARM_UNTIL = 0;
    LOG("[XM1] New cross-mesh generation %lu: %d foreign peers rostered, fresh key. Re-certifying the border.", XGEN, NXP);
}

static int xstatus(int i, double now) {
    if (!XP[i].heard) return XS_WAIT;
    double age = now - XP[i].last_seen;
    if (age > DEAD) return XS_DEAD;
    if (age > LATE) return XS_LATE;
    if (XP[i].fault) return XP[i].fault;
    /* HG1's return receipt: my outbound path to this peer must work as well. */
    if (XP[i].rcpt)
        for (int k = 0; k < XISS; k++)
            if (XISS_SEQ[k] == XP[i].rcpt) return now - XISS_T[k] <= LATE ? XS_OK : XS_RCPT;
    return XS_RCPT;
}

static void handle_xm(char *buf, const struct sockaddr_in *from, double now) {
    char *bar = strrchr(buf, '|');
    if (!bar) { xraise(now, "malformed XM1 frame"); return; }
    *bar = 0;
    const char *mac_hex = bar + 1;
    size_t body_len = strlen(buf);
    char claimed[NAME_CAP] = "?";
    {
        const char *p1 = strchr(buf, '|');
        const char *p2 = p1 ? strchr(p1 + 1, '|') : NULL;
        const char *p3 = p2 ? strchr(p2 + 1, '|') : NULL;
        if (p2 && p3 && (size_t)(p3 - p2 - 1) < NAME_CAP) {
            memcpy(claimed, p2 + 1, (size_t)(p3 - p2 - 1));
            claimed[p3 - p2 - 1] = 0;
        }
    }
    uint8_t got[32], want[32];
    hmac_sha256(XKEY, 32, (const uint8_t *)buf, body_len, want);
    if (from_hex(mac_hex, got, 32) != 0 || !ct_eq(got, want, 32)) {
        xraise(now, "FORGED XM1 frame claiming to be '%s' (bad HMAC)", claimed);
        return;
    }
    char *f[12];
    if (split_fields(buf, '|', f, 12) != 11) { xraise(now, "authenticated but malformed XM1 frame"); return; }
    if (strtoul(f[1], NULL, 10) != XGEN) return; /* a ghost from an older cross generation */
    int s = xfind(f[2]);
    if (s < 0) { xraise(now, "XM1 frame from unknown sender '%s'", claimed); return; }
    if (ntohs(from->sin_port) != XP[s].port) {
        xraise(now, "'%s' spoke XM1 from the wrong port (%d, expected %d)", XP[s].name, ntohs(from->sin_port), XP[s].port);
        return;
    }
    uint64_t seq = strtoull(f[3], NULL, 10);
    if (XP[s].heard && seq <= XP[s].last_seq) {
        xraise(now, "REPLAYED XM1 frame from '%s' (seq %llu <= %llu)", XP[s].name,
               (unsigned long long)seq, (unsigned long long)XP[s].last_seq);
        return;
    }
    long long stamp = strtoll(f[4], NULL, 10);
    XP[s].heard = 1;
    XP[s].last_seen = now;
    XP[s].last_seq = seq;
    if (stamp > (long long)(now * 1000.0) || stamp < XP[s].last_stamp) { XP[s].fault = XS_SEQ; return; }
    XP[s].last_stamp = stamp;

    /* HG1-style evidence: the sender's actual bytes, which I hash myself and compare
     * with MY OWN derivation, not with anything the sender claims. */
    uint8_t raw[64], d[32], ref[G_LEN];
    char dh[65];
    size_t blen = strlen(f[5]), n = 0;
    if (!strcmp(f[5], "!") || blen > 128 || blen % 2) { XP[s].fault = XS_BYTES; return; }
    if (strcmp(f[5], "-") != 0) {
        n = blen / 2;
        if (from_hex(f[5], raw, n) != 0) { XP[s].fault = XS_FRAME; return; }
    }
    sha256(raw, n, d);
    to_hex(d, 32, dh);
    if (strcmp(dh, f[6]) != 0) { XP[s].fault = XS_CLAIM; return; }
    derive_greeting(ref);
    if (n != G_LEN || !ct_eq(raw, ref, G_LEN) || !ct_eq(d, PEXP, 32)) { XP[s].fault = XS_BYTES; return; }
    if (strlen(f[8]) != 3 || strspn(f[8], "GWLXFSBHRA") != 3) { XP[s].fault = XS_FRAME; return; }
    memcpy(XP[s].native, f[8], 4);
    XP[s].rcpt = 0;
    char *save = NULL;
    for (char *tok = strtok_r(f[10], ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        char *colon = strchr(tok, ':');
        if (colon && (*colon = 0, !strcmp(tok, P[ME].name))) XP[s].rcpt = strtoull(colon + 1, NULL, 10);
    }
    XP[s].fault = XS_OK;
}

static void handle_packet(const char *raw, size_t len, const struct sockaddr_in *from, double now) {
    char buf[MSG_CAP + 1];
    if (len == 0 || len > MSG_CAP) { raise_alarm(now, "oversized/empty packet"); return; }
    memcpy(buf, raw, len);
    buf[len] = 0;
    if (from->sin_addr.s_addr != htonl(INADDR_LOOPBACK)) { raise_alarm(now, "packet from non-loopback address"); return; }
    if (XM_ON && len > 4 && memcmp(buf, "XM1|", 4) == 0) { handle_xm(buf, from, now); return; }

    char *bar = strrchr(buf, '|');
    if (!bar) { raise_alarm(now, "malformed packet"); return; }
    *bar = 0;
    const char *mac_hex = bar + 1;
    size_t body_len = (size_t)(bar - buf);

    /* best-effort sender name for attribution, read before authenticating */
    char claimed[NAME_CAP] = "?";
    {
        const char *p1 = strchr(buf, '|');
        const char *p2 = p1 ? strchr(p1 + 1, '|') : NULL;
        const char *p3 = p2 ? strchr(p2 + 1, '|') : NULL;
        if (p2 && p3 && (size_t)(p3 - p2 - 1) < NAME_CAP) {
            memcpy(claimed, p2 + 1, (size_t)(p3 - p2 - 1));
            claimed[p3 - p2 - 1] = 0;
        }
    }

    uint8_t mac_got[32], mac_want[32];
    hmac_sha256(KEY, 32, (const uint8_t *)buf, body_len, mac_want);
    if (from_hex(mac_hex, mac_got, 32) != 0 || !ct_eq(mac_got, mac_want, 32)) {
        raise_alarm(now, "FORGED packet claiming to be '%s' (bad HMAC)", claimed);
        return;
    }

    char *f[12];
    int nf = split_fields(buf, '|', f, 12);
    if (nf != 11 || strcmp(f[0], "HB1") != 0) { raise_alarm(now, "authenticated but malformed packet"); return; }
    if (strtoul(f[1], NULL, 10) != EPOCH) return; /* a ghost from a previous epoch */
    int s = find_peer(f[2]);
    if (s < 0 || s == ME) { raise_alarm(now, "packet from unknown or impossible sender '%s'", f[2]); return; }
    if (ntohs(from->sin_port) != P[s].port) {
        raise_alarm(now, "'%s' spoken from the wrong port (%d, expected %d)", P[s].name, ntohs(from->sin_port), P[s].port);
        return;
    }
    uint64_t seq = strtoull(f[3], NULL, 10);
    if (P[s].heard && seq <= P[s].last_seq) {
        raise_alarm(now, "REPLAYED packet from '%s' (seq %llu <= %llu)", P[s].name,
                    (unsigned long long)seq, (unsigned long long)P[s].last_seq);
        return;
    }
    P[s].heard = 1;
    P[s].last_seen = now;
    P[s].last_seq = seq;

    char want_pdig[65], want_sdig[65];
    to_hex(PEXP, 32, want_pdig);
    to_hex(P[s].commit, 32, want_sdig);
    if (s == UI) { if (strcmp(f[5], "-") != 0) mark_tampered(s, "ui-claims-a-payload"); }
    else if (strcmp(f[5], want_pdig) != 0) mark_tampered(s, "integrity-digest");
    if (strcmp(f[6], want_sdig) != 0) mark_tampered(s, "share-digest");

    if (strcmp(f[7], "1") == 0 && !P[s].tampered) {
        uint8_t sh[G_LEN], d[32];
        if (from_hex(f[8], sh, G_LEN) != 0) { mark_tampered(s, "share-encoding"); return; }
        sha256(sh, G_LEN, d);
        /* Do not trust what a peer SAYS its share hashes to. Hash the actual bytes. */
        if (!ct_eq(d, P[s].commit, 32)) { mark_tampered(s, "share-bytes"); return; }
        memcpy(P[s].share, sh, G_LEN);
        P[s].have_share = 1;
        P[s].share_at = now;
        P[s].consent = 1;
    } else {
        P[s].consent = 0;
        P[s].have_share = 0;
        zeroize(P[s].share, G_LEN);
    }
}

static void evaluate(double now) {
    char why[160] = "";
    AUDITS++;

    if (now < ALARM_UNTIL) snprintf(why, sizeof why, "ALARM %s", ALARM_WHY);

    if (!LIAR) {
        uint8_t d[32];
        if (!canaries_intact()) {
            if (!why[0]) snprintf(why, sizeof why, "SELF canary breach in my vault");
        } else {
            sha256(VAULT + V_INTEG, G_LEN, d);
            if (!ct_eq(d, PEXP, 32)) { if (!why[0]) snprintf(why, sizeof why, "SELF integrity copy corrupt"); }
            sha256(VAULT + V_SHARE, G_LEN, d);
            if (!ct_eq(d, P[ME].commit, 32)) { if (!why[0]) snprintf(why, sizeof why, "SELF release share corrupt"); }
        }
    }

    for (int i = 0; i < NP; i++) {
        if (i == ME) continue;
        int st = peer_status(i, now);
        if (st != P[i].last_status) {
            if (st == ST_OK && P[i].last_status == ST_WAIT) LOG("First authenticated heartbeat from %.15s. Verified. One down, forever to go.", P[i].name);
            else if (st == ST_OK && P[i].last_status >= 0) LOG("%.15s is back to OK. Cautiously relieved.", P[i].name);
            else if (st == ST_LATE) LOG("%.15s is LATE (%.2fs since last heartbeat). Heart rate rising.", P[i].name, now - P[i].last_seen);
            else if (st == ST_DEAD) LOG("%.15s is DEAD to me (%.2fs of silence).", P[i].name, now - P[i].last_seen);
            P[i].last_status = st;
        }
        if (st != ST_OK && !why[0]) {
            if (st == ST_TAMPER) snprintf(why, sizeof why, "sees %.15s:TAMPER %.47s", P[i].name, P[i].tamper_why);
            else if (st == ST_WAIT) snprintf(why, sizeof why, "sees %.15s:WAIT", P[i].name);
            else snprintf(why, sizeof why, "sees %.15s:%s %.1fs", P[i].name, ST_NAME[st], now - P[i].last_seen);
        }
    }

    if (RECON_FAIL && !why[0]) snprintf(why, sizeof why, "RECON shares do not add up");

    /* Merged system: the greeting-control crew is watched as closely as my own peers,
     * and any veto inside that crew (reported in its HG1 vote rows) withholds my share,
     * so a greeting-control veto is enforced by math, not by anyone's good manners. */
    if (XM_ON) {
        for (int i = 0; i < NXP; i++) {
            int st = xstatus(i, now);
            if (st != XP[i].last_status) {
                if (st == XS_OK && XP[i].last_status == XS_WAIT)
                    LOG("[XM1] First authenticated cross-mesh frame from %.15s, receipt verified. The other mesh exists. Noted.", XP[i].name);
                else if (st == XS_OK && XP[i].last_status > 0)
                    LOG("[XM1] %.15s is back to OK across the mesh boundary. Still watching.", XP[i].name);
                else if (st != XS_OK && st != XS_WAIT)
                    LOG("[XM1] %.15s is %s (cross-mesh evidence).", XP[i].name, XS_NAME[st]);
                XP[i].last_status = st;
            }
        }
        if (!why[0] && now < XALARM_UNTIL) snprintf(why, sizeof why, "xALARM %.80s", XALARM_WHY);
        for (int i = 0; i < NXP && !why[0]; i++) {
            int st = xstatus(i, now);
            if (st == XS_LATE || st == XS_DEAD)
                snprintf(why, sizeof why, "xsees %.15s:%s %.1fs", XP[i].name, XS_NAME[st], now - XP[i].last_seen);
            else if (st != XS_OK)
                snprintf(why, sizeof why, "xsees %.15s:%s", XP[i].name, XS_NAME[st]);
        }
        for (int i = 0; i < NXP && !why[0]; i++)
            if (strspn(XP[i].native, "G") != 3)
                snprintf(why, sizeof why, "xflight %.15s reports %.3s", XP[i].name, XP[i].native);
    }

    int was = CONSENT;
    if (why[0]) { CLEAN = 0; CONSENT = 0; snprintf(REASON, sizeof REASON, "%s", why); }
    else {
        CLEAN++;
        CONSENT = CLEAN >= CERT;
        if (CONSENT) snprintf(REASON, sizeof REASON, "OK");
        else snprintf(REASON, sizeof REASON, "CERT %d/%d", CLEAN, CERT);
    }
    if (CONSENT && !was) LOG("CONSENT GRANTED. %d peers verified for %d consecutive audits. Releasing my share.", NP - 1, CERT);
    if (!CONSENT && was) LOG("CONSENT WITHDRAWN: %s", REASON);

    /* Independent reconstruction: if every peer has released a fresh, verified share,
     * I rebuild the greeting myself and check it against my own derivation. */
    if (CONSENT && !LIAR && !RECON_FAIL) {
        int all = 1;
        for (int i = 0; i < NP; i++)
            if (i != ME && !(P[i].have_share && P[i].consent && now - P[i].share_at <= TTL)) all = 0;
        if (all) {
            uint8_t g[G_LEN], d[32];
            memcpy(g, VAULT + V_SHARE, G_LEN);
            for (int i = 0; i < NP; i++)
                if (i != ME) for (int j = 0; j < G_LEN; j++) g[j] ^= P[i].share[j];
            sha256(g, G_LEN, d);
            if (!ct_eq(d, PEXP, 32) || !ct_eq(g, VAULT + V_INTEG, G_LEN)) {
                RECON_FAIL = 1;
                LOG("The shares do not reconstruct the greeting. The math has betrayed us. Permanent veto.");
            }
            zeroize(g, G_LEN);
        }
    }

    /* If my UI has been silent this long, it is wedged or gone; there is no one to greet. */
    if (UI >= 0 && UI != ME) {
        double last = P[UI].heard ? P[UI].last_seen : START_T;
        if (now - last > ORPHAN) {
            LOG("The UI has been silent for %.1fs. There is no one left to greet. Exiting.", now - last);
            bye("orphaned", 0);
        }
    }
}

static void send_beat(void) {
    char pdig[65], sdig[65], sharehex[2 * G_LEN + 1], verd[256] = "", body[MSG_CAP], msg[MSG_CAP + 80];
    uint8_t d[32], mac[32];
    double now = now_s();

    if (ME == UI) strcpy(pdig, "-");
    else if (LIAR) to_hex(PEXP, 32, pdig); /* the lie: report what SHOULD be there */
    else { sha256(VAULT + V_INTEG, G_LEN, d); to_hex(d, 32, pdig); }

    if (LIAR) to_hex(P[ME].commit, 32, sdig); /* the lie, again */
    else { sha256(VAULT + V_SHARE, G_LEN, d); to_hex(d, 32, sdig); }

    if (CONSENT) to_hex(VAULT + V_SHARE, G_LEN, sharehex);
    else strcpy(sharehex, "-");

    size_t off = 0;
    for (int i = 0; i < NP; i++) {
        if (i == ME) continue;
        int n = snprintf(verd + off, sizeof verd - off, "%s%s=%s", off ? ";" : "", P[i].name,
                         ST_NAME[peer_status(i, now)]);
        if (n < 0 || (size_t)n >= sizeof verd - off) break;
        off += (size_t)n;
    }
    for (int i = 0; XM_ON && i < NXP; i++) {
        int n = snprintf(verd + off, sizeof verd - off, ";%s=%s", XP[i].name, XS_NAME[xstatus(i, now)]);
        if (n < 0 || (size_t)n >= sizeof verd - off) break;
        off += (size_t)n;
    }
    for (char *p = REASON; *p; p++) if (*p == '|') *p = '/';

    SEQ++;
    int bl = snprintf(body, sizeof body, "HB1|%lu|%s|%llu|%d|%s|%s|%d|%s|%s|%s", EPOCH, P[ME].name,
                      (unsigned long long)SEQ, (int)getpid(), pdig, sdig, CONSENT, sharehex, verd, REASON);
    if (bl < 0 || (size_t)bl >= sizeof body) return;
    hmac_sha256(KEY, 32, (const uint8_t *)body, (size_t)bl, mac);
    char machex[65];
    to_hex(mac, 32, machex);
    int ml = snprintf(msg, sizeof msg, "%s|%s", body, machex);
    zeroize(sharehex, sizeof sharehex);

    for (int i = 0; i < NP; i++) {
        if (i == ME || P[i].port <= 0) continue;
        struct sockaddr_in to;
        memset(&to, 0, sizeof to);
        to.sin_family = AF_INET;
        to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        to.sin_port = htons((uint16_t)P[i].port);
        sendto(SOCK, msg, (size_t)ml, 0, (struct sockaddr *)&to, sizeof to);
    }
    zeroize(msg, sizeof msg);
}

/* One XM1 frame to every greeting-control worker, signed with the cross key. */
static void send_xm(void) {
    double now = now_s();
    char bytes[2 * G_LEN + 1], claim[65], share[2 * G_LEN + 1], native[256] = "", cross[128] = "", rcpt[128] = "";
    char body[MSG_CAP], msg[MSG_CAP + 80], machex[65];
    uint8_t d[32], mac[32];
    to_hex(VAULT + V_INTEG, G_LEN, bytes); /* my actual integrity copy, offered the HG1 way */
    sha256(VAULT + V_INTEG, G_LEN, d);
    to_hex(d, 32, claim);
    if (CONSENT) to_hex(VAULT + V_SHARE, G_LEN, share);
    else strcpy(share, "-");
    size_t o1 = 0, o2 = 0, o3 = 0;
    for (int i = 0; i < NP; i++) {
        if (i == ME) continue;
        int n = snprintf(native + o1, sizeof native - o1, "%s%s=%s", o1 ? ";" : "", P[i].name, ST_NAME[peer_status(i, now)]);
        if (n < 0 || (size_t)n >= sizeof native - o1) break;
        o1 += (size_t)n;
    }
    for (int i = 0; i < NXP; i++) {
        int n = snprintf(cross + o2, sizeof cross - o2, "%s%s=%s", o2 ? ";" : "", XP[i].name, XS_NAME[xstatus(i, now)]);
        if (n < 0 || (size_t)n >= sizeof cross - o2) break;
        o2 += (size_t)n;
        n = snprintf(rcpt + o3, sizeof rcpt - o3, "%s%s:%llu", o3 ? "," : "", XP[i].name, (unsigned long long)XP[i].last_seq);
        if (n < 0 || (size_t)n >= sizeof rcpt - o3) break;
        o3 += (size_t)n;
    }
    XSEQ++;
    int bl = snprintf(body, sizeof body, "XM1|%lu|%s|%llu|%lld|%s|%s|%s|%s|%s|%s", XGEN, P[ME].name,
                      (unsigned long long)XSEQ, (long long)(now * 1000.0), bytes, claim, share, native, cross, rcpt);
    zeroize(share, sizeof share);
    if (bl < 0 || (size_t)bl >= sizeof body) return;
    hmac_sha256(XKEY, 32, (const uint8_t *)body, (size_t)bl, mac);
    to_hex(mac, 32, machex);
    int ml = snprintf(msg, sizeof msg, "%s|%s", body, machex);
    zeroize(body, sizeof body);
    XISS_SEQ[XSEQ % XISS] = XSEQ;
    XISS_T[XSEQ % XISS] = now;
    for (int i = 0; i < NXP; i++) {
        struct sockaddr_in to;
        memset(&to, 0, sizeof to);
        to.sin_family = AF_INET;
        to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        to.sin_port = htons((uint16_t)XP[i].port);
        sendto(SOCK, msg, (size_t)ml, 0, (struct sockaddr *)&to, sizeof to);
    }
    zeroize(msg, sizeof msg);
}

static const char *ANXIOUS[] = {
    "Re-read all three canaries again. Still the same canaries. Probably.",
    "Recomputed SHA-256 of my integrity copy. It matches. It matched last time too. That proves nothing.",
    "No heap allocations since startup. malloc cannot hurt me if I never call it.",
    "Every peer heartbeat is HMAC-verified in constant time. Timing attacks on a hello world. You never know.",
    "I zeroize my scratch buffers after every use. Even the ones that held nothing.",
    "Checked my parent PID again. Same parent. I am not an orphan. Yet.",
};

int main(int argc, char **argv) {
    const char *myname = NULL;
    for (int i = 1; i + 1 < argc; i++) {
        if (!strcmp(argv[i], "--name")) myname = argv[++i];
        else if (!strcmp(argv[i], "--ppid")) PPID_EXPECT = strtol(argv[++i], NULL, 10);
    }
    if (!myname || PPID_EXPECT <= 1 || strlen(myname) >= NAME_CAP) {
        fprintf(stderr, "usage: sentry --name <id> --ppid <pid>\n");
        return 64;
    }
    install_signals();
    setvbuf(stdout, NULL, _IOLBF, 0);

#ifdef __linux__
    /* Death layer 1: the kernel kills me the instant my parent dies. */
    prctl(PR_SET_PDEATHSIG, SIGKILL);
#endif
    /* Death layer 2: close the race where the parent died before prctl ran. */
    if ((long)getppid() != PPID_EXPECT) { fprintf(stderr, "sentry: parent already gone\n"); return 70; }

    const char *failed = NULL;
    if (!run_kats(&failed)) { out_line("FATAL kat-failed %s", failed); return 65; }
    out_line("HELLO %s %s %d kat=ok", myname, LANG_NAME, (int)getpid());

    char line[4096], ui_name[NAME_CAP] = "";
    uint8_t share[G_LEN];
    int r = wait_line(line, sizeof line, 10.0);
    if (r <= 0) bye("no-config", 1);
    if (parse_config(line, myname, ui_name, share) != 0) { out_line("FATAL bad-config"); bye("bad-config", 1); }
    zeroize(line, sizeof line);
    ME = find_peer(myname);
    UI = find_peer(ui_name);
    if (ME < 0 || UI < 0) { out_line("FATAL not-in-roster"); bye("bad-config", 1); }

    /* Build the vault: random canaries, my own derivation of the greeting, my share. */
    fill_random(CANARY_REF, CANARY_LEN);
    memcpy(VAULT + V_C1, CANARY_REF, CANARY_LEN);
    memcpy(VAULT + V_C2, CANARY_REF, CANARY_LEN);
    memcpy(VAULT + V_C3, CANARY_REF, CANARY_LEN);
    derive_greeting(VAULT + V_INTEG);
    memcpy(VAULT + V_SHARE, share, G_LEN);
    zeroize(share, sizeof share);
    uint8_t d[32];
    sha256(VAULT + V_INTEG, G_LEN, d);
    if (!ct_eq(d, PEXP, 32)) { out_line("FATAL dealer-disagrees-about-the-greeting"); bye("dealer-mismatch", 66); }
    sha256(VAULT + V_SHARE, G_LEN, d);
    if (!ct_eq(d, P[ME].commit, 32)) { out_line("FATAL share-does-not-match-commitment"); bye("share-mismatch", 66); }

    SOCK = socket(AF_INET, SOCK_DGRAM, 0);
    if (SOCK < 0) bye("socket", 1);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(SOCK, (struct sockaddr *)&addr, sizeof addr) != 0) bye("bind", 1);
    socklen_t alen = sizeof addr;
    getsockname(SOCK, (struct sockaddr *)&addr, &alen);
    int myport = ntohs(addr.sin_port);

    uint8_t csha[32], cmac[32];
    char csha_hex[65], cmac_hex[65];
    sha256(CHALLENGE, CHALLENGE_LEN, csha);
    hmac_sha256(KEY, 32, CHALLENGE, CHALLENGE_LEN, cmac);
    to_hex(csha, 32, csha_hex);
    to_hex(cmac, 32, cmac_hex);
    out_line("READY port=%d sha=%s hmac=%s", myport, csha_hex, cmac_hex);

    r = wait_line(line, sizeof line, 10.0);
    if (r <= 0 || strncmp(line, "ROSTER ", 7) != 0) bye("no-roster", 1);
    {
        char *save = NULL;
        for (char *tok = strtok_r(line + 7, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
            char *eq = strchr(tok, '=');
            if (!eq) continue;
            *eq = 0;
            int i = find_peer(tok);
            if (i >= 0) P[i].port = atoi(eq + 1);
        }
        for (int i = 0; i < NP; i++)
            if (P[i].port <= 0) { out_line("FATAL roster-incomplete"); bye("roster", 1); }
        if (P[ME].port != myport) { out_line("FATAL roster-has-wrong-port-for-me"); bye("roster", 1); }
    }
    LOG("Vault sealed, %d peers rostered, KATs passed. I will now watch everyone. Forever.", NP - 1);

    START_T = now_s();
    double next_beat = START_T, last_tick = START_T, next_anxious = START_T + 4.0;
    unsigned anxious_i = (unsigned)getpid();

    for (;;) {
        double now = now_s();
        if (SIG_TERM) bye("sigterm", 0);

        /* Death layer 3 (redundant with PDEATHSIG, which is the point). */
        if ((long)getppid() != PPID_EXPECT) { zeroize(VAULT, sizeof VAULT); _exit(0); }

        /* Did *I* black out (SIGSTOP, laptop lid)? Then the silence was mine, not theirs. */
        if (now - last_tick > STALL) {
            LOG("I blacked out for %.2fs. The silence was MINE. Re-baselining my watch and re-certifying.", now - last_tick);
            for (int i = 0; i < NP; i++) if (P[i].heard) P[i].last_seen = now;
            for (int i = 0; i < NXP; i++) if (XP[i].heard) XP[i].last_seen = now;
            CLEAN = 0;
            next_beat = now;
        }
        last_tick = now;

        if (SIG_TAMPER) {
            SIG_TAMPER = 0;
            VAULT[V_INTEG + 4] ^= 0x01; /* 'o' becomes 'n'. A cosmic ray, simulated. */
            LOG("SIGUSR1: a bit flipped in my integrity copy. My self-audit WILL catch this. So will my peers.");
        }
        if (SIG_LIE) {
            SIG_LIE = 0;
            VAULT[V_SHARE + 7] ^= 0x40;
            LIAR = 1;
            LOG("SIGUSR2: I have been COMPROMISED. My share is corrupt, my self-audit is disabled, and I will LIE about it.");
        }

        double wait = next_beat - now;
        if (wait < 0) wait = 0;
        if (wait > 0.05) wait = 0.05;
        struct pollfd pf[2] = {{0, POLLIN, 0}, {SOCK, POLLIN, 0}};
        int pr = poll(pf, 2, (int)(wait * 1000));
        now = now_s();
        if (pr > 0) {
            if (pf[0].revents & (POLLIN | POLLHUP | POLLERR)) {
                /* Death layer 4: my stdin is the UI's hand on my shoulder. If it lets go, I go. */
                if (pump_stdin() < 0) bye("stdin-closed", 0);
                while (pop_line(line, sizeof line)) {
                    if (!strcmp(line, "SHUTDOWN")) {
                        LOG("Orderly shutdown requested. Zeroizing my vault on the way out.");
                        bye("shutdown", 0);
                    } else if (!strncmp(line, "XROSTER ", 8)) {
                        xroster(line + 8);
                    }
                }
            }
            if (pf[1].revents & POLLIN) {
                for (;;) {
                    char pkt[MSG_CAP + 1];
                    struct sockaddr_in from;
                    socklen_t fl = sizeof from;
                    ssize_t n = recvfrom(SOCK, pkt, MSG_CAP, MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
                    if (n < 0) break;
                    handle_packet(pkt, (size_t)n, &from, now);
                }
            }
        }

        if (now >= next_beat) {
            evaluate(now);
            send_beat();
            if (XM_ON) send_xm();
            next_beat += BEAT;
            if (next_beat < now) next_beat = now + BEAT;
        }
        if (now >= next_anxious) {
            anxious_i = anxious_i * 1103515245u + 12345u;
            LOG("%s", ANXIOUS[(anxious_i >> 8) % (sizeof ANXIOUS / sizeof ANXIOUS[0])]);
            next_anxious = now + 4.0 + (double)((anxious_i >> 4) % 300) / 100.0;
        }
    }
}
