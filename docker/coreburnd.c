/*
 * coreburnd -- Fenwick Systems legacy field-logging daemon, beginner
 * tier. Same classic stack buffer overflow as the noob tier, but this
 * build adds NX (no executable stack) -- shellcode-on-the-stack from
 * the noob tier no longer runs. The intended fix is ret2libc: this
 * binary is still non-PIE (its own load address is fixed), so no
 * runtime leak is needed at all -- every address you need (a
 * `pop rdi; ret` gadget, a ready-made interactive-shell command
 * string, and system()'s PLT stub) is readable straight off the
 * downloaded binary with objdump/strings. That's also why there's no
 * LEAK command on this tier -- it would hand over something the
 * challenge doesn't actually need you to have.
 *
 * Flags 1-2 are free recon (banner + `strings` on the downloaded
 * binary). Flag 3 is the same RIP-control checkpoint as the noob
 * tier -- send padding + a known marker, confirm the crash lands
 * exactly where you calculated. Flag 4 fires once a real shell is
 * spawned via a working ret2libc chain. Flags 5-10 are the OS-level
 * foothold chain reached from that shell.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <ucontext.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

#define PORT 7602
#define RIP_MARKER 0x0000414141414141ULL /* canonical: top 2 bytes zeroed, or a GP-fault (non-canonical) never updates RIP to the target at all */

static const char *DEBUG_BUILD_TAG = "DBG_BUILD=HLC{XXXXXXXXXX}";

/* A ready-made interactive-shell command, discoverable with `strings`
 * on the downloaded binary. Redirects the spawned shell's stdio onto
 * fd 4 -- this service's accept()ed client socket, same fd every
 * connection gets (0/1/2 standard, 3 the listening socket, 4 the
 * first/only fd accept() hands back per-connection). No dup2 ROP
 * stage needed because of that fixed fd number. */
static const char *SHELL_CMD = "/bin/sh -i <&4 >&4 2>&4";

static char CTF_SECRET[256];
static char BOX_ID[128] = "coreburn-beginner-retlibc";
static char FLAG_PREFIX[16] = "HLC";
static int g_client_fd = -1;

static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "%s{%.10s}", FLAG_PREFIX, hex);
}

static void send_line(int fd, const char *s) { write(fd, s, strlen(s)); }

/* Fires on SIGSEGV. If the faulting RIP is exactly our well-known
 * marker, the attacker proved precise control over the return address
 * -- reward flag 3 directly over the still-open client fd, then exit
 * so the parent can reap us and keep serving new connections. */
static void segv_handler(int sig, siginfo_t *info, void *ucontext_v) {
    (void)sig; (void)info;
    ucontext_t *uc = (ucontext_t *)ucontext_v;
    unsigned long long rip = (unsigned long long)uc->uc_mcontext.gregs[REG_RIP];
    if (rip == RIP_MARKER && g_client_fd >= 0) {
        char f3[64];
        hlc_flag(3, f3, sizeof(f3));
        char msg[128];
        snprintf(msg, sizeof(msg), "CHECKPOINT: RIP control confirmed. Flag 3: %s\n", f3);
        send_line(g_client_fd, msg);
    }
    _exit(139); /* 128+SIGSEGV, same as an unhandled crash would report */
}

/* A convenient `pop rdi; ret` gadget -- handed to you deliberately,
 * same honesty-over-busywork call as every other tier's documented
 * shortcut (the noob tier's LEAK command, this tier's lack of one).
 * Finding *a* usable gadget in a real binary is its own skill; this
 * tier is about the ROP-chain construction and the ret2libc idea
 * itself, so one is provided outright rather than making you go
 * hunting through libc or CRT startup code for one. */
__attribute__((naked)) static void pop_rdi_gadget(void) {
    __asm__(
        "pop %rdi\n\t"
        "ret\n\t"
    );
}

/* Never actually called -- its only purpose is to force the linker to
 * keep a system() PLT/GOT entry in this binary (an external symbol
 * that's never referenced anywhere gets no PLT stub at all). The
 * getenv() check can never be true in any real deployment. */
static void __attribute__((used)) keep_system_symbol(void) {
    if (getenv("NEVER_SET_THIS_COREBURN_BEGINNER_SENTINEL")) system("/bin/true");
}

/* The vulnerable function: an unbounded copy into a fixed 64-byte
 * stack buffer. No length check against sizeof(name) anywhere -- this
 * is the entire bug. NX means a shellcode-on-the-stack payload like
 * the noob tier's won't execute; overwrite the return address with
 * pop_rdi_gadget, then SHELL_CMD's address, then system@plt instead. */
static void vuln_echo(const char *data, size_t len) {
    char name[64];
    memcpy(name, data, len); /* VULN: len is attacker-controlled, no bound check */
    send_line(g_client_fd, "echo: ");
    write(g_client_fd, name, len < 64 ? len : 64);
    send_line(g_client_fd, "\n");
}

/* Reads exactly `want` bytes (looping over short reads -- a single
 * read() on a TCP socket is not guaranteed to return everything a
 * peer sent in one write(), especially once payloads get past a few
 * dozen bytes). Returns 0 on success, -1 if the peer closes early. */
static int readn(int fd, char *out, size_t want) {
    size_t got = 0;
    while (got < want) {
        ssize_t n = read(fd, out + got, want - got);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

/* Reads one byte at a time until `stop` is seen (included in the
 * result) or `cap` bytes have been buffered. Small-scale and
 * inefficient, but this server only ever handles one line of command
 * framing at a time, so simplicity wins over throughput here. */
static ssize_t read_until(int fd, char *out, size_t cap, char stop) {
    size_t i = 0;
    while (i + 1 < cap) {
        ssize_t n = read(fd, out + i, 1);
        if (n <= 0) return -1;
        i++;
        if (out[i - 1] == stop) break;
    }
    out[i] = '\0';
    return (ssize_t)i;
}

static void handle_client(int fd) {
    g_client_fd = fd;

    struct sigaction sa = {0};
    sa.sa_sigaction = segv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);

    char f1[64];
    hlc_flag(1, f1, sizeof(f1));

    char banner[640];
    snprintf(banner, sizeof(banner),
        "=== FENWICK SYSTEMS coreburnd (beginner/retlibc build) ===\n"
        "Recon flag: %s\n"
        "NX is on this build (no canary, no PIE). Challenge binary: GET /coreburnd on the file port.\n"
        "Commands: HELP, ECHO <len>\\n<len raw bytes>\n",
        f1);
    send_line(fd, banner);

    char line[64];
    static char payload[8192];
    for (;;) {
        /* Every command is one newline-terminated header line. ECHO's
         * payload is framed by an explicit byte count read separately
         * via readn() -- never by scanning for a delimiter inside
         * attacker-controlled bytes, and never assumed to arrive in
         * the same read() as the header (a single read() on a TCP
         * socket is not a message boundary). */
        ssize_t n = read_until(fd, line, sizeof(line), '\n');
        if (n <= 0) break;
        while (n > 0 && (line[n-1] == '\n' || line[n-1] == '\r')) line[--n] = '\0';

        if (strncmp(line, "HELP", 4) == 0) {
            send_line(fd, "ECHO <len> followed by exactly <len> raw bytes (no header framing inside the payload itself).\n"
                          "No LEAK command on this tier -- everything you need is static in the downloaded binary.\n");
        } else if (strncmp(line, "ECHO ", 5) == 0) {
            long want = atol(line + 5);
            if (want <= 0 || (size_t)want > sizeof(payload)) { send_line(fd, "ERR bad length\n"); continue; }
            if (readn(fd, payload, (size_t)want) < 0) break;
            vuln_echo(payload, (size_t)want);
        } else {
            send_line(fd, "ERR unknown command\n");
        }
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    const char *prefix = getenv("FLAG_PREFIX");
    if (prefix) snprintf(FLAG_PREFIX, sizeof(FLAG_PREFIX), "%s", prefix);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);
    fprintf(stderr, "shell cmd: %s\n", SHELL_CMD); /* keeps the string + gadget referenced/unreachable-call reachable from main's own frame */

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "coreburnd listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}
