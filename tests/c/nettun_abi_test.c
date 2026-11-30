/*
 * Copyright 2026 The Outline Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * C consumer of the nettun ABI, used by the Linux and Windows VM tests. Four modes:
 *
 *   nettun-abi-test socks5 HOST:PORT [tunnel-json]   built-in SOCKS5 transport
 *   nettun-abi-test callbacks [tunnel-json]          Dialers over the blocking callbacks:
 *                                                    plain protected sockets, direct
 *   nettun-abi-test packets [tunnel-json]            Packets transport over a socketpair;
 *                                                    a reflector thread answers ICMP echo
 *   nettun-abi-test handoff [tunnel-json]            DeviceHandoff; the reflector reads the
 *                                                    device fd itself
 *
 * `tunnel-json` is the config document, or `@path` to read it from a file. Events are
 * printed as "event: <json>" lines. SIGINT stops the tunnel cleanly, as does the
 * NETTUN_ABI_EXIT_AFTER environment variable (seconds) where signals cannot be sent.
 * On Windows only the first two modes exist: the other two need a descriptor.
 */

#define _GNU_SOURCE
#ifdef _WIN32
#  ifndef _WIN32_WINNT
#    define _WIN32_WINNT 0x0601
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
typedef SOCKET sock_t;
#  define SOCK_INVALID INVALID_SOCKET
#  define sock_close closesocket
#  define SEND_FLAGS 0
#  define SHUT_BOTH SD_BOTH
#else
#  include <arpa/inet.h>
#  include <errno.h>
#  include <netinet/in.h>
#  include <poll.h>
#  include <pthread.h>
#  include <sys/socket.h>
#  include <unistd.h>
typedef int sock_t;
#  define SOCK_INVALID (-1)
#  define sock_close close
#  define SEND_FLAGS MSG_NOSIGNAL
#  define SHUT_BOTH SHUT_RDWR
#endif
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "nettun.h"

static int last_socket_error(void) {
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

/* Report a failed protect with nettun's message, or a failed socket call with the
 * OS error; the relay only sees "the host returned 0". */
static void report(const char *what, char *nettun_err) {
    if (nettun_err) {
        fprintf(stderr, "%s: %s\n", what, nettun_err);
        nettun_string_free(nettun_err);
    } else {
        fprintf(stderr, "%s: error %d\n", what, last_socket_error());
    }
}

/* ---- Blocking-callback dialers: a "direct" transport on protected sockets ---- */

/* The tunnel pointer is filled after nettun_new; callbacks only run after start. */
static nettun_tunnel *cb_tunnel = NULL;

/* "1.2.3.4:80" or "[::1]:80" into a sockaddr; returns its length or 0. */
static socklen_t parse_addr(const char *s, struct sockaddr_storage *out) {
    char host[64];
    const char *colon;
    memset(out, 0, sizeof *out);
    if (s[0] == '[') {
        const char *end = strchr(s, ']');
        if (!end || end - s - 1 >= (long)sizeof host || end[1] != ':') return 0;
        memcpy(host, s + 1, (size_t)(end - s - 1));
        host[end - s - 1] = 0;
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)out;
        a->sin6_family = AF_INET6;
        a->sin6_port = htons((uint16_t)atoi(end + 2));
        return inet_pton(AF_INET6, host, &a->sin6_addr) == 1 ? sizeof *a : 0;
    }
    colon = strrchr(s, ':');
    if (!colon || colon - s >= (long)sizeof host) return 0;
    memcpy(host, s, (size_t)(colon - s));
    host[colon - s] = 0;
    struct sockaddr_in *a = (struct sockaddr_in *)out;
    a->sin_family = AF_INET;
    a->sin_port = htons((uint16_t)atoi(colon + 1));
    return inet_pton(AF_INET, host, &a->sin_addr) == 1 ? sizeof *a : 0;
}

static void format_addr(const struct sockaddr_storage *sa, char *out, size_t len) {
    char host[INET6_ADDRSTRLEN];
    if (sa->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)sa;
        inet_ntop(AF_INET6, &a->sin6_addr, host, sizeof host);
        snprintf(out, len, "[%s]:%u", host, ntohs(a->sin6_port));
    } else {
        const struct sockaddr_in *a = (const struct sockaddr_in *)sa;
        inet_ntop(AF_INET, &a->sin_addr, host, sizeof host);
        snprintf(out, len, "%s:%u", host, ntohs(a->sin_port));
    }
}

/* Handles are fd + 1 so that 0 stays "failure". */
static uint64_t cb_open_stream(void *ud, const char *address) {
    (void)ud;
    struct sockaddr_storage sa;
    socklen_t salen = parse_addr(address, &sa);
    if (!salen) return 0;
    fprintf(stderr, "dial %s\n", address);
    sock_t fd = socket(sa.ss_family, SOCK_STREAM, 0);
    if (fd == SOCK_INVALID) { report("socket", NULL); return 0; }
    char *perr = NULL;
    /* The destination lets Windows pick the interface that routes to it. */
    if (nettun_protect_socket(cb_tunnel, (int64_t)fd, address, &perr) != NETTUN_ERROR_CODE_OK) {
        report("protect", perr);
        sock_close(fd);
        return 0;
    }
    fprintf(stderr, "dial %s: protected\n", address);
    if (connect(fd, (struct sockaddr *)&sa, salen) != 0) {
        report("connect", NULL);
        sock_close(fd);
        return 0;
    }
    fprintf(stderr, "dial %s: connected\n", address);
    return (uint64_t)fd + 1;
}

static ptrdiff_t cb_read_stream(void *ud, uint64_t h, uint8_t *buf, size_t len) {
    (void)ud;
    ptrdiff_t n = (ptrdiff_t)recv((sock_t)(h - 1), (char *)buf, (int)len, 0);
    return n < 0 ? -1 : n;
}

static ptrdiff_t cb_write_stream(void *ud, uint64_t h, const uint8_t *buf, size_t len) {
    (void)ud;
    ptrdiff_t n = (ptrdiff_t)send((sock_t)(h - 1), (const char *)buf, (int)len, SEND_FLAGS);
    return n < 0 ? -1 : n;
}

static void cb_close(void *ud, uint64_t h) {
    (void)ud;
    shutdown((sock_t)(h - 1), SHUT_BOTH); /* unblocks a pending recv, as the ABI requires */
    sock_close((sock_t)(h - 1));
}

static uint64_t cb_open_packet(void *ud) {
    (void)ud;
    sock_t fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == SOCK_INVALID) { report("socket", NULL); return 0; }
    char *perr = NULL;
    /* No single peer: NULL, the default route's interface. */
    if (nettun_protect_socket(cb_tunnel, (int64_t)fd, NULL, &perr) != NETTUN_ERROR_CODE_OK) {
        report("protect", perr);
        sock_close(fd);
        return 0;
    }
    return (uint64_t)fd + 1;
}

static ptrdiff_t cb_send_packet_to(void *ud, uint64_t h, const uint8_t *buf, size_t len,
                                   const char *address) {
    (void)ud;
    struct sockaddr_storage sa;
    socklen_t salen = parse_addr(address, &sa);
    if (!salen) return -1;
    ptrdiff_t n = (ptrdiff_t)sendto((sock_t)(h - 1), (const char *)buf, (int)len, 0,
                                    (struct sockaddr *)&sa, salen);
    return n < 0 ? -1 : n;
}

static ptrdiff_t cb_recv_packet_from(void *ud, uint64_t h, uint8_t *buf, size_t len,
                                     char *address, size_t address_len) {
    (void)ud;
    struct sockaddr_storage sa;
    socklen_t salen = sizeof sa;
    ptrdiff_t n = (ptrdiff_t)recvfrom((sock_t)(h - 1), (char *)buf, (int)len, 0,
                                      (struct sockaddr *)&sa, &salen);
    if (n < 0) return -1;
    format_addr(&sa, address, address_len);
    return n;
}

static volatile sig_atomic_t stop_requested = 0;
static void on_sigint(int sig) { (void)sig; stop_requested = 1; }

static void on_event(void *ud, const char *json) {
    (void)ud;
    printf("event: %s\n", json);
    fflush(stdout);
}

#ifndef _WIN32
/* ---- IPv4 reflector: swap addresses, turn ICMP echo requests into replies ---- */

static uint16_t csum16(const uint8_t *data, size_t len, uint32_t acc) {
    for (size_t i = 0; i + 1 < len; i += 2) acc += (uint32_t)(data[i] << 8 | data[i + 1]);
    if (len & 1) acc += (uint32_t)(data[len - 1] << 8);
    while (acc >> 16) acc = (acc & 0xffff) + (acc >> 16);
    return (uint16_t)~acc;
}

/* Returns 1 if the packet was rewritten into a reply, 0 to drop it. */
static int reflect(uint8_t *p, size_t len) {
    if (len < 20 || (p[0] >> 4) != 4) return 0;
    size_t ihl = (size_t)(p[0] & 0x0f) * 4;
    if (len < ihl) return 0;
    uint8_t tmp[4];
    memcpy(tmp, p + 12, 4);
    memcpy(p + 12, p + 16, 4);
    memcpy(p + 16, tmp, 4);
    if (p[9] == 1 && len >= ihl + 8 && p[ihl] == 8) { /* ICMP echo request */
        p[ihl] = 0;                                        /* echo reply */
        p[ihl + 2] = p[ihl + 3] = 0;
        uint16_t c = csum16(p + ihl, len - ihl, 0);
        p[ihl + 2] = (uint8_t)(c >> 8);
        p[ihl + 3] = (uint8_t)c;
        return 1;
    }
    return 0; /* only ping is reflected; TCP/UDP would need a real peer */
}

struct reflector {
    int fd;
    volatile int running;
    pthread_t thread;
};

static void *reflector_main(void *arg) {
    struct reflector *r = arg;
    uint8_t buf[65536];
    while (r->running) {
        struct pollfd pfd = { .fd = r->fd, .events = POLLIN };
        int rc = poll(&pfd, 1, 200);
        if (rc <= 0) continue;
        ssize_t n = read(r->fd, buf, sizeof buf);
        if (n <= 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            break;
        }
        if (reflect(buf, (size_t)n) && write(r->fd, buf, (size_t)n) < 0) break;
    }
    return NULL;
}

static void reflector_start(struct reflector *r, int fd) {
    r->fd = fd;
    r->running = 1;
    pthread_create(&r->thread, NULL, reflector_main, r);
}

static void reflector_stop(struct reflector *r) {
    if (!r->running) return;
    r->running = 0;
    pthread_join(r->thread, NULL);
}

/* ---- DeviceHandoff callbacks ---- */

static int32_t attach_device(void *ud, int64_t fd) {
    printf("attach: fd=%lld\n", (long long)fd);
    fflush(stdout);
    reflector_start(ud, (int)fd);
    return 0;
}

static void detach_device(void *ud) {
    printf("detach\n");
    fflush(stdout);
    reflector_stop(ud);
}

#endif /* !_WIN32 */

static void release_noop(void *ud) { (void)ud; }

/* `@path` reads the config from a file (JSON on a Windows command line is painful). */
static const char *read_config(const char *arg) {
    if (!arg || arg[0] != '@') return arg;
    FILE *f = fopen(arg + 1, "rb");
    if (!f) { perror(arg + 1); exit(2); }
    char *buf = malloc(65536);
    size_t n = fread(buf, 1, 65535, f);
    fclose(f);
    buf[n] = 0;
    return buf;
}

static void sleep_ms(unsigned ms) {
#ifdef _WIN32
    Sleep(ms);
#else
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000 * 1000 };
    nanosleep(&ts, NULL);
#endif
}

static int fail(const char *what, char *err) {
    fprintf(stderr, "%s failed: %s\n", what, err ? err : "(no detail)");
    nettun_string_free(err);
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s socks5 HOST:PORT [json] | callbacks [json] | packets [json] | handoff [json]\n", argv[0]);
        return 2;
    }
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { fprintf(stderr, "WSAStartup failed\n"); return 1; }
#endif
    nettun_init_logging("debug");
    printf("version: %s\n", nettun_version());

    const char *mode = argv[1];
    const char *config = NULL;
    char *err = NULL;
    nettun_transport t;
    memset(&t, 0, sizeof t);
    t.packet_fd = -1;
#ifndef _WIN32
    struct reflector refl = { .fd = -1, .running = 0 };
    int pair[2] = { -1, -1 };
#endif

    if (strcmp(mode, "socks5") == 0) {
        if (argc < 3) return 2;
        config = read_config(argc > 3 ? argv[3] : NULL);
        if (nettun_transport_socks5(argv[2], NULL, NULL, &t, &err) != NETTUN_ERROR_CODE_OK)
            return fail("nettun_transport_socks5", err);
    } else if (strcmp(mode, "callbacks") == 0) {
        config = read_config(argc > 2 ? argv[2] : NULL);
        t.kind = NETTUN_TRANSPORT_KIND_DIALERS;
        t.release = release_noop;
        t.open_stream = cb_open_stream;
        t.read_stream = cb_read_stream;
        t.write_stream = cb_write_stream;
        t.close_stream = cb_close;
        t.open_packet = cb_open_packet;
        t.send_packet_to = cb_send_packet_to;
        t.recv_packet_from = cb_recv_packet_from;
        t.close_packet = cb_close;
        /* nonblocking stays false: this exercises the blocking shape. */
#ifndef _WIN32
    } else if (strcmp(mode, "packets") == 0) {
        config = read_config(argc > 2 ? argv[2] : NULL);
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) != 0) { perror("socketpair"); return 1; }
        t.kind = NETTUN_TRANSPORT_KIND_PACKETS;
        t.packet_fd = pair[0];
        t.release = release_noop;
        reflector_start(&refl, pair[1]);
    } else if (strcmp(mode, "handoff") == 0) {
        config = read_config(argc > 2 ? argv[2] : NULL);
        t.kind = NETTUN_TRANSPORT_KIND_DEVICE_HANDOFF;
        t.user_data = &refl;
        t.attach_device = attach_device;
        t.detach_device = detach_device;
        t.release = release_noop;
#endif
    } else {
        fprintf(stderr, "mode %s is not available on this platform\n", mode);
        return 2;
    }

    nettun_tunnel *tun = nettun_new(config, &t, on_event, NULL, &err);
    if (!tun) return fail("nettun_new", err);
    cb_tunnel = tun;
    if (nettun_start(tun, &err) != NETTUN_ERROR_CODE_OK) {
        int rc = fail("nettun_start", err);
        nettun_free(tun);
        return rc;
    }
    printf("started\n");
    fflush(stdout);

    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);
    const char *exit_after = getenv("NETTUN_ABI_EXIT_AFTER");
    long remaining_ms = exit_after ? atol(exit_after) * 1000 : -1;
    while (!stop_requested) {
        sleep_ms(200);
        if (remaining_ms >= 0 && (remaining_ms -= 200) <= 0) break;
    }

    char *status = nettun_status_json(tun);
    printf("status: %s\n", status ? status : "(null)");
    nettun_string_free(status);
    if (nettun_stop(tun, &err) != NETTUN_ERROR_CODE_OK) fail("nettun_stop", err);
    nettun_free(tun);
#ifndef _WIN32
    reflector_stop(&refl);
    if (pair[1] >= 0) close(pair[1]); /* pair[0] was owned and closed by nettun */
#endif
    printf("stopped\n");
    return 0;
}
