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
 * C consumer of the nettun ABI, used by the VM test. Three modes:
 *
 *   nettun-abi-test socks5 HOST:PORT [tunnel-json]   built-in SOCKS5 transport
 *   nettun-abi-test packets [tunnel-json]            Packets transport over a socketpair;
 *                                                    a reflector thread answers ICMP echo
 *   nettun-abi-test handoff [tunnel-json]            DeviceHandoff; the reflector reads the
 *                                                    device fd itself
 *
 * Events are printed as "event: <json>" lines. SIGINT stops the tunnel cleanly.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "nettun.h"

static volatile sig_atomic_t stop_requested = 0;
static void on_sigint(int sig) { (void)sig; stop_requested = 1; }

static void on_event(void *ud, const char *json) {
    (void)ud;
    printf("event: %s\n", json);
    fflush(stdout);
}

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

static void release_noop(void *ud) { (void)ud; }

static int fail(const char *what, char *err) {
    fprintf(stderr, "%s failed: %s\n", what, err ? err : "(no detail)");
    nettun_string_free(err);
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s socks5 HOST:PORT [json] | packets [json] | handoff [json]\n", argv[0]);
        return 2;
    }
    nettun_init_logging("debug");
    printf("version: %s\n", nettun_version());

    const char *mode = argv[1];
    const char *config = NULL;
    char *err = NULL;
    nettun_transport t;
    memset(&t, 0, sizeof t);
    t.packet_fd = -1;
    struct reflector refl = { .fd = -1, .running = 0 };
    int pair[2] = { -1, -1 };

    if (strcmp(mode, "socks5") == 0) {
        if (argc < 3) return 2;
        config = argc > 3 ? argv[3] : NULL;
        if (nettun_transport_socks5(argv[2], NULL, NULL, &t, &err) != NETTUN_ERROR_CODE_OK)
            return fail("nettun_transport_socks5", err);
    } else if (strcmp(mode, "packets") == 0) {
        config = argc > 2 ? argv[2] : NULL;
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) != 0) { perror("socketpair"); return 1; }
        t.kind = NETTUN_TRANSPORT_KIND_PACKETS;
        t.packet_fd = pair[0];
        t.release = release_noop;
        reflector_start(&refl, pair[1]);
    } else if (strcmp(mode, "handoff") == 0) {
        config = argc > 2 ? argv[2] : NULL;
        t.kind = NETTUN_TRANSPORT_KIND_DEVICE_HANDOFF;
        t.user_data = &refl;
        t.attach_device = attach_device;
        t.detach_device = detach_device;
        t.release = release_noop;
    } else {
        return 2;
    }

    nettun_tunnel *tun = nettun_new(config, &t, on_event, NULL, &err);
    if (!tun) return fail("nettun_new", err);
    if (nettun_start(tun, &err) != NETTUN_ERROR_CODE_OK) {
        int rc = fail("nettun_start", err);
        nettun_free(tun);
        return rc;
    }
    printf("started\n");
    fflush(stdout);

    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);
    while (!stop_requested) {
        struct timespec ts = { 0, 200 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }

    char *status = nettun_status_json(tun);
    printf("status: %s\n", status ? status : "(null)");
    nettun_string_free(status);
    if (nettun_stop(tun, &err) != NETTUN_ERROR_CODE_OK) fail("nettun_stop", err);
    nettun_free(tun);
    reflector_stop(&refl);
    if (pair[1] >= 0) close(pair[1]); /* pair[0] was owned and closed by nettun */
    printf("stopped\n");
    return 0;
}
