/* CyberSift - TCP connect port scanning and service banners. SPDX-License-Identifier: MIT */
#include "modules/network.h"
#include "utils.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define SCAN_BATCH 256

static int resolve_first(const char *host, struct sockaddr_storage *ss,
                         socklen_t *slen)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0)
        return -1;
    int rc = -1;
    /* Prefer IPv4 to keep scans predictable on dual-stack hosts. */
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        if (ai->ai_family != AF_INET)
            continue;
        memcpy(ss, ai->ai_addr, ai->ai_addrlen);
        *slen = ai->ai_addrlen;
        rc = 0;
        break;
    }
    if (rc != 0) {
        for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            memcpy(ss, ai->ai_addr, ai->ai_addrlen);
            *slen = ai->ai_addrlen;
            rc = 0;
            break;
        }
    }
    freeaddrinfo(res);
    return rc;
}

int cs_net_scan_host(const char *host, const bool *map, bool *results,
                     int maxport, int timeout_ms)
{
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    if (resolve_first(host, &ss, &slen) != 0)
        return -1;

    int *ports = malloc(sizeof(int) * 65536);
    if (!ports)
        return -1;
    size_t nports = 0;
    for (int p = 1; p <= maxport; p++)
        if (map[p])
            ports[nports++] = p;

    for (size_t base = 0; base < nports; base += SCAN_BATCH) {
        size_t end = base + SCAN_BATCH;
        if (end > nports)
            end = nports;
        struct pollfd pfds[SCAN_BATCH];
        int pnum[SCAN_BATCH];
        size_t nb = 0;
        for (size_t i = base; i < end; i++) {
            int fd = socket(ss.ss_family,
                            SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
            if (fd < 0)
                continue;
            struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
            sin->sin_port = htons((uint16_t)ports[i]);
            (void)connect(fd, (struct sockaddr *)&ss, slen);
            pfds[nb].fd = fd;
            pfds[nb].events = POLLOUT;
            pfds[nb].revents = 0;
            pnum[nb] = ports[i];
            nb++;
        }
        int64_t deadline = cs_now_ms() + timeout_ms;
        size_t done = 0;
        while (done < nb) {
            int64_t remain = deadline - cs_now_ms();
            if (remain <= 0)
                break;
            int pr = poll(pfds, (nfds_t)nb, (int)remain);
            if (pr < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            if (pr == 0)
                break;
            for (size_t k = 0; k < nb; k++) {
                if (pfds[k].fd < 0)
                    continue;
                if (!(pfds[k].revents & (POLLOUT | POLLERR | POLLHUP)))
                    continue;
                int soerr = 0;
                socklen_t sl = sizeof soerr;
                if (getsockopt(pfds[k].fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) ==
                        0 &&
                    soerr == 0)
                    results[pnum[k]] = true;
                close(pfds[k].fd);
                pfds[k].fd = -1;
                done++;
            }
        }
        for (size_t k = 0; k < nb; k++)
            if (pfds[k].fd >= 0)
                close(pfds[k].fd);
    }
    free(ports);
    return 0;
}

int cs_net_grab_banner(const char *host, int port, char *buf, size_t len,
                       int timeout_sec)
{
    if (!buf || len < 2)
        return 0;
    buf[0] = '\0';
    int fd = cs_connect_to(host, port, timeout_sec);
    if (fd < 0)
        return 0;
    struct timeval tv = {timeout_sec > 0 ? timeout_sec : 2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    const char *probe = NULL;
    if (port == 80 || port == 8000 || port == 8080 || port == 8888 ||
        port == 3000 || port == 5000)
        probe = "HEAD / HTTP/1.0\r\nHost: probe\r\nUser-Agent: CyberSift\r\n\r\n";
    else if (port == 443 || port == 8443)
        probe = NULL; /* TLS servers stay silent until a handshake */
    if (probe) {
        ssize_t w = send(fd, probe, strlen(probe), MSG_NOSIGNAL);
        (void)w;
    }
    ssize_t r = recv(fd, buf, len - 1, 0);
    close(fd);
    if (r <= 0)
        return 0;
    buf[r] = '\0';
    for (ssize_t i = 0; i < r; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c == '\r' || c == '\n' || c == '\t')
            buf[i] = ' ';
        else if (c < 0x20 || c > 0x7e)
            buf[i] = '.';
    }
    cs_trim(buf);
    return (int)strlen(buf);
}

static bool risky_open_port(int port)
{
    switch (port) {
    case 21: case 23: case 111: case 135: case 139: case 445: case 512:
    case 513: case 514: case 2049: case 2375: case 3306: case 5432:
    case 5900: case 6379: case 9200: case 11211: case 27017:
        return true;
    default:
        return false;
    }
}

static void build_default_map(bool *map)
{
    /* Well-known ports plus a curated set of common high ports. */
    for (int p = 1; p <= 1024; p++)
        map[p] = true;
    static const int extra[] = {1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389,
                                4444, 5000, 5432, 5601, 5900, 6379, 6443, 8000,
                                8080, 8443, 8888, 9000, 9090, 9200, 9300,
                                11211, 27017, 50000, 0};
    for (size_t i = 0; extra[i]; i++)
        map[extra[i]] = true;
}

int cs_cmd_net_ports(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    if (npos < 1) {
        cs_error(ctx, "usage: cybersift network ports HOST [--ports SPEC]");
        return CS_EXIT_USAGE;
    }
    const char *host = pos[0];
    bool *map = calloc(65536, sizeof(bool));
    bool *results = calloc(65536, sizeof(bool));
    if (!map || !results) {
        cs_error(ctx, "out of memory");
        free(map);
        free(results);
        return CS_EXIT_ERROR;
    }
    if (opt->all) {
        for (int p = 1; p <= 65535; p++)
            map[p] = true;
    } else if (opt->ports) {
        if (!cs_parse_port_spec(opt->ports, map, 65535)) {
            cs_error(ctx, "invalid --ports specification: %s", opt->ports);
            free(map);
            free(results);
            return CS_EXIT_USAGE;
        }
    } else {
        build_default_map(map);
    }

    int timeout_ms = (opt->timeout >= 10 ? 2 : opt->timeout) * 1000;
    if (timeout_ms <= 0)
        timeout_ms = 2000;
    if (!ctx->json && !cs_confirm(ctx,
            "Port scanning sends TCP connections to the target. "
            "Only scan systems you are authorized to test. Continue?")) {
        free(map);
        free(results);
        return CS_EXIT_DENIED;
    }

    int rc = cs_net_scan_host(host, map, results, 65535, timeout_ms);
    if (rc != 0) {
        cs_error(ctx, "cannot resolve or reach host: %s", host);
        free(map);
        free(results);
        return CS_EXIT_ERROR;
    }

    cs_findings findings;
    cs_findings_init(&findings);
    size_t open = 0;
    for (int p = 1; p <= 65535; p++) {
        if (!results[p])
            continue;
        open++;
        if (risky_open_port(p)) {
            char detail[256];
            snprintf(detail, sizeof detail, "%s:%d (%s) is reachable", host, p,
                     cs_service_for_port(p));
            cs_findings_add(&findings, CS_SEV_MEDIUM,
                            "Potentially risky service exposed", detail,
                            "Restrict access with a firewall or bind the "
                            "service to localhost if it is not required.",
                            NULL);
        }
    }

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "network");
        cs_json_str(ctx, "command", "ports");
        cs_json_str(ctx, "host", host);
        cs_json_int(ctx, "open_ports", (long long)open);
        cs_json_arr_begin(ctx, "ports");
        for (int p = 1; p <= 65535; p++) {
            if (!results[p])
                continue;
            cs_json_obj_begin(ctx, NULL);
            cs_json_int(ctx, "port", p);
            cs_json_str(ctx, "service", cs_service_for_port(p));
            cs_json_obj_end(ctx);
        }
        cs_json_arr_end(ctx);
        cs_findings_json(ctx, &findings, "findings");
        cs_findings_summary_json(ctx, &findings, "summary");
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_section(ctx, "TCP port scan: %s", host);
        if (open == 0) {
            cs_info(ctx, "No open TCP ports found in the scanned range");
        } else {
            cs_print(ctx, "  %s%-8s %s%s\n", cs_color(ctx, CS_C_BOLD), "PORT",
                     "SERVICE", cs_color(ctx, CS_C_RESET));
            for (int p = 1; p <= 65535; p++)
                if (results[p])
                    cs_print(ctx, "  %-8d %s\n", p, cs_service_for_port(p));
        }
        cs_findings_print(ctx, &findings, "Scan findings");
        cs_findings_summary(ctx, &findings);
    }
    cs_findings_free(&findings);
    free(map);
    free(results);
    return CS_EXIT_OK;
}
