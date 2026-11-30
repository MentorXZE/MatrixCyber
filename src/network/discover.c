/* CyberSift - local network discovery (ARP + TCP probes). SPDX-License-Identifier: MIT */
#include "modules/network.h"
#include "utils.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define DISCOVER_BATCH 256
#define DISCOVER_PORTS 8

static const int PROBE_PORTS[DISCOVER_PORTS] = {22, 80, 443, 445,
                                                3389, 8080, 8443, 53};

static bool arp_lookup(const char *ip, char *mac, size_t maclen)
{
    char *text = cs_read_file("/proc/net/arp", 1 << 20, NULL);
    if (!text)
        return false;
    bool found = false;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (cs_starts_with(line, "IP address"))
            continue;
        char addr[64] = "", hw[64] = "";
        if (sscanf(line, "%63s %*s %*s %63s", addr, hw) != 2)
            continue;
        if (strcmp(addr, ip) == 0) {
            cs_strlcpy(mac, hw, maclen);
            found = true;
            break;
        }
    }
    free(text);
    return found;
}

static void arp_trigger(uint32_t *hosts, size_t nhosts)
{
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0)
        return;
    char byte = 0;
    for (size_t i = 0; i < nhosts; i++) {
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof dst);
        dst.sin_family = AF_INET;
        dst.sin_port = htons(9);
        dst.sin_addr.s_addr = htonl(hosts[i]);
        sendto(s, &byte, 1, 0, (struct sockaddr *)&dst, sizeof dst);
    }
    close(s);
    usleep(500000);
}

int cs_cmd_net_discover(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    if (npos < 1) {
        cs_error(ctx, "usage: cybersift network discover CIDR");
        return CS_EXIT_USAGE;
    }
    uint32_t net = 0;
    int prefix = 32;
    char err[256] = "";
    if (!cs_parse_cidr(pos[0], &net, &prefix, err, sizeof err)) {
        cs_error(ctx, "%s", err);
        return CS_EXIT_USAGE;
    }
    if (prefix < 16) {
        cs_error(ctx, "network too large to scan (minimum prefix /16)");
        return CS_EXIT_USAGE;
    }
    uint64_t total = 1ULL << (32 - prefix);
    if (prefix < 20 && !opt->all) {
        cs_error(ctx,
                 "range contains %llu addresses; restrict it or pass --all",
                 (unsigned long long)total);
        return CS_EXIT_USAGE;
    }
    if (total > 65536) {
        cs_error(ctx, "network too large to scan safely");
        return CS_EXIT_USAGE;
    }

    uint64_t first = 0, count = total;
    if (prefix <= 30) {
        first = 1; /* skip network address */
        count = total - 2; /* skip broadcast */
    }

    if (!ctx->json &&
        !cs_confirm(ctx,
                    "Host discovery sends probes to every address in the "
                    "range. Only scan networks you are authorized to test. "
                    "Continue?"))
        return CS_EXIT_DENIED;

    uint32_t *hosts = malloc(sizeof(uint32_t) * count);
    bool *alive = calloc(count, sizeof(bool));
    int *evidence = calloc(count, sizeof(int));
    char (*macs)[32] = calloc(count, 32);
    if (!hosts || !alive || !evidence || !macs) {
        cs_error(ctx, "out of memory");
        free(hosts);
        free(alive);
        free(evidence);
        free(macs);
        return CS_EXIT_ERROR;
    }
    for (uint64_t i = 0; i < count; i++)
        hosts[i] = net + (uint32_t)(first + i);

    arp_trigger(hosts, count);

    for (uint64_t i = 0; i < count; i++) {
        char ip[INET_ADDRSTRLEN];
        cs_ipv4_str(hosts[i], ip, sizeof ip);
        if (arp_lookup(ip, macs[i], sizeof macs[i])) {
            if (strcmp(macs[i], "00:00:00:00:00:00") != 0)
                alive[i] = true;
        }
    }

    /* TCP probes for anything ARP could not confirm (routed networks). */
    size_t batch = 0;
    while (batch < count) {
        size_t end = batch + DISCOVER_BATCH / DISCOVER_PORTS;
        if (end > count)
            end = count;
        struct pollfd pfds[DISCOVER_BATCH];
        size_t host_idx[DISCOVER_BATCH];
        int port_of[DISCOVER_BATCH];
        size_t nb = 0;
        for (size_t i = batch; i < end; i++) {
            for (int k = 0; k < DISCOVER_PORTS; k++) {
                int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC |
                                             SOCK_NONBLOCK,
                                0);
                if (fd < 0)
                    continue;
                struct sockaddr_in sin;
                memset(&sin, 0, sizeof sin);
                sin.sin_family = AF_INET;
                sin.sin_port = htons((uint16_t)PROBE_PORTS[k]);
                sin.sin_addr.s_addr = htonl(hosts[i]);
                (void)connect(fd, (struct sockaddr *)&sin, sizeof sin);
                pfds[nb].fd = fd;
                pfds[nb].events = POLLOUT;
                pfds[nb].revents = 0;
                host_idx[nb] = i;
                port_of[nb] = PROBE_PORTS[k];
                nb++;
            }
        }
        int64_t deadline = cs_now_ms() + 700;
        size_t done = 0;
        while (done < nb) {
            int64_t remain = deadline - cs_now_ms();
            if (remain <= 0)
                break;
            int pr = poll(pfds, (nfds_t)nb, (int)remain);
            if (pr <= 0)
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
                    soerr == 0) {
                    alive[host_idx[k]] = true;
                    if (evidence[host_idx[k]] == 0)
                        evidence[host_idx[k]] = port_of[k];
                }
                close(pfds[k].fd);
                pfds[k].fd = -1;
                done++;
            }
        }
        for (size_t k = 0; k < nb; k++)
            if (pfds[k].fd >= 0)
                close(pfds[k].fd);
        batch = end;
    }

    size_t found = 0;
    for (uint64_t i = 0; i < count; i++)
        if (alive[i])
            found++;

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "network");
        cs_json_str(ctx, "command", "discover");
        cs_json_str(ctx, "network", pos[0]);
        cs_json_int(ctx, "hosts_scanned", (long long)count);
        cs_json_int(ctx, "hosts_alive", (long long)found);
        cs_json_arr_begin(ctx, "hosts");
        for (uint64_t i = 0; i < count; i++) {
            if (!alive[i])
                continue;
            char ip[INET_ADDRSTRLEN];
            cs_ipv4_str(hosts[i], ip, sizeof ip);
            cs_json_obj_begin(ctx, NULL);
            cs_json_str(ctx, "ip", ip);
            cs_json_str(ctx, "mac", macs[i][0] ? macs[i] : NULL);
            if (evidence[i]) {
                cs_json_int(ctx, "evidence_port", evidence[i]);
                cs_json_str(ctx, "service", cs_service_for_port(evidence[i]));
            }
            cs_json_obj_end(ctx);
        }
        cs_json_arr_end(ctx);
        cs_json_root_end(ctx);
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Discovery: %s (%llu addresses)", pos[0],
                   (unsigned long long)count);
        if (found == 0) {
            cs_warn(ctx, "No live hosts detected (hosts may block probes)");
        } else {
            cs_print(ctx, "  %s%-16s %-18s %s%s\n", cs_color(ctx, CS_C_BOLD),
                     "ADDRESS", "MAC", "EVIDENCE", cs_color(ctx, CS_C_RESET));
            for (uint64_t i = 0; i < count; i++) {
                if (!alive[i])
                    continue;
                char ip[INET_ADDRSTRLEN];
                cs_ipv4_str(hosts[i], ip, sizeof ip);
                char ev[64] = "arp/tcp reply";
                if (evidence[i])
                    snprintf(ev, sizeof ev, "tcp/%d %s", evidence[i],
                             cs_service_for_port(evidence[i]));
                cs_print(ctx, "  %-16s %-18s %s\n", ip,
                         macs[i][0] ? macs[i] : "-", ev);
            }
        }
        cs_info(ctx, "%zu live host(s) of %llu scanned", found,
                (unsigned long long)count);
    }
    free(hosts);
    free(alive);
    free(evidence);
    free(macs);
    return CS_EXIT_OK;
}
