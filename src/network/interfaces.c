/* CyberSift - network interface information. SPDX-License-Identifier: MIT */
#include "modules/network.h"
#include "utils.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#define MAX_IFACES 64
#define MAX_ADDRS 8

typedef struct {
    char name[IFNAMSIZ];
    char mac[32];
    char netmask[INET_ADDRSTRLEN];
    char ipv4[MAX_ADDRS][INET_ADDRSTRLEN];
    char ipv6[MAX_ADDRS][INET6_ADDRSTRLEN];
    int n4, n6;
    bool up;
    unsigned long long rx_bytes;
    unsigned long long tx_bytes;
} iface_info;

static iface_info *find_iface(iface_info *list, int *n, const char *name)
{
    for (int i = 0; i < *n; i++)
        if (!strcmp(list[i].name, name))
            return &list[i];
    if (*n >= MAX_IFACES)
        return NULL;
    iface_info *it = &list[*n];
    memset(it, 0, sizeof *it);
    cs_strlcpy(it->name, name, sizeof it->name);
    (*n)++;
    return it;
}

static unsigned long long read_counter(const char *ifname, const char *counter)
{
    char path[256];
    snprintf(path, sizeof path, "/sys/class/net/%s/statistics/%s", ifname,
             counter);
    char *text = cs_read_file(path, 128, NULL);
    if (!text)
        return 0;
    unsigned long long v = strtoull(text, NULL, 10);
    free(text);
    return v;
}

int cs_cmd_net_interfaces(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    (void)opt;
    (void)npos;
    (void)pos;

    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0) {
        cs_error(ctx, "getifaddrs() failed");
        return CS_EXIT_ERROR;
    }
    iface_info list[MAX_IFACES];
    int n = 0;
    for (struct ifaddrs *ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr)
            continue;
        iface_info *it = find_iface(list, &n, ifa->ifa_name);
        if (!it)
            break;
        if (ifa->ifa_flags & IFF_UP)
            it->up = true;
        int family = ifa->ifa_addr->sa_family;
        if (family == AF_PACKET) {
            struct sockaddr_ll *ll = (struct sockaddr_ll *)ifa->ifa_addr;
            if (ll->sll_halen == 6) {
                snprintf(it->mac, sizeof it->mac,
                         "%02x:%02x:%02x:%02x:%02x:%02x", ll->sll_addr[0],
                         ll->sll_addr[1], ll->sll_addr[2], ll->sll_addr[3],
                         ll->sll_addr[4], ll->sll_addr[5]);
            }
        } else if (family == AF_INET && it->n4 < MAX_ADDRS) {
            struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
            inet_ntop(AF_INET, &sin->sin_addr, it->ipv4[it->n4],
                      sizeof it->ipv4[it->n4]);
            it->n4++;
            if (ifa->ifa_netmask) {
                struct sockaddr_in *mask = (struct sockaddr_in *)ifa->ifa_netmask;
                inet_ntop(AF_INET, &mask->sin_addr, it->netmask,
                          sizeof it->netmask);
            }
        } else if (family == AF_INET6 && it->n6 < MAX_ADDRS) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ifa->ifa_addr;
            inet_ntop(AF_INET6, &sin6->sin6_addr, it->ipv6[it->n6],
                      sizeof it->ipv6[it->n6]);
            it->n6++;
        }
    }
    freeifaddrs(ifaddr);

    for (int i = 0; i < n; i++) {
        list[i].rx_bytes = read_counter(list[i].name, "rx_bytes");
        list[i].tx_bytes = read_counter(list[i].name, "tx_bytes");
    }

    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "network");
        cs_json_str(ctx, "command", "interfaces");
        cs_json_arr_begin(ctx, "interfaces");
        for (int i = 0; i < n; i++) {
            const iface_info *it = &list[i];
            cs_json_obj_begin(ctx, NULL);
            cs_json_str(ctx, "name", it->name);
            cs_json_bool(ctx, "up", it->up);
            cs_json_str(ctx, "mac", it->mac[0] ? it->mac : NULL);
            if (it->n4 > 0) {
                cs_json_arr_begin(ctx, "ipv4");
                for (int k = 0; k < it->n4; k++)
                    cs_json_str(ctx, NULL, it->ipv4[k]);
                cs_json_arr_end(ctx);
                cs_json_str(ctx, "netmask", it->netmask);
            }
            if (it->n6 > 0) {
                cs_json_arr_begin(ctx, "ipv6");
                for (int k = 0; k < it->n6; k++)
                    cs_json_str(ctx, NULL, it->ipv6[k]);
                cs_json_arr_end(ctx);
            }
            cs_json_int(ctx, "rx_bytes", (long long)it->rx_bytes);
            cs_json_int(ctx, "tx_bytes", (long long)it->tx_bytes);
            cs_json_obj_end(ctx);
        }
        cs_json_arr_end(ctx);
        cs_json_root_end(ctx);
        return CS_EXIT_OK;
    }

    cs_banner(ctx);
    cs_section(ctx, "Network interfaces (%d)", n);
    for (int i = 0; i < n; i++) {
        const iface_info *it = &list[i];
        char rx[32], tx[32];
        cs_human_bytes(it->rx_bytes, rx, sizeof rx);
        cs_human_bytes(it->tx_bytes, tx, sizeof tx);
        cs_print(ctx, "  %s%s%s  %s\n", cs_color(ctx, CS_C_BOLD), it->name,
                 cs_color(ctx, CS_C_RESET),
                 it->up ? "state=UP" : "state=DOWN");
        if (it->mac[0])
            cs_kv(ctx, "MAC", "%s", it->mac);
        for (int k = 0; k < it->n4; k++)
            cs_kv(ctx, k == 0 ? "IPv4" : "", "%s%s%s", it->ipv4[k],
                  it->netmask[0] ? " netmask " : "", it->netmask);
        for (int k = 0; k < it->n6; k++)
            cs_kv(ctx, k == 0 ? "IPv6" : "", "%s", it->ipv6[k]);
        cs_kv(ctx, "Traffic", "rx %s / tx %s", rx, tx);
    }
    return CS_EXIT_OK;
}
