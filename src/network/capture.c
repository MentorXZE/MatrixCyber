/* CyberSift - packet capture (libpcap, optional at build time). SPDX-License-Identifier: MIT */
#include "modules/network.h"
#include "utils.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

#ifdef HAVE_PCAP
#include <net/ethernet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <pcap/pcap.h>
#endif

#ifdef HAVE_PCAP

static void build_filter(const cs_opts *opt, char *buf, size_t len)
{
    buf[0] = '\0';
    if (!opt->ports) {
        cs_strlcpy(buf, "ip or ip6", len);
        return;
    }
    bool map[65536];
    memset(map, 0, sizeof map);
    if (!cs_parse_port_spec(opt->ports, map, 65535)) {
        cs_strlcpy(buf, "ip or ip6", len);
        return;
    }
    size_t used = 0;
    int count = 0;
    for (int p = 1; p <= 65535 && count < 32; p++) {
        if (!map[p])
            continue;
        int n = snprintf(buf + used, len - used, "%s(port %d)",
                         used ? " or " : "", p);
        if (n < 0 || (size_t)n >= len - used)
            break;
        used += (size_t)n;
        count++;
    }
    if (used == 0)
        cs_strlcpy(buf, "ip or ip6", len);
}

static void print_packet(cs_ctx *ctx, const struct pcap_pkthdr *hdr,
                         const u_char *pkt, int linktype)
{
    size_t offset = 0;
    if (linktype == DLT_EN10MB) {
        if (hdr->caplen < 14)
            return;
        offset = 14;
    } else if (linktype == DLT_LINUX_SLL) {
        if (hdr->caplen < 16)
            return;
        offset = 16;
    }
    if (hdr->caplen < offset + 20)
        return;
    const struct ip *ip = (const struct ip *)(pkt + offset);
    if (ip->ip_v != 4)
        return;
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, (const void *)&ip->ip_src, src, sizeof src);
    inet_ntop(AF_INET, (const void *)&ip->ip_dst, dst, sizeof dst);
    size_t ihl = (size_t)ip->ip_hl * 4;
    if (ihl < 20 || hdr->caplen < offset + ihl)
        return;
    const u_char *l4 = pkt + offset + ihl;
    size_t l4len = hdr->caplen - offset - ihl;
    char proto[16] = "other";
    char ports[64] = "";
    if (ip->ip_p == IPPROTO_TCP && l4len >= 20) {
        const struct tcphdr *tcp = (const struct tcphdr *)l4;
        const char *flag = "";
        if (tcp->th_flags & TH_SYN && !(tcp->th_flags & TH_ACK))
            flag = " SYN";
        else if (tcp->th_flags & TH_SYN && tcp->th_flags & TH_ACK)
            flag = " SYN/ACK";
        else if (tcp->th_flags & TH_RST)
            flag = " RST";
        else if (tcp->th_flags & TH_FIN)
            flag = " FIN";
        snprintf(proto, sizeof proto, "TCP%s", flag);
        snprintf(ports, sizeof ports, "%u -> %u", ntohs(tcp->th_sport),
                 ntohs(tcp->th_dport));
    } else if (ip->ip_p == IPPROTO_UDP && l4len >= 8) {
        const struct udphdr *udp = (const struct udphdr *)l4;
        snprintf(proto, sizeof proto, "UDP");
        snprintf(ports, sizeof ports, "%u -> %u", ntohs(udp->uh_sport),
                 ntohs(udp->uh_dport));
    } else if (ip->ip_p == IPPROTO_ICMP) {
        snprintf(proto, sizeof proto, "ICMP");
    }
    cs_print(ctx, "  %ld.%06ld  %-16s -> %-16s  %-12s %-14s len=%u\n",
             (long)hdr->ts.tv_sec, (long)hdr->ts.tv_usec, src, dst, proto,
             ports, hdr->len);
}

#endif /* HAVE_PCAP */

int cs_cmd_net_capture(cs_ctx *ctx, const cs_opts *opt, int npos, char **pos)
{
    (void)npos;
    (void)pos;
    (void)opt;
#ifndef HAVE_PCAP
    cs_error(ctx, "packet capture is not available: CyberSift was built "
                  "without libpcap support");
    cs_info(ctx, "Install libpcap development headers and rebuild:");
    cs_bullet(ctx, "Debian/Ubuntu/Kali/Mint: sudo apt install libpcap-dev");
    cs_bullet(ctx, "Then run: make clean && make");
    return CS_EXIT_ERROR;
#else
    const char *device = opt->iface ? opt->iface : "any";
    int count = opt->count > 0 ? opt->count : 20;
    if (count > 100000)
        count = 100000;

    if (!cs_is_root()) {
        cs_error(ctx, "packet capture requires root or CAP_NET_RAW");
        return CS_EXIT_DENIED;
    }
    if (!ctx->json &&
        !cs_confirm(ctx,
                    "Packet capture observes traffic on this host. Only "
                    "capture traffic you are authorized to inspect. Continue?"))
        return CS_EXIT_DENIED;

    char errbuf[PCAP_ERRBUF_SIZE] = "";
    pcap_t *handle = pcap_open_live(device, 65535, 0, 1000, errbuf);
    if (!handle) {
        cs_error(ctx, "cannot open capture device '%s': %s", device, errbuf);
        return CS_EXIT_ERROR;
    }

    char filter[1024];
    build_filter(opt, filter, sizeof filter);
    struct bpf_program fp;
    if (pcap_compile(handle, &fp, filter, 1, PCAP_NETMASK_UNKNOWN) == 0) {
        if (pcap_setfilter(handle, &fp) != 0)
            cs_warn(ctx, "could not apply BPF filter '%s'", filter);
        pcap_freecode(&fp);
    } else {
        cs_warn(ctx, "invalid capture filter, capturing all IPv4 traffic");
    }

    int linktype = pcap_datalink(handle);
    if (ctx->json) {
        cs_json_root_begin(ctx);
        cs_json_str(ctx, "module", "network");
        cs_json_str(ctx, "command", "capture");
        cs_json_str(ctx, "device", device);
        cs_json_str(ctx, "filter", filter);
        cs_json_arr_begin(ctx, "packets");
    } else {
        cs_banner(ctx);
        cs_section(ctx, "Packet capture: %s (filter: %s)", device, filter);
        cs_print(ctx, "  %-15s %-16s %-16s %-12s %-14s %s\n", "TIME", "SOURCE",
                 "DESTINATION", "PROTO", "PORTS", "LENGTH");
    }

    int captured = 0;
    int errors = 0;
    while (captured < count) {
        struct pcap_pkthdr *hdr = NULL;
        const u_char *pkt = NULL;
        int rc = pcap_next_ex(handle, &hdr, &pkt);
        if (rc == 0)
            continue;
        if (rc == PCAP_ERROR_BREAK || rc == PCAP_ERROR)
            break;
        if (rc < 0) {
            errors++;
            break;
        }
        if (ctx->json) {
            /* JSON mode: report packet metadata without dumping raw bytes. */
            cs_json_obj_begin(ctx, NULL);
            cs_json_int(ctx, "timestamp", (long long)hdr->ts.tv_sec);
            cs_json_int(ctx, "length", (long long)hdr->len);
            cs_json_int(ctx, "captured_length", (long long)hdr->caplen);
            cs_json_obj_end(ctx);
        } else {
            print_packet(ctx, hdr, pkt, linktype);
        }
        captured++;
    }
    pcap_close(handle);

    if (ctx->json) {
        /* Packet objects were streamed into a temporary top-level array. */
        cs_json_arr_end(ctx);
        cs_json_root_end(ctx);
        return errors ? CS_EXIT_ERROR : CS_EXIT_OK;
    }
    cs_line(ctx);
    cs_info(ctx, "captured %d packet(s)%s", captured,
            errors ? " (stopped after a capture error)" : "");
    return CS_EXIT_OK;
#endif
}
