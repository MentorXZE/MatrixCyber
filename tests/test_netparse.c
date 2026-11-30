/* CyberSift - URL/CIDR/port parsing tests. SPDX-License-Identifier: MIT */
#include "utils.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static int failures;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            printf("  FAIL: %s\n", msg);                                       \
            failures++;                                                        \
        }                                                                      \
    } while (0)

int main(void)
{
    printf("test_netparse\n");

    bool map[65536];
    memset(map, 0, sizeof map);
    CHECK(cs_parse_port_spec("22,80,443,1000-1003", map, 65535), "valid port spec");
    CHECK(map[22] && map[80] && map[443], "individual ports selected");
    CHECK(map[1000] && map[1003] && !map[1004], "port range selected");
    CHECK(!cs_parse_port_spec("70000", map, 65535), "out-of-range port rejected");
    CHECK(!cs_parse_port_spec("0", map, 65535), "zero port rejected");
    CHECK(!cs_parse_port_spec("100-50", map, 65535), "inverted range rejected");
    CHECK(!cs_parse_port_spec("abc", map, 65535), "non-numeric port rejected");

    uint32_t net = 0;
    int prefix = 0;
    char err[128] = "";
    CHECK(cs_parse_cidr("192.168.1.0/24", &net, &prefix, err, sizeof err),
          "valid CIDR");
    CHECK(net == 0xC0A80100u && prefix == 24, "CIDR network value");
    CHECK(!cs_parse_cidr("192.168.1.0/33", &net, &prefix, err, sizeof err),
          "invalid prefix rejected");
    CHECK(!cs_parse_cidr("not-an-ip", &net, &prefix, err, sizeof err),
          "invalid address rejected");

    cs_url u;
    CHECK(cs_url_parse("https://example.com:8443/a/b?x=1", &u, err, sizeof err),
          "URL parses");
    CHECK(u.tls && !strcmp(u.host, "example.com") && !strcmp(u.port, "8443"),
          "URL host/port/transport");
    CHECK(!strcmp(u.path, "/a/b?x=1"), "URL path retained");

    CHECK(cs_url_parse("http://example.com/", &u, err, sizeof err),
          "plain HTTP parses");
    CHECK(!u.tls && !strcmp(u.port, "80"), "HTTP defaults");

    CHECK(cs_url_parse("http://[::1]:8080/x", &u, err, sizeof err),
          "IPv6 literal parses");
    CHECK(!strcmp(u.host, "::1") && !strcmp(u.port, "8080"), "IPv6 host/port");

    CHECK(!cs_url_parse("ftp://example.com/", &u, err, sizeof err),
          "unsupported scheme rejected");

    char ip[64];
    cs_decode_proc_addr("0100007F", AF_INET, ip, sizeof ip);
    CHECK(!strcmp(ip, "127.0.0.1"), "procfs IPv4 decoding");
    cs_decode_proc_addr("00000000000000000000000001000000", AF_INET6, ip,
                        sizeof ip);
    CHECK(strstr(ip, "::1") != NULL, "procfs IPv6 decoding");

    if (failures == 0)
        printf("  all parsing checks passed\n");
    return failures ? 1 : 0;
}
