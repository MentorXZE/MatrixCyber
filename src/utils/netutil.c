/* CyberSift - URL, CIDR, port and socket helpers. SPDX-License-Identifier: MIT */
#include "utils.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

bool cs_url_parse(const char *url, cs_url *out, char *err, size_t errlen)
{
    if (!url || !out) {
        if (err)
            snprintf(err, errlen, "no URL given");
        return false;
    }
    memset(out, 0, sizeof *out);
    snprintf(out->port, sizeof out->port, "%s", "80");
    const char *p = url;

    if (cs_starts_with(url, "http://")) {
        snprintf(out->scheme, sizeof out->scheme, "http");
        p = url + 7;
    } else if (cs_starts_with(url, "https://")) {
        snprintf(out->scheme, sizeof out->scheme, "https");
        snprintf(out->port, sizeof out->port, "%s", "443");
        out->tls = true;
        p = url + 8;
    } else if (strstr(url, "://")) {
        if (err)
            snprintf(err, errlen, "unsupported URL scheme (only http and https)");
        return false;
    } else {
        /* Bare host: default to https, matching web tooling conventions. */
        snprintf(out->scheme, sizeof out->scheme, "https");
        snprintf(out->port, sizeof out->port, "%s", "443");
        out->tls = true;
    }

    const char *slash = strchr(p, '/');
    size_t hostlen = slash ? (size_t)(slash - p) : strlen(p);
    if (hostlen == 0 || hostlen >= sizeof out->host) {
        if (err)
            snprintf(err, errlen, "invalid or overly long host name");
        return false;
    }
    memcpy(out->host, p, hostlen);
    out->host[hostlen] = '\0';

    /* Strip userinfo (reported by the URL analyzer, not sent). */
    char *at = strrchr(out->host, '@');
    if (at) {
        char tmp[256];
        snprintf(tmp, sizeof tmp, "%s", at + 1);
        snprintf(out->host, sizeof out->host, "%s", tmp);
    }

    /* IPv6 literals: [::1]:443 */
    if (out->host[0] == '[') {
        char *close = strchr(out->host, ']');
        if (!close) {
            if (err)
                snprintf(err, errlen, "unterminated IPv6 literal");
            return false;
        }
        *close = '\0';
        memmove(out->host, out->host + 1, strlen(out->host));
        if (close[1] == ':')
            snprintf(out->port, sizeof out->port, "%s", close + 2);
    } else {
        char *colon = strrchr(out->host, ':');
        if (colon && strchr(colon, ':') == colon) {
            *colon = '\0';
            snprintf(out->port, sizeof out->port, "%s", colon + 1);
        }
    }

    if (out->host[0] == '\0') {
        if (err)
            snprintf(err, errlen, "empty host name");
        return false;
    }

    long portnum = 0;
    if (!cs_parse_int(out->port, &portnum) || portnum < 1 || portnum > 65535) {
        if (err)
            snprintf(err, errlen, "invalid port");
        return false;
    }

    if (slash) {
        snprintf(out->path, sizeof out->path, "%s", slash);
    } else {
        snprintf(out->path, sizeof out->path, "/");
    }
    return true;
}

bool cs_parse_cidr(const char *cidr, uint32_t *network, int *prefix,
                   char *err, size_t errlen)
{
    if (!cidr || !network || !prefix) {
        if (err)
            snprintf(err, errlen, "missing network");
        return false;
    }
    char tmp[128];
    if (strlen(cidr) >= sizeof tmp) {
        if (err)
            snprintf(err, errlen, "network specification too long");
        return false;
    }
    strcpy(tmp, cidr);
    int pfx = 32;
    char *slash = strchr(tmp, '/');
    if (slash) {
        *slash = '\0';
        long v = 0;
        if (!cs_parse_int(slash + 1, &v) || v < 0 || v > 32) {
            if (err)
                snprintf(err, errlen, "invalid prefix length");
            return false;
        }
        pfx = (int)v;
    }
    struct in_addr addr;
    if (inet_pton(AF_INET, tmp, &addr) != 1) {
        if (err)
            snprintf(err, errlen, "invalid IPv4 address: %s", tmp);
        return false;
    }
    uint32_t mask = pfx == 0 ? 0u : (0xFFFFFFFFu << (32 - pfx));
    *network = ntohl(addr.s_addr) & mask;
    *prefix = pfx;
    if (err && errlen)
        err[0] = '\0';
    return true;
}

bool cs_parse_port_spec(const char *spec, bool *map, int maxport)
{
    if (!spec || !map || maxport <= 0 || maxport > 65535)
        return false;
    char *copy = cs_strdup(spec);
    if (!copy)
        return false;
    bool any = false;
    char *save = NULL;
    for (char *tok = strtok_r(copy, ",", &save); tok;
         tok = strtok_r(NULL, ",", &save)) {
        cs_trim(tok);
        if (*tok == '\0')
            continue;
        char *dash = strchr(tok, '-');
        long lo = 0, hi = 0;
        if (dash) {
            *dash = '\0';
            if (!cs_parse_int(tok, &lo) || !cs_parse_int(dash + 1, &hi) ||
                lo < 1 || hi > maxport || lo > hi) {
                free(copy);
                return false;
            }
        } else {
            if (!cs_parse_int(tok, &lo) || lo < 1 || lo > maxport) {
                free(copy);
                return false;
            }
            hi = lo;
        }
        for (long p = lo; p <= hi; p++)
            map[p] = true;
        any = true;
    }
    free(copy);
    return any;
}

static int connect_addr(const struct addrinfo *ai, int timeout_sec)
{
    int fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC,
                    ai->ai_protocol);
    if (fd < 0)
        return -1;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
    if (rc != 0) {
        if (errno != EINPROGRESS) {
            close(fd);
            return -1;
        }
        struct pollfd pfd = {.fd = fd, .events = POLLOUT};
        rc = poll(&pfd, 1, timeout_sec > 0 ? timeout_sec * 1000 : 1000);
        if (rc <= 0) {
            close(fd);
            return -1;
        }
        int soerr = 0;
        socklen_t slen = sizeof soerr;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 ||
            soerr != 0) {
            close(fd);
            return -1;
        }
    }
    if (flags >= 0)
        fcntl(fd, F_SETFL, flags);
    return fd;
}

int cs_connect_to(const char *host, int port, int timeout_sec)
{
    char portstr[16];
    snprintf(portstr, sizeof portstr, "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, portstr, &hints, &res) != 0)
        return -1;
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = connect_addr(ai, timeout_sec);
        if (fd >= 0)
            break;
    }
    freeaddrinfo(res);
    return fd;
}

const char *cs_service_for_port(int port)
{
    static const struct {
        int port;
        const char *name;
    } table[] = {
        {20, "ftp-data"},   {21, "ftp"},        {22, "ssh"},
        {23, "telnet"},     {25, "smtp"},       {53, "domain"},
        {67, "dhcp"},       {69, "tftp"},       {80, "http"},
        {88, "kerberos"},   {110, "pop3"},      {111, "rpcbind"},
        {123, "ntp"},       {135, "msrpc"},     {137, "netbios-ns"},
        {138, "netbios-dgm"},{139, "netbios-ssn"},{143, "imap"},
        {161, "snmp"},      {162, "snmptrap"},  {179, "bgp"},
        {389, "ldap"},      {443, "https"},     {445, "microsoft-ds"},
        {465, "smtps"},     {500, "isakmp"},    {514, "shell"},
        {515, "printer"},   {548, "afp"},       {587, "submission"},
        {631, "ipp"},       {636, "ldaps"},     {873, "rsync"},
        {902, "vmware-auth"},{989, "ftps-data"}, {990, "ftps"},
        {993, "imaps"},     {995, "pop3s"},     {1080, "socks"},
        {1194, "openvpn"},  {1433, "ms-sql-s"}, {1521, "oracle"},
        {2049, "nfs"},      {2375, "docker"},   {2376, "docker-tls"},
        {3000, "http-alt"}, {3128, "squid"},    {3306, "mysql"},
        {3389, "ms-wbt-server"}, {4444, "metasploit"}, {5000, "upnp"},
        {5432, "postgresql"},{5601, "kibana"},  {5900, "vnc"},
        {5985, "wsman"},    {6379, "redis"},    {6443, "kubernetes"},
        {8000, "http-alt"}, {8080, "http-proxy"},{8443, "https-alt"},
        {8888, "sun-answerbook"},{9000, "cslistener"},{9090, "zeus-admin"},
        {9200, "elasticsearch"},{9300, "elasticsearch"}, {11211, "memcache"},
        {27017, "mongodb"}, {50000, "sap"},     {0, NULL}
    };
    for (size_t i = 0; table[i].name; i++)
        if (table[i].port == port)
            return table[i].name;
    struct servent *se = getservbyport(htons((uint16_t)port), "tcp");
    if (se && se->s_name)
        return se->s_name;
    return "unknown";
}

void cs_decode_proc_addr(const char *hexaddr, int family, char *out, size_t len)
{
    if (!hexaddr || !out)
        return;
    if (family == AF_INET) {
        char tmp[9];
        snprintf(tmp, sizeof tmp, "%.8s", hexaddr);
        unsigned long v = strtoul(tmp, NULL, 16);
        struct in_addr a;
        a.s_addr = (uint32_t)v;
        inet_ntop(AF_INET, &a, out, (socklen_t)len);
        return;
    }
    uint8_t bytes[16];
    char tmp[33];
    snprintf(tmp, sizeof tmp, "%.32s", hexaddr);
    for (int i = 0; i < 4; i++) {
        char word[9];
        memcpy(word, tmp + i * 8, 8);
        word[8] = '\0';
        unsigned long v = strtoul(word, NULL, 16);
        bytes[i * 4] = (uint8_t)(v & 0xff);
        bytes[i * 4 + 1] = (uint8_t)((v >> 8) & 0xff);
        bytes[i * 4 + 2] = (uint8_t)((v >> 16) & 0xff);
        bytes[i * 4 + 3] = (uint8_t)((v >> 24) & 0xff);
    }
    inet_ntop(AF_INET6, bytes, out, (socklen_t)len);
}

const char *cs_ipv4_str(uint32_t addr_be, char *buf, size_t len)
{
    struct in_addr a;
    a.s_addr = htonl(addr_be);
    return inet_ntop(AF_INET, &a, buf, (socklen_t)len);
}
