/* CyberSift - HTTP(S) client. SPDX-License-Identifier: MIT */
#include "utils.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

#define CS_HTTP_MAX_BODY (4u * 1024u * 1024u)

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} buf_t;

static bool buf_reserve(buf_t *b, size_t extra)
{
    if (b->len + extra + 1 <= b->cap)
        return true;
    size_t ncap = b->cap ? b->cap : 8192;
    while (ncap < b->len + extra + 1)
        ncap *= 2;
    char *nb = realloc(b->data, ncap);
    if (!nb)
        return false;
    b->data = nb;
    b->cap = ncap;
    return true;
}

static bool buf_add(buf_t *b, const void *p, size_t n)
{
    if (!buf_reserve(b, n))
        return false;
    memcpy(b->data + b->len, p, n);
    b->len += n;
    b->data[b->len] = '\0';
    return true;
}

static int tcp_open(const char *host, const char *port, int timeout,
                    char *err, size_t errlen)
{
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0) {
        snprintf(err, errlen, "cannot resolve %s: %s", host, gai_strerror(rc));
        return -1;
    }
    int fd = -1;
    int last_errno = 0;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC,
                    ai->ai_protocol);
        if (fd < 0) {
            last_errno = errno;
            continue;
        }
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0)
            fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0) {
            if (errno == EINPROGRESS) {
                struct pollfd pfd = {.fd = fd, .events = POLLOUT};
                int pr = poll(&pfd, 1, timeout > 0 ? timeout * 1000 : 10000);
                if (pr <= 0) {
                    last_errno = ETIMEDOUT;
                    close(fd);
                    fd = -1;
                    continue;
                }
                int soerr = 0;
                socklen_t slen = sizeof soerr;
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 ||
                    soerr != 0) {
                    last_errno = soerr ? soerr : errno;
                    close(fd);
                    fd = -1;
                    continue;
                }
            } else {
                last_errno = errno;
                close(fd);
                fd = -1;
                continue;
            }
        }
        if (flags >= 0)
            fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
        struct timeval tv = {timeout > 0 ? timeout : 10, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        break;
    }
    freeaddrinfo(res);
    if (fd < 0)
        snprintf(err, errlen, "connection to %s:%s failed: %s", host, port,
                 last_errno ? strerror(last_errno) : "unknown error");
    return fd;
}

typedef struct {
    int fd;
#ifdef HAVE_OPENSSL
    SSL *ssl;
#endif
} io_t;

static ssize_t io_read(io_t *io, void *buf, size_t len)
{
#ifdef HAVE_OPENSSL
    if (io->ssl) {
        int r = SSL_read(io->ssl, buf, (int)len);
        if (r <= 0) {
            int e = SSL_get_error(io->ssl, r);
            if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
                return -2;
            return 0;
        }
        return r;
    }
#endif
    return recv(io->fd, buf, len, 0);
}

static int io_write_all(io_t *io, const char *data, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t w;
#ifdef HAVE_OPENSSL
        if (io->ssl)
            w = SSL_write(io->ssl, data + sent, (int)(len - sent));
        else
#endif
            w = send(io->fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (w <= 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

static void dechunk(char *data, size_t *len)
{
    size_t in = 0, out = 0;
    while (in < *len) {
        char *endp = NULL;
        unsigned long sz = strtoul(data + in, &endp, 16);
        if (endp == data + in)
            break;
        char *nl = strstr(endp, "\r\n");
        if (!nl)
            break;
        in = (size_t)(nl - data) + 2;
        if (sz == 0)
            break;
        if (in + sz > *len)
            sz = *len - in;
        memmove(data + out, data + in, sz);
        out += sz;
        in += sz;
        if (in + 1 < *len && data[in] == '\r' && data[in + 1] == '\n') {
            in += 2;
        } else {
            char *n2 = strstr(data + in, "\r\n");
            if (!n2)
                break;
            in = (size_t)(n2 - data) + 2;
        }
    }
    *len = out;
    data[out] = '\0';
}

static void parse_headers(char *raw, size_t len, cs_http_response *resp)
{
    char *hdr_end = strstr(raw, "\r\n\r\n");
    if (!hdr_end)
        return;
    size_t body_off = (size_t)(hdr_end + 4 - raw);
    resp->body_len = len > body_off ? len - body_off : 0;
    resp->body = malloc(resp->body_len + 1);
    if (resp->body) {
        memcpy(resp->body, hdr_end + 4, resp->body_len);
        resp->body[resp->body_len] = '\0';
    } else {
        resp->body_len = 0;
    }
    *hdr_end = '\0';

    const char *chunked = NULL;
    char *line = raw;
    bool first = true;
    while (line && *line) {
        char *next = strstr(line, "\r\n");
        if (next)
            *next = '\0';
        if (first) {
            snprintf(resp->status_line, sizeof resp->status_line, "%s", line);
            char ver[16] = {0};
            int code = 0;
            if (sscanf(line, "HTTP/%15s %d", ver, &code) == 2) {
                snprintf(resp->http_version, sizeof resp->http_version, "%s",
                         ver);
                resp->status = code;
            }
            first = false;
        } else {
            char *colon = strchr(line, ':');
            if (colon) {
                *colon = '\0';
                char *name = line;
                char *value = colon + 1;
                while (*value == ' ' || *value == '\t')
                    value++;
                cs_trim(name);
                cs_trim(value);
                cs_http_header *nh =
                    realloc(resp->headers,
                            (resp->nheaders + 1) * sizeof *resp->headers);
                if (nh) {
                    resp->headers = nh;
                    resp->headers[resp->nheaders].name = cs_strdup(name);
                    resp->headers[resp->nheaders].value = cs_strdup(value);
                    resp->nheaders++;
                }
                if (strcasecmp(name, "Transfer-Encoding") == 0 &&
                    cs_contains_ci(value, "chunked"))
                    chunked = "yes";
            }
        }
        if (!next)
            break;
        line = next + 2;
    }
    if (resp->body && chunked)
        dechunk(resp->body, &resp->body_len);
}

const char *cs_http_header_get(const cs_http_response *resp, const char *name)
{
    if (!resp || !name)
        return NULL;
    for (size_t i = 0; i < resp->nheaders; i++)
        if (strcasecmp(resp->headers[i].name, name) == 0)
            return resp->headers[i].value;
    return NULL;
}

void cs_http_response_free(cs_http_response *resp)
{
    if (!resp)
        return;
    for (size_t i = 0; i < resp->nheaders; i++) {
        free(resp->headers[i].name);
        free(resp->headers[i].value);
    }
    free(resp->headers);
    free(resp->body);
    memset(resp, 0, sizeof *resp);
}

#ifdef HAVE_OPENSSL
static long cert_days_left(X509 *cert)
{
    ASN1_TIME *not_after = X509_getm_notAfter(cert);
    int days = 0, secs = 0;
    if (not_after && ASN1_TIME_diff(&days, &secs, NULL, not_after) == 1)
        return days;
    return -1;
}
#endif

int cs_http_fetch(const char *url, const char *method, int timeout,
                  const char *extra_headers, cs_http_response *resp,
                  char *err, size_t errlen)
{
    if (!url || !resp) {
        snprintf(err, errlen, "invalid arguments");
        return -1;
    }
    memset(resp, 0, sizeof *resp);
    if (err && errlen)
        err[0] = '\0';
    cs_url u;
    if (!cs_url_parse(url, &u, err, errlen))
        return -1;
    if (timeout <= 0)
        timeout = 10;

    int fd = tcp_open(u.host, u.port, timeout, err, errlen);
    if (fd < 0)
        return -1;

    io_t io = {.fd = fd};
#ifdef HAVE_OPENSSL
    SSL_CTX *ssl_ctx = NULL;
    SSL *ssl = NULL;
#endif
    if (u.tls) {
#ifdef HAVE_OPENSSL
        ssl_ctx = SSL_CTX_new(TLS_client_method());
        if (!ssl_ctx) {
            snprintf(err, errlen, "cannot create TLS context");
            close(fd);
            return -1;
        }
        SSL_CTX_set_default_verify_paths(ssl_ctx);
        SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_NONE, NULL);
        ssl = SSL_new(ssl_ctx);
        if (!ssl) {
            snprintf(err, errlen, "cannot create TLS session");
            SSL_CTX_free(ssl_ctx);
            close(fd);
            return -1;
        }
        SSL_set_tlsext_host_name(ssl, u.host);
        SSL_set_fd(ssl, fd);
        if (SSL_connect(ssl) != 1) {
            unsigned long e = ERR_get_error();
            char ebuf[256] = "TLS handshake failed";
            if (e)
                ERR_error_string_n(e, ebuf, sizeof ebuf);
            snprintf(err, errlen, "%s", ebuf);
            SSL_free(ssl);
            SSL_CTX_free(ssl_ctx);
            close(fd);
            return -1;
        }
        io.ssl = ssl;
        snprintf(resp->tls_version, sizeof resp->tls_version, "%s",
                 SSL_get_version(ssl));
        const char *cipher = SSL_get_cipher_name(ssl);
        snprintf(resp->cipher, sizeof resp->cipher, "%s", cipher ? cipher : "");
        resp->verified = SSL_get_verify_result(ssl) == X509_V_OK;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        X509 *cert = SSL_get1_peer_certificate(ssl);
#else
        X509 *cert = SSL_get_peer_certificate(ssl);
#endif
        if (cert) {
            X509_NAME_oneline(X509_get_subject_name(cert), resp->cert_subject,
                              (int)sizeof resp->cert_subject);
            resp->cert_days_left = cert_days_left(cert);
            X509_free(cert);
        }
#else
        snprintf(err, errlen,
                 "HTTPS support is not compiled in (install libssl-dev and "
                 "rebuild)");
        close(fd);
        return -1;
#endif
    } else {
        snprintf(resp->tls_version, sizeof resp->tls_version, "none");
    }

    char req[4096];
    int n;
    bool default_port =
        ((!u.tls && strcmp(u.port, "80") == 0) ||
         (u.tls && strcmp(u.port, "443") == 0));
    if (default_port)
        n = snprintf(req, sizeof req,
                     "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s/%s\r\n"
                     "Accept: */*\r\nConnection: close\r\n%s%s\r\n",
                     method, u.path, u.host, "CyberSift", "1.0.1",
                     extra_headers ? extra_headers : "",
                     extra_headers && *extra_headers ? "" : "");
    else
        n = snprintf(req, sizeof req,
                     "%s %s HTTP/1.1\r\nHost: %s:%s\r\nUser-Agent: %s/%s\r\n"
                     "Accept: */*\r\nConnection: close\r\n%s%s\r\n",
                     method, u.path, u.host, u.port, "CyberSift", "1.0.1",
                     extra_headers ? extra_headers : "",
                     extra_headers && *extra_headers ? "" : "");
    if (n < 0 || (size_t)n >= sizeof req) {
        snprintf(err, errlen, "request too large");
        goto fail;
    }
    if (io_write_all(&io, req, (size_t)n) != 0) {
        snprintf(err, errlen, "failed to send request");
        goto fail;
    }

    buf_t raw = {0};
    int64_t deadline = cs_now_ms() + (int64_t)timeout * 1000;
    for (;;) {
        int64_t remain = deadline - cs_now_ms();
        if (remain <= 0 || raw.len >= CS_HTTP_MAX_BODY)
            break;
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        int pr = poll(&pfd, 1, remain > 1000 ? 1000 : (int)remain);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pr == 0)
            continue;
        char tmp[8192];
        ssize_t r = io_read(&io, tmp, sizeof tmp);
        if (r == -2)
            continue;
        if (r <= 0)
            break;
        if (!buf_add(&raw, tmp, (size_t)r))
            break;
    }
    if (!raw.data || raw.len == 0) {
        snprintf(err, errlen, "no response received from %s", u.host);
        free(raw.data);
        goto fail;
    }
    parse_headers(raw.data, raw.len, resp);
    free(raw.data);
    if (resp->status == 0) {
        snprintf(err, errlen, "malformed HTTP response from %s", u.host);
        cs_http_response_free(resp);
        goto fail;
    }
    if (err && errlen)
        err[0] = '\0';
#ifdef HAVE_OPENSSL
    if (ssl)
        SSL_free(ssl);
    if (ssl_ctx)
        SSL_CTX_free(ssl_ctx);
#endif
    close(fd);
    return 0;

fail:
#ifdef HAVE_OPENSSL
    if (ssl)
        SSL_free(ssl);
    if (ssl_ctx)
        SSL_CTX_free(ssl_ctx);
#endif
    close(fd);
    cs_http_response_free(resp);
    return -1;
}
