/* CyberSift - TLS inspection. SPDX-License-Identifier: MIT */
#include "modules/web.h"
#include "utils.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

static bool tls_available(void)
{
#ifdef HAVE_OPENSSL
    return true;
#else
    return false;
#endif
}

static void tls_unavailable(char *err, size_t errlen)
{
    snprintf(err, errlen,
             "TLS inspection is not compiled in: build with libssl-dev "
             "installed (sudo apt install libssl-dev && make clean && make)");
}

#ifdef HAVE_OPENSSL

static SSL_CTX *make_ctx(int minv, int maxv)
{
    SSL_CTX *c = SSL_CTX_new(TLS_client_method());
    if (!c)
        return NULL;
    /* Allow legacy versions to be probed explicitly; this is diagnostic only. */
    SSL_CTX_set_security_level(c, 0);
    SSL_CTX_set_default_verify_paths(c);
    SSL_CTX_set_verify(c, SSL_VERIFY_NONE, NULL);
    if (minv)
        SSL_CTX_set_min_proto_version(c, minv);
    if (maxv)
        SSL_CTX_set_max_proto_version(c, maxv);
    return c;
}

static bool probe_version(const char *host, int port, int ver, int timeout)
{
    int fd = cs_connect_to(host, port, timeout);
    if (fd < 0)
        return false;
    SSL_CTX *ctx = make_ctx(ver, ver);
    if (!ctx) {
        close(fd);
        return false;
    }
    SSL *ssl = SSL_new(ctx);
    bool ok = false;
    if (ssl) {
        SSL_set_tlsext_host_name(ssl, host);
        SSL_set_fd(ssl, fd);
        ok = SSL_connect(ssl) == 1;
        SSL_free(ssl);
    }
    SSL_CTX_free(ctx);
    close(fd);
    return ok;
}

static void asn1_str(const ASN1_TIME *t, char *buf, size_t len)
{
    buf[0] = '\0';
    if (!t)
        return;
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio)
        return;
    ASN1_TIME_print(bio, t);
    int n = BIO_read(bio, buf, (int)(len - 1));
    if (n > 0)
        buf[n] = '\0';
    else
        buf[0] = '\0';
    BIO_free(bio);
}

#endif /* HAVE_OPENSSL */

int cs_web_collect_tls(const char *host, int port, int timeout,
                       cs_web_tls_report *rep, cs_findings *f, char *err,
                       size_t errlen)
{
    memset(rep, 0, sizeof *rep);
    cs_strlcpy(rep->host, host, sizeof rep->host);
    rep->port = port;
    if (!tls_available()) {
        tls_unavailable(err, errlen);
        return -1;
    }
#ifndef HAVE_OPENSSL
    (void)timeout;
    (void)f;
    return -1;
#else
    int fd = cs_connect_to(host, port, timeout);
    if (fd < 0) {
        snprintf(err, errlen, "cannot connect to %s:%d", host, port);
        return -1;
    }
    SSL_CTX *ctx = make_ctx(0, 0);
    if (!ctx) {
        close(fd);
        snprintf(err, errlen, "cannot create TLS context");
        return -1;
    }
    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        close(fd);
        snprintf(err, errlen, "cannot create TLS session");
        return -1;
    }
    SSL_set_tlsext_host_name(ssl, host);
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) {
        unsigned long e = ERR_get_error();
        char ebuf[256] = "TLS handshake failed";
        if (e)
            ERR_error_string_n(e, ebuf, sizeof ebuf);
        snprintf(err, errlen, "%s", ebuf);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return -1;
    }

    cs_strlcpy(rep->tls_version, SSL_get_version(ssl),
               sizeof rep->tls_version);
    const char *cipher = SSL_get_cipher_name(ssl);
    cs_strlcpy(rep->cipher, cipher ? cipher : "", sizeof rep->cipher);
    long vr = SSL_get_verify_result(ssl);
    rep->chain_ok = vr == X509_V_OK;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    X509 *cert = SSL_get1_peer_certificate(ssl);
#else
    X509 *cert = SSL_get_peer_certificate(ssl);
#endif
    if (!cert) {
        snprintf(err, errlen, "server presented no certificate");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return -1;
    }
    X509_NAME_oneline(X509_get_subject_name(cert), rep->subject,
                      (int)sizeof rep->subject);
    X509_NAME_oneline(X509_get_issuer_name(cert), rep->issuer,
                      (int)sizeof rep->issuer);
    asn1_str(X509_getm_notBefore(cert), rep->valid_from,
             sizeof rep->valid_from);
    asn1_str(X509_getm_notAfter(cert), rep->valid_to, sizeof rep->valid_to);
    int days = 0, secs = 0;
    if (ASN1_TIME_diff(&days, &secs, NULL, X509_getm_notAfter(cert)) == 1) {
        rep->days_left = days;
        rep->expired = days < 0;
    }
    rep->hostname_ok = X509_check_host(cert, host, 0, 0, NULL) == 1;
    rep->self_signed = X509_NAME_cmp(X509_get_subject_name(cert),
                                     X509_get_issuer_name(cert)) == 0;

    EVP_PKEY *pk = X509_get_pubkey(cert);
    if (pk) {
        rep->key_bits = EVP_PKEY_get_bits(pk);
        int id = EVP_PKEY_base_id(pk);
        if (id == EVP_PKEY_RSA)
            cs_strlcpy(rep->key_type, "RSA", sizeof rep->key_type);
        else if (id == EVP_PKEY_EC)
            cs_strlcpy(rep->key_type, "EC", sizeof rep->key_type);
#ifdef EVP_PKEY_ED25519
        else if (id == EVP_PKEY_ED25519)
            cs_strlcpy(rep->key_type, "Ed25519", sizeof rep->key_type);
#endif
        else
            snprintf(rep->key_type, sizeof rep->key_type, "type %d", id);
        EVP_PKEY_free(pk);
    }
    const char *sig = OBJ_nid2ln(X509_get_signature_nid(cert));
    cs_strlcpy(rep->sigalg, sig ? sig : "", sizeof rep->sigalg);
    X509_free(cert);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);

    rep->tls10 = probe_version(host, port, TLS1_VERSION, timeout);
#ifdef TLS1_1_VERSION
    rep->tls11 = probe_version(host, port, TLS1_1_VERSION, timeout);
#endif
    rep->tls12 = probe_version(host, port, TLS1_2_VERSION, timeout);
#ifdef TLS1_3_VERSION
    rep->tls13 = probe_version(host, port, TLS1_3_VERSION, timeout);
#endif

    if (rep->expired)
        cs_findings_add(f, CS_SEV_HIGH, "TLS certificate has expired",
                        rep->valid_to,
                        "Renew the certificate before clients reject it.",
                        NULL);
    else if (rep->days_left >= 0 && rep->days_left < 30)
        cs_findings_add(f, CS_SEV_LOW, "TLS certificate expires soon",
                        rep->valid_to,
                        "Renew the certificate; automate renewal.", NULL);
    if (rep->self_signed)
        cs_findings_add(f, CS_SEV_MEDIUM, "Self-signed TLS certificate",
                        rep->subject,
                        "Use a certificate from a trusted CA for public "
                        "services.", NULL);
    if (!rep->hostname_ok)
        cs_findings_add(f, CS_SEV_HIGH,
                        "Certificate does not match the host name", host,
                        "Issue a certificate whose SAN covers this host.",
                        NULL);
    if (!rep->chain_ok)
        cs_findings_add(f, CS_SEV_MEDIUM,
                        "TLS chain verification failed",
                        "The presented chain is not trusted by the local trust "
                        "store.",
                        "Install the intermediate certificates and use a "
                        "trusted CA.", NULL);
    if (rep->tls10)
        cs_findings_add(f, CS_SEV_HIGH, "TLS 1.0 is accepted",
                        "Deprecated protocol with known weaknesses.",
                        "Disable TLS 1.0 and 1.1; require TLS 1.2 or newer.",
                        NULL);
    else if (rep->tls11)
        cs_findings_add(f, CS_SEV_MEDIUM, "TLS 1.1 is accepted",
                        "Deprecated protocol with known weaknesses.",
                        "Disable TLS 1.1; require TLS 1.2 or newer.", NULL);
    if (rep->key_bits > 0 && rep->key_bits < 2048 &&
        strcmp(rep->key_type, "EC") != 0)
        cs_findings_add(f, CS_SEV_MEDIUM, "Weak certificate key size",
                        rep->key_type,
                        "Use at least RSA 2048-bit or EC P-256 keys.", NULL);
    if (cs_contains_ci(rep->sigalg, "sha1") ||
        cs_contains_ci(rep->sigalg, "md5"))
        cs_findings_add(f, CS_SEV_MEDIUM, "Weak certificate signature",
                        rep->sigalg,
                        "Reissue the certificate with SHA-256 or stronger.",
                        NULL);
    return 0;
#endif
}

void cs_web_print_tls(cs_ctx *ctx, const cs_web_tls_report *rep)
{
    if (ctx->json)
        return;
    cs_section(ctx, "TLS configuration");
    cs_kv(ctx, "Target", "%s:%d", rep->host, rep->port);
    cs_kv(ctx, "Protocol", "%s", rep->tls_version);
    cs_kv(ctx, "Cipher", "%s", rep->cipher);
    cs_kv(ctx, "Subject", "%s", rep->subject);
    cs_kv(ctx, "Issuer", "%s", rep->issuer);
    cs_kv(ctx, "Valid from", "%s", rep->valid_from);
    cs_kv(ctx, "Valid until", "%s (%ld days)", rep->valid_to, rep->days_left);
    cs_kv(ctx, "Key", "%s %d bits", rep->key_type, rep->key_bits);
    cs_kv(ctx, "Signature", "%s", rep->sigalg);
    cs_kv(ctx, "Hostname match", "%s", rep->hostname_ok ? "yes" : "no");
    cs_kv(ctx, "Chain trusted", "%s", rep->chain_ok ? "yes" : "no");
    cs_kv(ctx, "TLS 1.0 / 1.1 / 1.2 / 1.3", "%s / %s / %s / %s",
          rep->tls10 ? "yes" : "no", rep->tls11 ? "yes" : "no",
          rep->tls12 ? "yes" : "no", rep->tls13 ? "yes" : "no");
}
