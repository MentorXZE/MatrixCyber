/* CyberSift - randomness helpers. SPDX-License-Identifier: MIT */
#include "utils.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

static int fill_urandom(void *buf, size_t len)
{
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, (char *)buf + got, len - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (r == 0)
            break;
        got += (size_t)r;
    }
    close(fd);
    return got == len ? 0 : -1;
}

int cs_random_bytes(void *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t r = getrandom((char *)buf + got, len - got, 0);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return fill_urandom(buf, len);
        }
        got += (size_t)r;
    }
    return 0;
}

double cs_random_double(void)
{
    uint64_t v = 0;
    if (cs_random_bytes(&v, sizeof v) != 0)
        return 0.5;
    return (double)(v >> 11) / (double)(1ULL << 53);
}
