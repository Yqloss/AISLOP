/*
 * VelvetLock Protocol v1 (VL1) - Minimal Zero-Malloc POSIX TCP Wire Client
 */
#define _POSIX_C_SOURCE 200809L

#include "vl_net.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static uint32_t net_load32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] <<  8) |
           ((uint32_t)p[3]);
}

static uint64_t net_load64_be(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] <<  8) |
           ((uint64_t)p[7]);
}

static void net_store32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >>  8);
    p[3] = (uint8_t)(v);
}

static void net_store64_be(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >>  8);
    p[7] = (uint8_t)(v);
}

int64_t vl_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static int wait_fd(int fd, short events, int64_t deadline_ms) {
    for (;;) {
        struct pollfd pfd;
        int64_t rem = deadline_ms - vl_now_ms();
        int rc;

        if (rem <= 0) {
            return VL_NET_TIMEOUT;
        }
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        rc = poll(&pfd, 1, (int)(rem > 60000 ? 60000 : rem));
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return VL_NET_ERR;
        }
        if (rc == 0) {
            continue;
        }
        if (pfd.revents & (POLLERR | POLLNVAL)) {
            return VL_NET_ERR;
        }
        if (pfd.revents & (events | POLLHUP)) {
            return VL_NET_OK;
        }
    }
}

static int write_all(int fd, const uint8_t *data, size_t len, int64_t deadline_ms) {
    size_t sent = 0;
    while (sent < len) {
        int wr = wait_fd(fd, POLLOUT, deadline_ms);
        ssize_t n;
        if (wr != VL_NET_OK) {
            return wr;
        }
        n = send(fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return VL_NET_ERR;
        }
        if (n == 0) {
            return VL_NET_ERR;
        }
        sent += (size_t)n;
    }
    return VL_NET_OK;
}

static int read_all(int fd, uint8_t *buf, size_t len, int64_t deadline_ms) {
    size_t got = 0;
    while (got < len) {
        int wr = wait_fd(fd, POLLIN, deadline_ms);
        ssize_t n;
        if (wr != VL_NET_OK) {
            return wr;
        }
        n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return VL_NET_ERR;
        }
        if (n == 0) {
            return VL_NET_ERR;
        }
        got += (size_t)n;
    }
    return VL_NET_OK;
}

int vl_net_connect(const char *host, uint16_t port, int timeout_ms) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *rp;
    char port_str[16];
    int fd = -1;
    int64_t deadline = vl_now_ms() + (int64_t)timeout_ms;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    if (getaddrinfo(host, port_str, &hints, &res) != 0) {
        return -1;
    }

    for (rp = res; rp != NULL; rp = rp->ai_next) {
        int flags;
        int opt = 1;
        int rc;

        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) {
            continue;
        }
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));

        flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) {
            (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }

        rc = connect(fd, rp->ai_addr, rp->ai_addrlen);
        if (rc == 0) {
            break;
        }
        if (errno == EINPROGRESS) {
            int wr = wait_fd(fd, POLLOUT, deadline);
            if (wr == VL_NET_OK) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                    break;
                }
            }
        }
        close(fd);
        fd = -1;
    }

    freeaddrinfo(res);
    return fd;
}

void vl_net_close(int fd) {
    if (fd >= 0) {
        close(fd);
    }
}

int vl_net_send_frame(int fd, const uint8_t *frame, size_t len, int timeout_ms) {
    uint8_t hdr[4];
    int64_t deadline = vl_now_ms() + (int64_t)timeout_ms;
    int rc;

    if (len == 0 || len > 1048576U) {
        return VL_NET_ERR;
    }
    net_store32_be(hdr, (uint32_t)len);
    rc = write_all(fd, hdr, 4, deadline);
    if (rc != VL_NET_OK) {
        return rc;
    }
    return write_all(fd, frame, len, deadline);
}

int vl_net_recv_frame(int fd, uint8_t *buf, size_t cap, size_t *out_len, int timeout_ms) {
    uint8_t hdr[4];
    uint32_t flen;
    int64_t deadline = vl_now_ms() + (int64_t)timeout_ms;
    int rc;

    rc = read_all(fd, hdr, 4, deadline);
    if (rc != VL_NET_OK) {
        return rc;
    }
    flen = net_load32_be(hdr);
    if (flen == 0 || (size_t)flen > cap || flen > 1048576U) {
        return VL_NET_ERR;
    }
    rc = read_all(fd, buf, (size_t)flen, deadline);
    if (rc != VL_NET_OK) {
        return rc;
    }
    *out_len = (size_t)flen;
    return VL_NET_OK;
}

int vl_net_register(int fd, const uint8_t mailbox_id[32], int timeout_ms) {
    uint8_t frame[33];
    frame[0] = VL_FRAME_REGISTER;
    memcpy(frame + 1, mailbox_id, 32);
    return vl_net_send_frame(fd, frame, sizeof(frame), timeout_ms);
}

int vl_net_send_blob(int fd, const uint8_t dest_mailbox[32], uint32_t ttl_secs,
                     const uint8_t *blob, size_t blob_len, int timeout_ms) {
    uint8_t hdr[4 + 1 + 32 + 4];
    size_t frame_len = 1 + 32 + 4 + blob_len;
    int64_t deadline = vl_now_ms() + (int64_t)timeout_ms;
    int rc;

    if (frame_len > 1048576U) {
        return VL_NET_ERR;
    }
    net_store32_be(hdr, (uint32_t)frame_len);
    hdr[4] = VL_FRAME_SEND;
    memcpy(hdr + 5, dest_mailbox, 32);
    net_store32_be(hdr + 37, ttl_secs);

    rc = write_all(fd, hdr, sizeof(hdr), deadline);
    if (rc != VL_NET_OK) {
        return rc;
    }
    return write_all(fd, blob, blob_len, deadline);
}

int vl_net_send_onion(int fd, const uint8_t *vl1o, size_t vl1o_len, int timeout_ms) {
    uint8_t hdr[5];
    size_t frame_len = 1 + vl1o_len;
    int64_t deadline = vl_now_ms() + (int64_t)timeout_ms;
    int rc;

    if (frame_len > 1048576U) {
        return VL_NET_ERR;
    }
    net_store32_be(hdr, (uint32_t)frame_len);
    hdr[4] = VL_FRAME_ONION_SEND;

    rc = write_all(fd, hdr, sizeof(hdr), deadline);
    if (rc != VL_NET_OK) {
        return rc;
    }
    return write_all(fd, vl1o, vl1o_len, deadline);
}

int vl_net_send_ack(int fd, uint64_t msg_id, uint8_t status, int timeout_ms) {
    uint8_t frame[10];
    frame[0] = VL_FRAME_ACK;
    net_store64_be(frame + 1, msg_id);
    frame[9] = status;
    return vl_net_send_frame(fd, frame, sizeof(frame), timeout_ms);
}

int vl_net_send_ping(int fd, uint64_t nonce, int timeout_ms) {
    uint8_t frame[9];
    frame[0] = VL_FRAME_PING;
    net_store64_be(frame + 1, nonce);
    return vl_net_send_frame(fd, frame, sizeof(frame), timeout_ms);
}

int vl_net_send_relay_info_req(int fd, int timeout_ms) {
    uint8_t frame[1] = { VL_FRAME_RELAY_INFO_REQ };
    return vl_net_send_frame(fd, frame, sizeof(frame), timeout_ms);
}

int vl_net_parse_deliver(const uint8_t *frame, size_t len,
                         uint64_t *out_msg_id, uint64_t *out_ts_ms,
                         const uint8_t **out_blob, size_t *out_blob_len) {
    if (len < 17 || frame[0] != VL_FRAME_DELIVER) {
        return -1;
    }
    if (out_msg_id)   *out_msg_id   = net_load64_be(frame + 1);
    if (out_ts_ms)    *out_ts_ms    = net_load64_be(frame + 9);
    if (out_blob)     *out_blob     = frame + 17;
    if (out_blob_len) *out_blob_len = len - 17;
    return 0;
}

int vl_net_parse_ack(const uint8_t *frame, size_t len,
                     uint64_t *out_msg_id, uint8_t *out_status) {
    if (len < 10 || frame[0] != VL_FRAME_ACK) {
        return -1;
    }
    if (out_msg_id) *out_msg_id = net_load64_be(frame + 1);
    if (out_status) *out_status = frame[9];
    return 0;
}

int vl_net_parse_relay_info(const uint8_t *frame, size_t len,
                            uint8_t out_relay_pub[32],
                            uint32_t *out_active_mailboxes,
                            uint32_t *out_queued_blobs) {
    if (len < 41 || frame[0] != VL_FRAME_RELAY_INFO_RESP) {
        return -1;
    }
    if (out_relay_pub)        memcpy(out_relay_pub, frame + 1, 32);
    if (out_active_mailboxes) *out_active_mailboxes = net_load32_be(frame + 33);
    if (out_queued_blobs)     *out_queued_blobs     = net_load32_be(frame + 37);
    return 0;
}
