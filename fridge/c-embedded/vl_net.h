/*
 * VelvetLock Protocol v1 (VL1) - Minimal Zero-Malloc POSIX TCP Wire Client
 */
#ifndef VL_NET_H
#define VL_NET_H

#include <stddef.h>
#include <stdint.h>

#define VL_FRAME_REGISTER        0x01
#define VL_FRAME_SEND            0x02
#define VL_FRAME_DELIVER         0x03
#define VL_FRAME_ACK             0x04
#define VL_FRAME_PING            0x05
#define VL_FRAME_PONG            0x06
#define VL_FRAME_DEADDROP_PUT    0x07
#define VL_FRAME_DEADDROP_GET    0x08
#define VL_FRAME_DEADDROP_DATA   0x09
#define VL_FRAME_RELAY_INFO_REQ  0x0A
#define VL_FRAME_RELAY_INFO_RESP 0x0B
#define VL_FRAME_PUBLISH_BUNDLE  0x0C
#define VL_FRAME_FETCH_BUNDLE    0x0D
#define VL_FRAME_BUNDLE_RESP     0x0E
#define VL_FRAME_ONION_SEND      0x0F

#define VL_ACK_OK     0
#define VL_ACK_QUEUED 1
#define VL_ACK_ERR    2

#define VL_NET_OK       0
#define VL_NET_ERR     -1
#define VL_NET_TIMEOUT -2

/* Connect TCP socket to host:port with timeout (returns fd >= 0, or < 0) */
int  vl_net_connect(const char *host, uint16_t port, int timeout_ms);
void vl_net_close(int fd);

/* Low-level VL1 TCP framing: u32_be(len) || frame */
int vl_net_send_frame(int fd, const uint8_t *frame, size_t len, int timeout_ms);
int vl_net_recv_frame(int fd, uint8_t *buf, size_t cap, size_t *out_len, int timeout_ms);

/* High-level VL1 relay commands (all zero-malloc) */
int vl_net_register(int fd, const uint8_t mailbox_id[32], int timeout_ms);
int vl_net_send_blob(int fd, const uint8_t dest_mailbox[32], uint32_t ttl_secs,
                     const uint8_t *blob, size_t blob_len, int timeout_ms);
int vl_net_send_onion(int fd, const uint8_t *vl1o, size_t vl1o_len, int timeout_ms);
int vl_net_send_ack(int fd, uint64_t msg_id, uint8_t status, int timeout_ms);
int vl_net_send_ping(int fd, uint64_t nonce, int timeout_ms);
int vl_net_send_relay_info_req(int fd, int timeout_ms);

/* Frame parsers */
int vl_net_parse_deliver(const uint8_t *frame, size_t len,
                         uint64_t *out_msg_id, uint64_t *out_ts_ms,
                         const uint8_t **out_blob, size_t *out_blob_len);
int vl_net_parse_ack(const uint8_t *frame, size_t len,
                     uint64_t *out_msg_id, uint8_t *out_status);
int vl_net_parse_relay_info(const uint8_t *frame, size_t len,
                            uint8_t out_relay_pub[32],
                            uint32_t *out_active_mailboxes,
                            uint32_t *out_queued_blobs);

/* Monotonic clock helper in milliseconds */
int64_t vl_now_ms(void);

#endif /* VL_NET_H */
