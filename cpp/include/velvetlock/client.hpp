#pragma once

#include <velvetlock/crypto.hpp>

#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace velvetlock {

class NetError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class TimeoutError : public NetError {
public:
    using NetError::NetError;
};

namespace wire {

constexpr size_t MAX_FRAME_SIZE = 1024 * 1024; // 1 MiB

constexpr uint8_t TYPE_REGISTER       = 0x01;
constexpr uint8_t TYPE_SEND           = 0x02;
constexpr uint8_t TYPE_DELIVER        = 0x03;
constexpr uint8_t TYPE_ACK            = 0x04;
constexpr uint8_t TYPE_PING           = 0x05;
constexpr uint8_t TYPE_PONG           = 0x06;
constexpr uint8_t TYPE_DEADDROP_PUT   = 0x07;
constexpr uint8_t TYPE_DEADDROP_GET   = 0x08;
constexpr uint8_t TYPE_DEADDROP_DATA  = 0x09;
constexpr uint8_t TYPE_RELAY_INFO_REQ = 0x0A;
constexpr uint8_t TYPE_RELAY_INFO_RESP= 0x0B;
constexpr uint8_t TYPE_PUBLISH_BUNDLE = 0x0C;
constexpr uint8_t TYPE_FETCH_BUNDLE   = 0x0D;
constexpr uint8_t TYPE_BUNDLE_RESP    = 0x0E;
constexpr uint8_t TYPE_ONION_SEND     = 0x0F;

constexpr uint8_t ACK_OK     = 0;
constexpr uint8_t ACK_QUEUED = 1;
constexpr uint8_t ACK_ERR    = 2;

} // namespace wire

struct RawFrame {
    uint8_t type = 0;
    Bytes body;
};

struct DeliverMessage {
    uint64_t msg_id = 0;
    uint64_t timestamp_ms = 0;
    Bytes blob;
};

struct AckResponse {
    uint64_t msg_id = 0;
    uint8_t status = 0;
};

struct RelayInfo {
    Key32 relay_pub{};
    uint32_t active_mailboxes = 0;
    uint32_t queued_blobs = 0;
};

struct PrekeyBundle {
    Key32 ik_pub{};
    Key32 spk_pub{};
};

class RelayClient {
public:
    RelayClient() noexcept = default;
    ~RelayClient() noexcept;

    RelayClient(const RelayClient&) = delete;
    RelayClient& operator=(const RelayClient&) = delete;
    RelayClient(RelayClient&& other) noexcept;
    RelayClient& operator=(RelayClient&& other) noexcept;

    void connect(const std::string& host, uint16_t port, int timeout_ms = 10000);
    void close() noexcept;
    bool is_connected() const noexcept { return fd_ >= 0; }

    // Low-level framed I/O
    void send_frame(uint8_t type, std::span<const uint8_t> body, int timeout_ms = 10000);
    RawFrame recv_raw_frame(int timeout_ms = 10000);

    // High-level VL1 relay operations
    void register_mailbox(const Key32& mailbox_id, int timeout_ms = 10000);

    AckResponse send_blob(const Key32& dest_mailbox,
                          uint32_t ttl_secs,
                          std::span<const uint8_t> blob,
                          int timeout_ms = 10000);

    DeliverMessage recv_deliver(int timeout_ms = 10000, bool auto_ack = true);

    void send_ack(uint64_t msg_id, uint8_t status = wire::ACK_OK, int timeout_ms = 5000);

    uint64_t ping(uint64_t nonce, int timeout_ms = 10000);

    AckResponse deaddrop_put(const Key32& drop_hash,
                             uint32_t ttl_secs,
                             std::span<const uint8_t> blob,
                             int timeout_ms = 10000);

    std::optional<Bytes> deaddrop_get(const Key32& drop_hash, int timeout_ms = 10000);

    RelayInfo relay_info(int timeout_ms = 10000);

    AckResponse publish_bundle(const Key32& mailbox_id,
                               const Key32& ik_pub,
                               const Key32& spk_pub,
                               int timeout_ms = 10000);

    std::optional<PrekeyBundle> fetch_bundle(const Key32& mailbox_id, int timeout_ms = 10000);

    AckResponse onion_send(std::span<const uint8_t> vl1o_blob, int timeout_ms = 10000);

private:
    int fd_ = -1;
    std::deque<RawFrame> pending_frames_;

    void send_all(const uint8_t* data, size_t len, int timeout_ms);
    void recv_exact(uint8_t* dst, size_t len, int timeout_ms);
    RawFrame wait_for_frame(uint8_t expected_type, int timeout_ms);
    static AckResponse parse_ack(const RawFrame& frame);
};

} // namespace velvetlock
