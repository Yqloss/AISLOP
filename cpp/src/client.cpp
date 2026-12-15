#include <velvetlock/client.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>

namespace velvetlock {

namespace {

using SteadyClock = std::chrono::steady_clock;

int remaining_ms(SteadyClock::time_point deadline) {
    auto now = SteadyClock::now();
    if (now >= deadline) return 0;
    auto diff = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    return static_cast<int>(std::max<int64_t>(1, diff));
}

int poll_fd(int fd, short events, SteadyClock::time_point deadline) {
    while (true) {
        int rem = remaining_ms(deadline);
        if (rem <= 0) return 0;
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = events;
        int rc = ::poll(&pfd, 1, rem);
        if (rc < 0) {
            if (errno == EINTR) continue;
            throw NetError(std::string("poll() failed: ") + std::strerror(errno));
        }
        return rc;
    }
}

} // namespace

RelayClient::~RelayClient() noexcept {
    close();
}

RelayClient::RelayClient(RelayClient&& other) noexcept
    : fd_(other.fd_), pending_frames_(std::move(other.pending_frames_)) {
    other.fd_ = -1;
}

RelayClient& RelayClient::operator=(RelayClient&& other) noexcept {
    if (this != &other) {
        close();
        fd_ = other.fd_;
        pending_frames_ = std::move(other.pending_frames_);
        other.fd_ = -1;
    }
    return *this;
}

void RelayClient::close() noexcept {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    pending_frames_.clear();
}

void RelayClient::connect(const std::string& host, uint16_t port, int timeout_ms) {
    close();

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    std::string port_str = std::to_string(port);
    struct addrinfo* res = nullptr;
    int gai_rc = ::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (gai_rc != 0) {
        throw NetError(std::string("getaddrinfo failed: ") + ::gai_strerror(gai_rc));
    }

    auto deadline = SteadyClock::now() + std::chrono::milliseconds(std::max(1, timeout_ms));
    std::string last_err = "Unable to connect";

    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        int s = ::socket(p->ai_family, p->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, p->ai_protocol);
        if (s < 0) {
            last_err = std::strerror(errno);
            continue;
        }

        int one = 1;
        ::setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

        int rc = ::connect(s, p->ai_addr, p->ai_addrlen);
        if (rc == 0) {
            fd_ = s;
            break;
        }
        if (errno == EINPROGRESS) {
            int prc = poll_fd(s, POLLOUT, deadline);
            if (prc > 0) {
                int so_err = 0;
                socklen_t len = sizeof(so_err);
                if (::getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0 && so_err == 0) {
                    fd_ = s;
                    break;
                }
                last_err = std::strerror(so_err != 0 ? so_err : errno);
            } else {
                last_err = "Connection timed out";
            }
        } else {
            last_err = std::strerror(errno);
        }
        ::close(s);
    }

    ::freeaddrinfo(res);
    if (fd_ < 0) {
        throw NetError("Failed to connect to " + host + ":" + port_str + ": " + last_err);
    }
}

void RelayClient::send_all(const uint8_t* data, size_t len, int timeout_ms) {
    if (fd_ < 0) throw NetError("Socket not connected");
    auto deadline = SteadyClock::now() + std::chrono::milliseconds(std::max(1, timeout_ms));
    size_t sent = 0;
    while (sent < len) {
        int prc = poll_fd(fd_, POLLOUT, deadline);
        if (prc == 0) {
            throw TimeoutError("Timed out sending data to relay");
        }
        ssize_t n = ::send(fd_, data + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            throw NetError(std::string("send() failed: ") + std::strerror(errno));
        }
        if (n == 0) {
            throw NetError("Relay closed connection during send");
        }
        sent += static_cast<size_t>(n);
    }
}

void RelayClient::recv_exact(uint8_t* dst, size_t len, int timeout_ms) {
    if (fd_ < 0) throw NetError("Socket not connected");
    auto deadline = SteadyClock::now() + std::chrono::milliseconds(std::max(1, timeout_ms));
    size_t got = 0;
    while (got < len) {
        int prc = poll_fd(fd_, POLLIN, deadline);
        if (prc == 0) {
            throw TimeoutError("Timed out waiting for relay frame");
        }
        ssize_t n = ::recv(fd_, dst + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            throw NetError(std::string("recv() failed: ") + std::strerror(errno));
        }
        if (n == 0) {
            throw NetError("Relay closed connection");
        }
        got += static_cast<size_t>(n);
    }
}

void RelayClient::send_frame(uint8_t type, std::span<const uint8_t> body, int timeout_ms) {
    size_t frame_len = 1 + body.size();
    if (frame_len > wire::MAX_FRAME_SIZE) {
        throw NetError("Frame exceeds 1 MiB VL1 limit");
    }
    Bytes wire_buf;
    wire_buf.reserve(4 + frame_len);
    std::array<uint8_t, 4> len_be{};
    write_u32_be(len_be.data(), static_cast<uint32_t>(frame_len));
    wire_buf.insert(wire_buf.end(), len_be.begin(), len_be.end());
    wire_buf.push_back(type);
    wire_buf.insert(wire_buf.end(), body.begin(), body.end());
    send_all(wire_buf.data(), wire_buf.size(), timeout_ms);
}

RawFrame RelayClient::recv_raw_frame(int timeout_ms) {
    auto deadline = SteadyClock::now() + std::chrono::milliseconds(std::max(1, timeout_ms));
    std::array<uint8_t, 4> len_be{};
    recv_exact(len_be.data(), 4, remaining_ms(deadline));
    uint32_t frame_len = read_u32_be(len_be.data());
    if (frame_len == 0 || frame_len > wire::MAX_FRAME_SIZE) {
        throw NetError("Invalid VL1 frame length from relay: " + std::to_string(frame_len));
    }
    Bytes buf(frame_len);
    recv_exact(buf.data(), frame_len, remaining_ms(deadline));

    RawFrame frame;
    frame.type = buf[0];
    frame.body.assign(buf.begin() + 1, buf.end());
    return frame;
}

RawFrame RelayClient::wait_for_frame(uint8_t expected_type, int timeout_ms) {
    for (auto it = pending_frames_.begin(); it != pending_frames_.end(); ++it) {
        if (it->type == expected_type) {
            RawFrame f = std::move(*it);
            pending_frames_.erase(it);
            return f;
        }
    }

    auto deadline = SteadyClock::now() + std::chrono::milliseconds(std::max(1, timeout_ms));
    while (true) {
        int rem = remaining_ms(deadline);
        if (rem <= 0) {
            throw TimeoutError("Timed out waiting for expected relay frame type");
        }
        RawFrame f = recv_raw_frame(rem);
        if (f.type == expected_type) {
            return f;
        }
        // Discard unsolicited/late ACKs when waiting for DELIVER so queue stays clean
        if (!(expected_type == wire::TYPE_DELIVER && f.type == wire::TYPE_ACK)) {
            pending_frames_.push_back(std::move(f));
        }
    }
}

AckResponse RelayClient::parse_ack(const RawFrame& frame) {
    if (frame.type != wire::TYPE_ACK || frame.body.size() < 9) {
        throw NetError("Malformed ACK frame from relay");
    }
    AckResponse ack;
    ack.msg_id = read_u64_be(frame.body.data());
    ack.status = frame.body[8];
    return ack;
}

void RelayClient::register_mailbox(const Key32& mailbox, int timeout_ms) {
    send_frame(wire::TYPE_REGISTER, mailbox, timeout_ms);

    // Non-blocking / brief check (50ms) to consume an optional REGISTER ACK
    // without dropping any immediately flushed queued DELIVER messages.
    int probe_ms = std::min(timeout_ms, 50);
    if (probe_ms <= 0) return;

    auto deadline = SteadyClock::now() + std::chrono::milliseconds(probe_ms);
    int prc = poll_fd(fd_, POLLIN, deadline);
    if (prc > 0) {
        RawFrame f = recv_raw_frame(std::max(50, timeout_ms));
        if (f.type == wire::TYPE_ACK) {
            AckResponse ack = parse_ack(f);
            if (ack.status == wire::ACK_ERR) {
                throw NetError("Relay rejected REGISTER with ACK_ERR");
            }
        } else {
            pending_frames_.push_back(std::move(f));
        }
    }
}

AckResponse RelayClient::send_blob(const Key32& dest_mailbox,
                                   uint32_t ttl_secs,
                                   std::span<const uint8_t> blob,
                                   int timeout_ms) {
    Bytes body;
    body.reserve(32 + 4 + blob.size());
    body.insert(body.end(), dest_mailbox.begin(), dest_mailbox.end());
    std::array<uint8_t, 4> ttl_be{};
    write_u32_be(ttl_be.data(), ttl_secs);
    body.insert(body.end(), ttl_be.begin(), ttl_be.end());
    body.insert(body.end(), blob.begin(), blob.end());

    send_frame(wire::TYPE_SEND, body, timeout_ms);
    RawFrame resp = wait_for_frame(wire::TYPE_ACK, timeout_ms);
    return parse_ack(resp);
}

DeliverMessage RelayClient::recv_deliver(int timeout_ms, bool auto_ack) {
    RawFrame frame = wait_for_frame(wire::TYPE_DELIVER, timeout_ms);
    if (frame.body.size() < 16) {
        throw NetError("Malformed DELIVER frame from relay");
    }
    DeliverMessage msg;
    msg.msg_id = read_u64_be(frame.body.data());
    msg.timestamp_ms = read_u64_be(frame.body.data() + 8);
    msg.blob.assign(frame.body.begin() + 16, frame.body.end());

    if (auto_ack) {
        send_ack(msg.msg_id, wire::ACK_OK, std::min(timeout_ms, 5000));
    }
    return msg;
}

void RelayClient::send_ack(uint64_t msg_id, uint8_t status, int timeout_ms) {
    std::array<uint8_t, 9> body{};
    write_u64_be(body.data(), msg_id);
    body[8] = status;
    send_frame(wire::TYPE_ACK, body, timeout_ms);
}

uint64_t RelayClient::ping(uint64_t nonce, int timeout_ms) {
    std::array<uint8_t, 8> body{};
    write_u64_be(body.data(), nonce);
    send_frame(wire::TYPE_PING, body, timeout_ms);
    RawFrame resp = wait_for_frame(wire::TYPE_PONG, timeout_ms);
    if (resp.body.size() < 8) {
        throw NetError("Malformed PONG frame");
    }
    return read_u64_be(resp.body.data());
}

AckResponse RelayClient::deaddrop_put(const Key32& drop_hash,
                                      uint32_t ttl_secs,
                                      std::span<const uint8_t> blob,
                                      int timeout_ms) {
    Bytes body;
    body.reserve(32 + 4 + blob.size());
    body.insert(body.end(), drop_hash.begin(), drop_hash.end());
    std::array<uint8_t, 4> ttl_be{};
    write_u32_be(ttl_be.data(), ttl_secs);
    body.insert(body.end(), ttl_be.begin(), ttl_be.end());
    body.insert(body.end(), blob.begin(), blob.end());

    send_frame(wire::TYPE_DEADDROP_PUT, body, timeout_ms);
    RawFrame resp = wait_for_frame(wire::TYPE_ACK, timeout_ms);
    return parse_ack(resp);
}

std::optional<Bytes> RelayClient::deaddrop_get(const Key32& drop_hash, int timeout_ms) {
    send_frame(wire::TYPE_DEADDROP_GET, drop_hash, timeout_ms);
    RawFrame resp = wait_for_frame(wire::TYPE_DEADDROP_DATA, timeout_ms);
    if (resp.body.empty()) {
        throw NetError("Malformed DEADDROP_DATA frame");
    }
    if (resp.body[0] == 0) {
        return std::nullopt;
    }
    return Bytes(resp.body.begin() + 1, resp.body.end());
}

RelayInfo RelayClient::relay_info(int timeout_ms) {
    send_frame(wire::TYPE_RELAY_INFO_REQ, {}, timeout_ms);
    RawFrame resp = wait_for_frame(wire::TYPE_RELAY_INFO_RESP, timeout_ms);
    if (resp.body.size() < 40) {
        throw NetError("Malformed RELAY_INFO_RESP frame");
    }
    RelayInfo info;
    std::memcpy(info.relay_pub.data(), resp.body.data(), 32);
    info.active_mailboxes = read_u32_be(resp.body.data() + 32);
    info.queued_blobs = read_u32_be(resp.body.data() + 36);
    return info;
}

AckResponse RelayClient::publish_bundle(const Key32& mailbox,
                                        const Key32& ik_pub,
                                        const Key32& spk_pub,
                                        int timeout_ms) {
    std::array<uint8_t, 96> body{};
    std::memcpy(body.data(), mailbox.data(), 32);
    std::memcpy(body.data() + 32, ik_pub.data(), 32);
    std::memcpy(body.data() + 64, spk_pub.data(), 32);
    send_frame(wire::TYPE_PUBLISH_BUNDLE, body, timeout_ms);
    RawFrame resp = wait_for_frame(wire::TYPE_ACK, timeout_ms);
    return parse_ack(resp);
}

std::optional<PrekeyBundle> RelayClient::fetch_bundle(const Key32& mailbox, int timeout_ms) {
    send_frame(wire::TYPE_FETCH_BUNDLE, mailbox, timeout_ms);
    RawFrame resp = wait_for_frame(wire::TYPE_BUNDLE_RESP, timeout_ms);
    if (resp.body.empty()) {
        throw NetError("Malformed BUNDLE_RESP frame");
    }
    if (resp.body[0] == 0) {
        return std::nullopt;
    }
    if (resp.body.size() < 65) {
        throw NetError("Truncated BUNDLE_RESP payload");
    }
    PrekeyBundle bundle;
    std::memcpy(bundle.ik_pub.data(), resp.body.data() + 1, 32);
    std::memcpy(bundle.spk_pub.data(), resp.body.data() + 33, 32);
    return bundle;
}

AckResponse RelayClient::onion_send(std::span<const uint8_t> vl1o_blob, int timeout_ms) {
    send_frame(wire::TYPE_ONION_SEND, vl1o_blob, timeout_ms);
    // Check if an ACK is already buffered
    for (auto it = pending_frames_.begin(); it != pending_frames_.end(); ++it) {
        if (it->type == wire::TYPE_ACK) {
            AckResponse ack = parse_ack(*it);
            pending_frames_.erase(it);
            return ack;
        }
    }
    // Wait for ACK (or stop cleanly if a DELIVER arrives first or relay does not ACK onion)
    int wait_ms = std::min(timeout_ms, 1500);
    auto deadline = SteadyClock::now() + std::chrono::milliseconds(std::max(1, wait_ms));
    int prc = poll_fd(fd_, POLLIN, deadline);
    if (prc > 0) {
        RawFrame f = recv_raw_frame(std::max(50, timeout_ms));
        if (f.type == wire::TYPE_ACK) {
            return parse_ack(f);
        }
        pending_frames_.push_back(std::move(f));
    }
    return AckResponse{0, wire::ACK_OK};
}

} // namespace velvetlock
