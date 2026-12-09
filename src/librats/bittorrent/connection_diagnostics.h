#pragma once
#include <array>
#include <chrono>
#include <cstdint>
#include <cstddef>
#include <string>

namespace librats::bittorrent {

// Reactor-owned, fixed-size accounting. Per-link counters are not per-infohash
// counters; the latter are still provided by Metadata milestones.
struct ConnectionDiagnostics {
    using Clock = std::chrono::steady_clock;
    struct Latency {
        std::uint64_t count = 0, sum_ms = 0, max_ms = 0;
        std::array<std::uint64_t, 6> buckets{}; // <=100/500/1000/3000/10000ms, longer
        void add(Clock::duration duration) noexcept {
            const auto v = std::chrono::duration_cast<std::chrono::milliseconds>(duration).count();
            const auto ms = v > 0 ? static_cast<std::uint64_t>(v) : 0;
            ++count; sum_ms += ms;
            if (ms > max_ms) max_ms = ms;
            ++buckets[ms<=100?0:ms<=500?1:ms<=1000?2:ms<=3000?3:ms<=10000?4:5];
        }
    };
    struct ErrorCode { int code = 0; std::uint64_t count = 0; };
    std::uint64_t dial = 0, start_failed = 0, connect_timeout = 0,
        connect_error = 0, orphan = 0, pending_cancelled = 0, poll_add_failed = 0,
        created = 0, connected = 0, handshake = 0, extended = 0, metadata_source = 0,
        metadata_success = 0, closed = 0, freed = 0, freed_without_close = 0,
        preconnect_closed = 0, prehandshake_closed = 0,
        local_release = 0, timeout_close = 0, reset_close = 0,
        io_close = 0, protocol_close = 0, eof_close = 0, other_close = 0;
    std::uint64_t cancelled_owner_removed = 0, cancelled_paused = 0,
        stale_completion = 0, pending_cap_rejected = 0, promotion_cap_rejected = 0;
    std::uint64_t extended_tx_attempt = 0, listen_port_advertised_attempt = 0;
    Latency connect_ok, connect_fail, handshake_latency, cancelled_age;
    std::array<ErrorCode,32> socket_errors{};
    std::uint64_t socket_errors_other = 0;
    void record_socket_error(int code) noexcept {
        for (auto& e : socket_errors) {
            if (e.count && e.code == code) { ++e.count; return; }
            if (!e.count) { e.code = code; e.count = 1; return; }
        }
        ++socket_errors_other;
    }
    void record_close(const std::string& reason, bool transport_up, bool wire_up) noexcept {
        ++closed;
        if (!transport_up) ++preconnect_closed;
        if (!wire_up) ++prehandshake_closed;
        if (reason == "torrent stopped" || reason == "torrent removed" || reason == "torrent paused")
            ++local_release;
        else if (reason.find("timeout") != std::string::npos || reason.find("timed out") != std::string::npos)
            ++timeout_close;
        else if (reason.find("reset") != std::string::npos) ++reset_close;
        else if (reason == "recv error" || reason == "send error" || reason == "socket error") ++io_close;
        else if (reason == "peer closed connection") ++eof_close;
        else if (reason.find("handshake") != std::string::npos || reason.find("protocol") != std::string::npos ||
                 reason.find("info-hash") != std::string::npos || reason == "malformed message" ||
                 reason == "oversize message" || reason == "unknown torrent" ||
                 reason == "plaintext peer refused: encryption required")
            ++protocol_close;
        else ++other_close;
    }
};
} // namespace librats::bittorrent
