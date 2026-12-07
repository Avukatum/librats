#pragma once

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string_view>

namespace librats {

struct DhtScrapeStats {
    std::size_t responses = 0;       // valid pairs of BEP 33 filters
    std::size_t peer_endpoints = 0;  // unique endpoints returned by normal get_peers
    std::optional<double> seeders;
    std::optional<double> leechers;
    bool requested = false;  // at least one scrape=1 datagram was sent
    bool completed = false;  // traversal converged rather than being cancelled
};
using DhtScrapeCallback = std::function<void(const DhtScrapeStats&)>;

namespace dht {
// Client-side only. No fallback classification of legacy peers, no announcements.
class ScrapeAccumulator {
public:
    static constexpr std::size_t bytes = 256;
    using Filter = std::array<std::uint8_t, bytes>;

    void add(std::string_view seeds, std::string_view peers) {
        if (seeds.size() != bytes || peers.size() != bytes) return;
        for (std::size_t i = 0; i < bytes; ++i) {
            seeds_[i] |= static_cast<std::uint8_t>(seeds[i]);
            peers_[i] |= static_cast<std::uint8_t>(peers[i]);
        }
        ++responses_;
    }

    static std::optional<double> estimate(const Filter& filter) {
        constexpr double m = bytes * 8;
        std::size_t zeros = 0;
        for (auto byte : filter)
            for (unsigned bit = 0; bit < 8; ++bit)
                if ((byte & (1u << bit)) == 0) ++zeros;
        // Saturated and near-saturated filters cannot be estimated reliably.
        if (zeros < 6) return std::nullopt;
        if (zeros == static_cast<std::size_t>(m)) return 0.0;
        return std::log(zeros / m) / (2 * std::log1p(-1 / m));
    }

    DhtScrapeStats result(std::size_t peer_endpoints) const {
        DhtScrapeStats stats;
        stats.responses = responses_;
        stats.peer_endpoints = peer_endpoints;
        if (responses_) {
            stats.seeders = estimate(seeds_);
            stats.leechers = estimate(peers_);
        }
        return stats;
    }
private:
    Filter seeds_{};
    Filter peers_{};
    std::size_t responses_ = 0;
};
} // namespace dht
} // namespace librats
