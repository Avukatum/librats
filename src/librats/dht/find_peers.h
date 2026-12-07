#pragma once

/**
 * @file find_peers.h
 * @brief get_peers lookup: find the peers announced under an info-hash (BEP 5).
 *
 * An iterative lookup toward the info-hash. Along the way it collects peer
 * endpoints from "values" replies (delivered incrementally, then once more in full
 * on completion) and the write tokens nodes hand out — the tokens are what an
 * announce needs, so Announce builds directly on this.
 */

#include "librats/dht/id.h"
#include "librats/dht/scrape.h"
#include "librats/dht/observer.h"
#include "librats/dht/traversal.h"

#include <functional>
#include <map>
#include <string>
#include <vector>

namespace librats {
struct KrpcMessage;

namespace dht {

class FindPeers : public Traversal {
public:
    // Called with each batch of newly-discovered peers as the lookup runs.
    using PeersCallback = std::function<void(const std::vector<Address>&)>;
    // Called once when the lookup converges, with every peer found.
    using DoneCallback  = std::function<void(const std::vector<Address>&)>;

    FindPeers(RoutingTable& table, RpcManager& rpc, const NodeId& self, const InfoHash& info_hash,
              PeersCallback on_peers, DoneCallback on_done);

    void got_peers(const std::vector<Address>& peers);          // from a values reply
    void got_token(const NodeId& id, const std::string& token); // from a node's reply
    void set_scrape_callback(DhtScrapeCallback cb) { scrape_callback_ = std::move(cb); }
    void got_scrape(const KrpcMessage& msg);
    // Passive collection piggybacks on existing queries. Explicit subscribers
    // own only a result callback, never a BitTorrent Torrent pointer.
    void enable_scrape(bool enabled = true) { collect_scrape_ = enabled; }
    bool scrape_enabled() const { return collect_scrape_ || bool(scrape_callback_) || scrape_only_; }
    bool passive_tail() const { return passive_tail_; }
    void retain_passive_tail(TimePoint now) {
        detach_peer_callbacks();
        passive_tail_ = true;
        passive_deadline_ = now + std::chrono::seconds(15);
    }
    DhtScrapeStats scrape_snapshot() const {
        auto stats = scrape_.result(peers_.size());
        stats.requested = scrape_requested_;
        stats.completed = finished();
        return stats;
    }
    void subscribe_scrape(DhtScrapeCallback cb, TimePoint now) {
        if (scrape_waiters_.empty()) scrape_deadline_ = now + std::chrono::seconds(90);
        scrape_waiters_.push_back(std::move(cb));
    }
    bool has_scrape_waiters() const { return !scrape_waiters_.empty(); }
    std::vector<DhtScrapeCallback> take_scrape_waiters() {
        std::vector<DhtScrapeCallback> result;
        result.swap(scrape_waiters_);
        return result;
    }
    // Expire only explicit statistics subscribers; a normal BT lookup is not
    // cancelled by this deadline. A statistics-only lookup can be erased.
    bool expire_scrape_waiters(TimePoint now);
    bool scrape_only() const { return scrape_only_; }
    void detach_peer_callbacks() { on_peers_ = {}; on_done_ = {}; scrape_only_ = true; }

    // BEP 32: which node families to ask for ("n4" / "n6"). Empty = unspecified.
    void set_want(std::vector<std::string> want) { want_ = std::move(want); }

protected:
    bool invoke(const ObserverPtr& o, TimePoint now) override;
    ObserverPtr make_observer(const NodeId& id, const Address& ep) override;
    void on_complete() override;
    const char* name() const override { return "find_peers"; }

    // The write token each responding node gave us, keyed by node id (Announce reads
    // this). std::map avoids needing a NodeId hash; the map only ever holds ~k entries.
    std::map<NodeId, std::string> tokens_;

private:
    PeersCallback on_peers_;
    DoneCallback  on_done_;
    std::vector<Address> peers_;        // all unique peers found
    std::vector<std::string> want_;     // BEP 32 family hint for our queries
    DhtScrapeCallback scrape_callback_;
    ScrapeAccumulator scrape_;
    bool collect_scrape_ = false;
    bool scrape_requested_ = false;
    bool scrape_only_ = false;
    bool next_passive_scrape_ = true;
    bool passive_tail_ = false;
    TimePoint passive_deadline_{};
    TimePoint scrape_deadline_{};
    std::vector<DhtScrapeCallback> scrape_waiters_;
};

class FindPeersObserver : public TraversalObserver {
public:
    FindPeersObserver(FindPeers& owner, const NodeId& id, const Address& ep)
        : TraversalObserver(owner, id, ep), owner_(owner) {}

protected:
    void parse_reply(const KrpcMessage& msg) override;

private:
    FindPeers& owner_;
};

} // namespace dht
} // namespace librats
