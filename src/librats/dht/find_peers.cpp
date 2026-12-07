#include "librats/dht/find_peers.h"
#include "librats/dht/krpc.h"

#include <algorithm>
#include <utility>

namespace librats {
namespace dht {

FindPeers::FindPeers(RoutingTable& table, RpcManager& rpc, const NodeId& self,
                     const InfoHash& info_hash, PeersCallback on_peers, DoneCallback on_done)
    : Traversal(table, rpc, self, info_hash),
      on_peers_(std::move(on_peers)),
      on_done_(std::move(on_done)) {}

void FindPeers::got_peers(const std::vector<Address>& peers) {
    std::vector<Address> fresh;
    for (const auto& p : peers) {
        if (std::find(peers_.begin(), peers_.end(), p) == peers_.end()) {
            peers_.push_back(p);
            fresh.push_back(p);
        }
    }
    if (!fresh.empty() && on_peers_) on_peers_(fresh);
}

void FindPeers::got_token(const NodeId& id, const std::string& token) {
    if (token.empty()) return;
    tokens_.emplace(id, token);  // first token from a node wins
}

bool FindPeers::invoke(const ObserverPtr& o, TimePoint now) {
    KrpcMessage msg = KrpcProtocol::create_get_peers_query(/*txn set by rpc*/ "", self_, target());
    msg.want = want_;  // BEP 32: ask for our own family's nodes
    // A BEP 33 server may omit values entirely. Only a statistics-only search
    // uses scrape on every request. While a metadata source is available,
    // alternate normal and scrape requests; ordinary addresses remain available.
    const bool passive = collect_scrape_ && !scrape_only_ && !scrape_callback_;
    msg.scrape = scrape_only_ || bool(scrape_callback_) || (passive && next_passive_scrape_);
    const bool sent = rpc_.invoke(msg, o->endpoint(), o, now);
    if (sent && passive) next_passive_scrape_ = !next_passive_scrape_;
    if (sent && msg.scrape) scrape_requested_ = true;
    return sent;
}

ObserverPtr FindPeers::make_observer(const NodeId& id, const Address& ep) {
    return std::make_shared<FindPeersObserver>(*this, id, ep);
}

void FindPeers::got_scrape(const KrpcMessage& msg) {
    // A peer may disconnect while a previously sent scrape is in flight.
    if (scrape_requested_) scrape_.add(msg.BFsd, msg.BFpe);
}

bool FindPeers::expire_scrape_waiters(TimePoint now) {
    const bool tail_expired = passive_tail_ && !has_scrape_waiters() && now >= passive_deadline_;
    if (!tail_expired && (!has_scrape_waiters() || now < scrape_deadline_)) return false;
    const auto stats = scrape_snapshot();
    for (auto& cb : take_scrape_waiters()) {
        if (cb) { try { cb(stats); } catch (...) {} }
    }
    return true;
}

void FindPeers::on_complete() {
    if (scrape_callback_) {
        try { scrape_callback_(scrape_snapshot()); } catch (...) {}
    }
    auto waiters = take_scrape_waiters();
    const auto stats = scrape_snapshot();
    for (auto& cb : waiters) {
        if (cb) { try { cb(stats); } catch (...) {} }
    }
    if (on_done_) on_done_(peers_);
}

void FindPeersObserver::parse_reply(const KrpcMessage& msg) {
    if (!msg.token.empty()) owner_.got_token(msg.response_id, msg.token);
    owner_.got_scrape(msg);
    if (!msg.peers.empty()) owner_.got_peers(msg.peers);
}

} // namespace dht
} // namespace librats
