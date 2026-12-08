#include "librats/dht/node.h"
#include "librats/dht/announce.h"
#include "librats/dht/bep42.h"
#include "librats/dht/krpc.h"
#include "librats/dht/log.h"

#include <algorithm>
#include <chrono>
#include <random>
#include <sstream>
#include <utility>

namespace librats {
namespace dht {

namespace {

// Convert routing-table contacts to the wire form used in find_node/get_peers replies.
std::vector<KrpcNode> to_krpc(const std::vector<NodeEntry>& nodes) {
    std::vector<KrpcNode> out;
    out.reserve(nodes.size());
    for (const auto& n : nodes) out.emplace_back(n.id, n.endpoint.ip, n.endpoint.port);
    return out;
}

// A capped, comma-joined rendering of peer endpoints for a log line: show the first few
// and summarise the rest, so even a large result set stays one readable line. Only ever
// called inside a LOG_* argument, so it costs nothing when the level is filtered out.
std::string format_peers(const std::vector<Address>& peers, std::size_t max = 6) {
    std::ostringstream s;
    const std::size_t shown = (std::min)(peers.size(), max);
    for (std::size_t i = 0; i < shown; ++i) {
        if (i) s << ", ";
        s << peers[i].to_string();
    }
    if (peers.size() > shown) s << " (+" << (peers.size() - shown) << " more)";
    return s.str();
}

// A bare liveness ping. Owned solely by the RpcManager while in flight; on the
// outcome it just records the contact's liveness in the routing table. This is the
// "ping" half of ping-before-replace — a timeout here lets the table promote a standby.
class PingObserver : public Observer {
public:
    PingObserver(RoutingTable& table, const NodeId& id, const Address& ep)
        : Observer(id, ep), table_(table) {}

    void on_response(const KrpcMessage& msg, uint16_t rtt, TimePoint) override {
        // BEP 42: a contact whose id is derived from its IP is harder to spoof and is
        // preferred when the table has to choose who to drop.
        const bool verified = verify_node_id_for_ip(msg.response_id, endpoint_.ip);
        table_.node_seen(msg.response_id, endpoint_, rtt, verified);
    }
    void on_timeout(TimePoint) override { table_.node_failed(id_, endpoint_); }
    void on_short_timeout(TimePoint) override {}

private:
    RoutingTable& table_;
};

} // namespace

Node::Node(Transport& transport, const NodeId& self, bool ipv6)
    : transport_(transport), self_(self), ipv6_(ipv6), table_(self), rpc_(transport) {}

void Node::on_datagram(const std::vector<uint8_t>& data, const Address& from, TimePoint now) {
    now_ = now;
    received_bytes_ += data.size();
    if (!dos_.allow(from.ip, now)) return;  // flooding source — ignore

    auto msg = KrpcProtocol::decode_message(data);
    if (!msg) return;

    // Contacts handed out that no one is reached at — the wildcard address, port 0 —
    // or that are the other family's network (an IPv6 node to an IPv4 node) are
    // dropped before any lookup or the table takes them: each would cost a failed
    // send every lookup.
    auto& nodes = msg->nodes;
    nodes.erase(std::remove_if(nodes.begin(), nodes.end(), [this](const KrpcNode& n) {
                    return n.port == 0 || n.ip.is_any() || n.ip.is_v6() != ipv6_;
                }),
                nodes.end());

    switch (msg->type) {
        case KrpcMessageType::Query:    handle_query(*msg, from, now); break;
        case KrpcMessageType::Response: handle_response(*msg, from, now); break;
        case KrpcMessageType::Error:    rpc_.handle_response(*msg, from, now); break;  // → observer timeout
    }
}

void Node::handle_query(const KrpcMessage& msg, const Address& from, TimePoint now) {
#ifdef RATS_SEARCH_FEATURES
    const bool spider = spider_mode_.load();
    // Observe decoded, rate-limited incoming get_peers even in the ignore phase.
    // The UDP sender is not necessarily a BitTorrent peer. Bound callbacks per
    // second in addition to the per-IP DoS limiter.
    if (spider && spider_get_peers_ && msg.query_type == KrpcQueryType::GetPeers) {
        if (!get_peers_window_ || now - *get_peers_window_ >= std::chrono::seconds(1)) {
            get_peers_window_ = now;
            get_peers_delivered_ = 0;
        }
        if (get_peers_delivered_ < 32) {
            ++get_peers_delivered_;
            spider_get_peers_(msg.info_hash, from);
        }
    }
    // While ignoring, still take announce_peer (the whole point of a crawl) but drop the rest.
    if (spider && spider_ignore_.load() && msg.query_type != KrpcQueryType::AnnouncePeer) return;
    // Answer with a neighbour id only to IPs we've crawled, so we don't pollute organic peers.
    const bool use_neighbor = spider && spider_contacted(from.ip);
    if (spider) add_spider_node(NodeEntry(msg.sender_id, from));
#else
    const bool use_neighbor = false;
#endif

    LOG_DEBUG("dht.rpc", "<- " << KrpcProtocol::query_type_to_string(msg.query_type)
                         << " from " << from.to_string() << " (" << short_hex(msg.sender_id) << ")");

    // Organic senders join the routing table; crawled IPs are kept out of it.
    auto learn = [&](const NodeId& sender) {
        // A node that merely *queries* us hasn't proven a round-trip: the UDP source
        // address can be spoofed, so we must not trust it as a confirmed contact (which
        // we'd hand out in find_node replies and let split buckets). Record it as
        // heard_about — an unconfirmed candidate that a refresh ping must verify before
        // we route with it. We still carry the BEP 42 verdict on the (id, ip) pair as a
        // tie-breaker among candidates.
        if (!use_neighbor)
            table_.heard_about(sender, from, verify_node_id_for_ip(sender, from.ip));
    };
    auto reply_id = [&](const NodeId& anchor) -> NodeId {
#ifdef RATS_SEARCH_FEATURES
        if (use_neighbor) return neighbor_id(anchor);
#endif
        (void)anchor;
        return self_;
    };

    switch (msg.query_type) {
        case KrpcQueryType::Ping: {
            learn(msg.sender_id);
            send_message(KrpcProtocol::create_ping_response(msg.transaction_id, reply_id(msg.sender_id)), from);
            break;
        }
        case KrpcQueryType::FindNode: {
            learn(msg.sender_id);
            auto nodes = to_krpc(table_.find_closest(msg.target_id, kBucketSize));
            send_message(KrpcProtocol::create_find_node_response(msg.transaction_id, reply_id(msg.target_id), nodes), from);
            break;
        }
        case KrpcQueryType::GetPeers: {
            learn(msg.sender_id);
            const std::string token = tokens_.generate(from, msg.info_hash, now);
            const auto peers = peers_.get(msg.info_hash);
            const NodeId rid = reply_id(msg.info_hash);
            KrpcMessage reply = peers.empty()
                ? KrpcProtocol::create_get_peers_response_with_nodes(
                      msg.transaction_id, rid, to_krpc(table_.find_closest(msg.info_hash, kBucketSize)), token)
                : KrpcProtocol::create_get_peers_response(msg.transaction_id, rid, peers, token);
            send_message(reply, from);
            break;
        }
        case KrpcQueryType::SampleInfohashes: {
            // BEP 51 client only; do not advertise sampling server support.
            send_message(KrpcProtocol::create_error(msg.transaction_id, KrpcErrorCode::MethodUnknown,
                                                     "Method unknown"), from);
            break;
        }
        case KrpcQueryType::AnnouncePeer: {
#ifdef RATS_SEARCH_FEATURES
            const bool skip_token = spider;  // crawl collects every announce it can
#else
            const bool skip_token = false;
#endif
            if (!skip_token && !tokens_.verify(from, msg.info_hash, msg.token, now)) {
                LOG_DEBUG("dht.rpc", "announce_peer from " << from.to_string() << " rejected: invalid token");
                send_message(KrpcProtocol::create_error(msg.transaction_id,
                                 KrpcErrorCode::ProtocolError, "Invalid token"), from);
                return;
            }
            learn(msg.sender_id);
            const uint16_t port = msg.implied_port ? from.port : msg.port;
            const Address peer(from.ip, port);
            peers_.store(msg.info_hash, peer, now);
#ifdef RATS_SEARCH_FEATURES
            if (spider && spider_announce_ && peer.is_valid()) spider_announce_(msg.info_hash, peer);
#endif
            send_message(KrpcProtocol::create_announce_peer_response(msg.transaction_id, reply_id(msg.info_hash)), from);
            break;
        }
    }
}

void Node::handle_response(const KrpcMessage& msg, const Address& from, TimePoint now) {
    // Only a reply matched to an outstanding transaction and its endpoint may
    // influence our external address. Unsolicited replies must not cast votes.
    if (rpc_.handle_response(msg, from, now) && !msg.external_ip.is_unspecified())
        maybe_update_external_ip(msg.external_ip, from);
}

void Node::send_message(const KrpcMessage& msg, const Address& to) {
    KrpcMessage out = msg;
    // BEP 42: tell the requester the address we see them at, so they can derive a
    // compliant node id (and so we learn our own address from their replies).
    if (out.type == KrpcMessageType::Response && out.external_ip.is_unspecified()) {
        out.external_ip = to.ip;  // already numeric bytes — no string round-trip
        out.external_port = to.port;
    }
    const auto data = KrpcProtocol::encode_message(out);
    if (!data.empty()) {
        rpc_.note_response_bytes(data.size());
        transport_.send(to, data);
    }
}

void Node::ping(const NodeId& id, const Address& ep, TimePoint now) {
    auto obs = std::make_shared<PingObserver>(table_, id, ep);
    KrpcMessage q = KrpcProtocol::create_ping_query("", self_);
    rpc_.invoke(q, ep, obs, now);  // the RpcManager owns obs until it resolves
}

FindPeers& Node::start_lookup(std::unique_ptr<FindPeers> lookup, TimePoint now) {
    now_ = now;  // so a synchronous completion inside start() measures a sane duration
    lookup->set_want(want());
    // Self-heal: when the routing table is too thin to seed a lookup (cold start, or every
    // contact has died), fall back to the bootstrap routers — mirrors libtorrent's
    // traversal_algorithm::add_router_entries(). Without this, a node whose table empties
    // can never recover: every lookup would converge instantly on an empty candidate set,
    // and the self-refresh in tick() never fires while the table is empty.
    if (table_.size() < kAlpha)
        for (const auto& ep : bootstrap_nodes_) lookup->add_seed(ep);
    FindPeers& ref = *lookup;
    lookups_.push_back(std::move(lookup));
    ref.start(now);  // may complete synchronously (e.g. empty table) — reaped next tick
    return ref;
}

void Node::bootstrap(const std::vector<Address>& nodes, TimePoint now) {
    now_ = now;  // bootstrap seeds and starts its lookup without going through start_lookup
    // A self-targeted get_peers lookup populates the table with our neighbourhood; on
    // completion we report how warm the table got.
    auto boot = std::make_unique<FindPeers>(table_, rpc_, self_, self_,
        FindPeers::PeersCallback{},
        [this](const std::vector<Address>&) {
            LOG_INFO("dht.find", "bootstrap complete — routing table: " << table_.size()
                                 << " node(s), " << table_.bucket_count() << " bucket(s)");
        });
    LOG_DEBUG("dht.find", "bootstrap lookup L" << boot->id() << ": " << nodes.size()
                          << " seed(s), table=" << table_.size());
    boot->set_want(want());
    for (const auto& ep : nodes) boot->add_seed(ep);
    FindPeers& ref = *boot;
    lookups_.push_back(std::move(boot));
    ref.start(now);
}

void Node::find_peers(const InfoHash& info_hash, FindPeers::PeersCallback on_peers,
                      FindPeers::DoneCallback on_done, TimePoint now, DhtScrapeCallback scrape) {
    // Peers as they arrive — the actual endpoints, so progress is visible mid-lookup.
    auto peers = [this, info_hash, cb = std::move(on_peers)](const std::vector<Address>& fresh) {
        LOG_DEBUG("dht.find", "find_peers " << short_hex(info_hash) << ": +" << fresh.size()
                              << " peer(s): " << format_peers(fresh));
        if (cb) cb(fresh);
    };
    // The result line: total peers, how long it took, and (capped) which ones.
    auto done = [this, info_hash, start = now, cb = std::move(on_done)](const std::vector<Address>& all) {
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now_ - start).count();
        LOG_DEBUG("dht.find", "find_peers " << short_hex(info_hash) << " → " << all.size()
                             << " peer(s) in " << (ms < 0 ? 0 : ms) << "ms"
                             << (all.empty() ? "" : ": " + format_peers(all)));
        if (cb) cb(all);
    };
    auto lookup = std::make_unique<FindPeers>(table_, rpc_, self_, info_hash,
                                              std::move(peers), std::move(done));
    lookup->set_scrape_callback(std::move(scrape));
    if (scrape_prepared(info_hash, now)) lookup->enable_scrape();
    LOG_DEBUG("dht.find", "find_peers " << short_hex(info_hash) << " L" << lookup->id()
                          << " started (table=" << table_.size() << ")");
    start_lookup(std::move(lookup), now);
}

void Node::announce_peer(const InfoHash& info_hash, uint16_t port, bool implied_port,
                         FindPeers::PeersCallback on_peers, FindPeers::DoneCallback on_done, TimePoint now) {
    // An announce is a get_peers traversal that announces on completion, so it discovers
    // peers along the way too. Stream them as they arrive (like find_peers), so a caller
    // that both announces and wants peers needs only this one lookup, not a second one.
    auto peers = [this, info_hash, cb = std::move(on_peers)](const std::vector<Address>& fresh) {
        LOG_DEBUG("dht.find", "announce " << short_hex(info_hash) << ": +" << fresh.size()
                              << " peer(s): " << format_peers(fresh));
        if (cb) cb(fresh);
    };
    auto done = [this, info_hash, start = now, cb = std::move(on_done)](const std::vector<Address>& all) {
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now_ - start).count();
        LOG_DEBUG("dht.find", "announce " << short_hex(info_hash) << " complete in "
                             << (ms < 0 ? 0 : ms) << "ms (" << all.size() << " peer(s) seen)");
        if (cb) cb(all);
    };
    auto lookup = std::make_unique<Announce>(table_, rpc_, self_, info_hash, port, implied_port,
                                             std::move(peers), std::move(done));
    if (scrape_prepared(info_hash, now)) lookup->enable_scrape();
    LOG_DEBUG("dht.find", "announce " << short_hex(info_hash) << " L" << lookup->id() << " on port " << port
                          << (implied_port ? " (implied)" : "") << " started (table=" << table_.size() << ")");
    start_lookup(std::move(lookup), now);
}

namespace {
bool usable_scrape(const DhtScrapeStats& stats) {
    return stats.responses && (stats.seeders || stats.leechers);
}
}

bool Node::scrape_prepared(const InfoHash& hash, TimePoint now) const {
    const auto it = scrape_cache_.find(hash);
    return it != scrape_cache_.end() && it->second.prepared && it->second.peer_available
        && now - it->second.marked < kScrapeCacheAge;
}

void Node::prepare_scrape(const InfoHash& hash, TimePoint now) {
    if (scrape_cache_.find(hash) == scrape_cache_.end() && scrape_cache_.size() >= kScrapeCacheLimit) {
        const auto oldest = std::min_element(scrape_cache_.begin(), scrape_cache_.end(),
            [](const auto& a, const auto& b) { return a.second.marked < b.second.marked; });
        scrape_cache_.erase(oldest);
    }
    auto& entry = scrape_cache_[hash];
    entry = ScrapeCacheEntry{};
    entry.marked = now;
    entry.prepared = true;
    // A known IP is not proof of a working metadata source.
    set_scrape_peer_available(hash, false, now);
}

void Node::set_scrape_peer_available(const InfoHash& hash, bool available, TimePoint now) {
    const auto it = scrape_cache_.find(hash);
    if (it == scrape_cache_.end() || !it->second.prepared || now - it->second.marked >= kScrapeCacheAge) return;
    it->second.peer_available = available;
    for (const auto& t : lookups_) {
        if (!t->finished() && t->target() == hash) {
            if (auto* fp = dynamic_cast<FindPeers*>(t.get()); fp && !fp->scrape_only())
                fp->enable_scrape(available);
        }
    }
}

void Node::remember_scrape(const FindPeers& lookup, TimePoint now) {
    const auto it = scrape_cache_.find(lookup.target());
    if (it == scrape_cache_.end() || now - it->second.marked >= kScrapeCacheAge) return;
    const auto stats = lookup.scrape_snapshot();
    if (!usable_scrape(stats) && !(stats.requested && stats.completed)) return;
    auto& entry = it->second;
    // Prefer a complete estimate, then the larger sample. Do not mix or add
    // estimates from separate traversals (their IP sets may overlap).
    const auto quality = [](const DhtScrapeStats& s) {
        return std::make_pair(int(bool(s.seeders)) + int(bool(s.leechers)), s.responses);
    };
    if (now - entry.sampled >= kScrapeCacheAge || quality(stats) >= quality(entry.stats)) {
        entry.stats = stats;
        entry.sampled = now;
    }
}

void Node::start_scrape_lookup(const InfoHash& hash, std::vector<DhtScrapeCallback> callbacks, TimePoint now) {
    ++scrape_lookups_;
    auto lookup = std::make_unique<FindPeers>(table_, rpc_, self_, hash,
        FindPeers::PeersCallback{}, FindPeers::DoneCallback{});
    lookup->detach_peer_callbacks();
    for (auto& cb : callbacks) lookup->subscribe_scrape(std::move(cb), now);
    start_lookup(std::move(lookup), now);
}

void Node::request_scrape(const InfoHash& hash, DhtScrapeCallback cb, TimePoint now, bool allow_unsent_retry) {
    if (!cb) return;
    // Reap may not have run yet. Recover a finished lookup's sample first.
    FindPeers* active = nullptr;
    for (const auto& t : lookups_) {
        if (t->target() != hash) continue;
        auto* fp = dynamic_cast<FindPeers*>(t.get());
        if (!fp) continue;
        if (t->finished()) remember_scrape(*fp, now);
        else if (!active || (fp->scrape_only() && !active->scrape_only())
                 || (active->is_announce() && !fp->is_announce())) active = fp;
    }
    const auto it = scrape_cache_.find(hash);
    if (it != scrape_cache_.end() &&
        ((usable_scrape(it->second.stats) && now - it->second.sampled < kScrapeCacheAge) ||
         (it->second.stats.requested && it->second.stats.completed &&
          now - it->second.sampled < std::chrono::seconds(60)))) {
        ++scrape_cache_hits_;
        auto stats = it->second.stats;
        // Consume once: a later explicit refresh should measure the swarm again.
        // The metadata producer may still send readiness updates; retain its mark.
        it->second.stats = DhtScrapeStats{};
        it->second.sampled = TimePoint{};
        try { cb(stats); } catch (...) {}
        return;
    }
    if (active) {
        ++scrape_joins_;
        // A subscriber must not change a normal peer lookup into a scrape-only
        // lookup. If it never sent scrape=1, use one fallback after completion.
        active->subscribe_scrape([this, hash, cb = std::move(cb), allow_unsent_retry](const DhtScrapeStats& result) mutable {
            if (allow_unsent_retry && result.completed && !result.requested && !usable_scrape(result)) {
                deferred_scrapes_.emplace_back(hash, std::move(cb));
                return;
            }
            if (cb) cb(result);
        }, now);
        return;
    }
    std::vector<DhtScrapeCallback> callbacks;
    callbacks.push_back(std::move(cb));
    start_scrape_lookup(hash, std::move(callbacks), now);
}

void Node::cancel_lookup(const InfoHash& info_hash) {
    std::vector<DhtScrapeCallback> retry;
    // A temporary magnet is removed before the Qt indexing callback necessarily
    // runs. Retain a small, short-lived tail only when scrape packets were sent
    // but no sample arrived. Never retain an announce (it writes to the DHT).
    std::size_t tails = 0;
    for (const auto& t : lookups_)
        if (auto* fp = dynamic_cast<FindPeers*>(t.get()); fp && fp->passive_tail() && !t->finished()) ++tails;
    const auto entry = scrape_cache_.find(info_hash);
    const bool prepared = entry != scrape_cache_.end() && entry->second.prepared;
    if (entry != scrape_cache_.end()) {
        entry->second.prepared = false;
        entry->second.peer_available = false;
    }
    lookups_.erase(std::remove_if(lookups_.begin(), lookups_.end(),
        [&](const std::unique_ptr<Traversal>& t) {
            if (t->target() != info_hash) return false;
            auto* fp = dynamic_cast<FindPeers*>(t.get());
            if (!fp) return true;
            remember_scrape(*fp, now_);
            if (t->finished()) return true;
            if (fp->scrape_only()) return false; // already independent of the magnet
            const auto stats = fp->scrape_snapshot();
            if (fp->has_scrape_waiters()) {
                if (!t->is_announce()) {
                    fp->detach_peer_callbacks();
                    return false;
                }
                for (auto& cb : fp->take_scrape_waiters()) {
                    if (usable_scrape(stats)) { try { cb(stats); } catch (...) {} }
                    else retry.push_back(std::move(cb));
                }
            } else if (prepared && !t->is_announce() && stats.requested && !usable_scrape(stats)
                       && tails < kMaxPassiveTails) {
                fp->retain_passive_tail(now_);
                ++tails;
                return false;
            }
            return true;
        }), lookups_.end());
    for (auto& cb : retry) request_scrape(info_hash, std::move(cb), now_);
}

bool Node::peer_lookup_active(const InfoHash& hash) const {
    for (const auto& t : lookups_) {
        if (t->finished() || t->target() != hash || t->is_announce()) continue;
        if (auto* fp = dynamic_cast<FindPeers*>(t.get()); fp && !fp->scrape_only()) return true;
    }
    return false;
}

bool Node::lookup_active(const InfoHash& info_hash, bool announce) const {
    for (const auto& t : lookups_)
        if (!t->finished() && t->is_announce() == announce && t->target() == info_hash) return true;
    return false;
}

std::size_t Node::lookup_count(bool announce) const {
    std::size_t n = 0;
    for (const auto& t : lookups_)
        if (!t->finished() && t->is_announce() == announce) ++n;
    return n;
}

void Node::tick(TimePoint now) {
    now_ = now;
    rpc_.tick(now);          // fire query timeouts (drives lookups + ping-before-replace)
    reap_finished();
    auto deferred = std::move(deferred_scrapes_);
    deferred_scrapes_.clear();
    for (auto& pending : deferred)
        request_scrape(pending.first, std::move(pending.second), now, false);
    // Keep the original BT searches alive; expire only their extra statistics
    // subscribers. Remove read-only statistics searches when their slot expires.
    lookups_.erase(std::remove_if(lookups_.begin(), lookups_.end(),
        [&](const std::unique_ptr<Traversal>& t) {
            auto* fp = dynamic_cast<FindPeers*>(t.get());
            if (!fp || !fp->expire_scrape_waiters(now)) return false;
            if (!fp->scrape_only()) return false;
            remember_scrape(*fp, now);
            return true;
        }), lookups_.end());
    peers_.expire(now);      // drop announced peers older than the TTL

    // Refresh one stale contact per interval (confirms hearsay, prunes dead nodes).
    if (now - last_refresh_ >= kRefreshInterval) {
        if (auto stale = table_.next_to_refresh(now)) ping(stale->id, stale->endpoint, now);
        last_refresh_ = now;
    }

    // Periodically re-explore our own neighbourhood to keep the table fresh.
    if (now - last_self_refresh_ >= kSelfRefreshInterval && lookups_.empty() && !table_.empty()) {
        start_lookup(std::make_unique<FindPeers>(table_, rpc_, self_, self_,
                         FindPeers::PeersCallback{}, FindPeers::DoneCallback{}), now);
        last_self_refresh_ = now;
    }

    if (!diagnostics_since_) diagnostics_since_ = now;
    if (now - *diagnostics_since_ >= std::chrono::seconds(60)) {
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - *diagnostics_since_).count();
        diagnostics_since_ = now;
        for (int kind = 0; kind < 2; ++kind) {
            const auto& d = rpc_.query_diagnostics()[kind];
            LOG_INFO("dht.diag", "DHT get_peers stats family=" << (ipv6_ ? 6 : 4)
                << " intervalMs=" << elapsed << " scrape=" << kind << " sent=" << d.sent
                << " empty=" << d.replies[0] << " peersOnly=" << d.replies[1]
                << " filtersOnly=" << d.replies[2] << " peersFilters=" << d.replies[3]
                << " nodesOnly=" << d.replies[4] << " peersNodes=" << d.replies[5]
                << " filtersNodes=" << d.replies[6] << " peersFiltersNodes=" << d.replies[7]
                << " bothFilters=" << d.both_filters << " errors=" << d.errors
                << " timeout=" << d.timed_out << " cancelled=" << d.cancelled);
        }
        LOG_INFO("dht.diag", "DHT traffic stats family=" << (ipv6_ ? 6 : 4)
            << " intervalMs=" << elapsed << " txPayloadBytes=" << rpc_.sent_bytes()
            << " rxPayloadBytes=" << received_bytes_ << " scrapeLookups=" << scrape_lookups_
            << " scrapeCacheHits=" << scrape_cache_hits_ << " scrapeJoins=" << scrape_joins_);
    }

    // DEBUG heartbeat: periodic activity counters plus a pretty routing-table dump, so
    // the live state is visible over time without tracing every event. describe() is only
    // built when DEBUG is actually enabled (the macro guards on the level).
    if (now - last_state_log_ >= kStateLogInterval) {
        LOG_DEBUG("dht", "activity: " << lookups_.size() << " lookup(s), "
                         << rpc_.outstanding() << " rpc in-flight, "
                         << peers_.hash_count() << " stored hash(es)");
        LOG_DEBUG("dht.route", table_.describe());
        last_state_log_ = now;
    }
}

void Node::reap_finished() {
    lookups_.erase(std::remove_if(lookups_.begin(), lookups_.end(),
        [&](const std::unique_ptr<Traversal>& t) {
            if (!t->finished()) return false;
            if (const auto* fp = dynamic_cast<const FindPeers*>(t.get())) remember_scrape(*fp, now_);
            return true;
        }), lookups_.end());
}

void Node::maybe_update_external_ip(const IpAddress& reported_ip, const Address& from) {
    if (!is_public_address(reported_ip)) return;         // IpAddress overload — no re-parse
    if (reported_ip.is_v6() != ipv6_) return;            // wrong family
    if (!is_public_address(from.ip) || from.ip.is_v6() != ipv6_) return;

    // A bounded five-minute ballot; count confirmations of the current IP too.
    // A small dissenting group must not accumulate votes indefinitely.
    if (!ip_vote_window_start_ || now_ - *ip_vote_window_start_ >= kExternalIpVoteWindow) {
        ip_votes_.clear();
        ip_voters_.clear();
        ip_vote_window_start_ = now_;
    }
    if (ip_voters_.size() < kExternalIpMaxVoters && ip_voters_.insert(from.ip).second) {
        const int votes = ++ip_votes_[reported_ip];
        LOG_DEBUG("dht", "external IP vote: " << reported_ip.to_string() << " (" << votes << "/"
                         << ip_voters_.size() << ", from " << from.ip.to_string() << ")");
    }
    if (reported_ip == external_address_) return;
    if (last_external_ip_change_ && now_ - *last_external_ip_change_ < kExternalIpChangeCooldown) return;
    const auto candidate = ip_votes_.find(reported_ip);
    if (candidate == ip_votes_.end()) return;
    const auto votes = static_cast<std::size_t>(candidate->second);
    // At least ten distinct voters, and at least 75% of all votes in the window.
    if (votes >= kExternalIpVoteThreshold && votes * 4 >= ip_voters_.size() * 3)
        set_external_ip(reported_ip);
}

void Node::set_external_ip(const IpAddress& ip) {
    if (!is_public_address(ip)) return;
    if (ip.is_v6() != ipv6_) return;  // separate networks per family
    const bool changed = (ip != external_address_);
    external_address_ = ip;
    if (changed) {
        last_external_ip_change_ = now_;
        ip_votes_.clear();
        ip_voters_.clear();
        ip_vote_window_start_.reset();
    }

    if (verify_node_id_for_ip(self_, ip)) {  // our id already matches this address
        if (changed) LOG_INFO("dht", "external address is " << ip.to_string() << " (node id already BEP 42-compliant)");
        return;
    }

    std::mt19937 gen(std::random_device{}());
    NodeId new_id;
    if (!generate_node_id_from_ip(ip, new_id, gen)) return;
    self_ = new_id;
    table_.set_self(new_id);  // re-bucket everything against the new id
    LOG_INFO("dht", "external address is " << ip.to_string() << ", regenerated node id "
                    << short_hex(self_) << " (BEP 42)");
}

std::vector<HostEndpoint> Node::default_bootstrap_nodes() {
    // Hostnames resolve per-family at send time; dht.libtorrent.org also has an AAAA
    // record, giving IPv6 a reliable entry point.
    return {
        {"router.bittorrent.com", 6881},
        {"dht.transmissionbt.com", 6881},
        {"router.utorrent.com", 6881},
        {"dht.libtorrent.org", 25401},
        {"dht.aelitis.com", 6881},
    };
}

#ifdef RATS_SEARCH_FEATURES

namespace {
// Forwards a successful reply to a callback and ignores timeouts. Owned solely by the
// RpcManager while in flight — used by the spider crawl to feed discovered nodes back.
class CallbackObserver : public Observer {
public:
    using Fn = std::function<void(const KrpcMessage&, const Address&)>;
    CallbackObserver(const NodeId& id, const Address& ep, Fn on_reply)
        : Observer(id, ep), on_reply_(std::move(on_reply)) {}
    void on_response(const KrpcMessage& msg, uint16_t, TimePoint) override {
        if (on_reply_) on_reply_(msg, endpoint_);
    }
    void on_timeout(TimePoint) override {}
    void on_short_timeout(TimePoint) override {}

private:
    Fn on_reply_;
};
}  // namespace

NodeId Node::neighbor_id(const NodeId& target) const {
    NodeId out;
    std::copy(target.begin(), target.begin() + 10, out.begin());        // look close to the target
    std::copy(self_.begin() + 10, self_.end(), out.begin() + 10);       // but still uniquely us
    return out;
}

void Node::set_spider_pool_capacity(std::size_t capacity) {
    spider_pool_capacity_ = std::clamp<std::size_t>(capacity, 500, 10000);
    // Keep existing contacts on growth. On shrink, retain the first N without
    // touching the routing table, visited/contacted sets or sample backoff.
    if (spider_pool_.size() > spider_pool_capacity_)
        spider_pool_.resize(spider_pool_capacity_);
}

void Node::add_spider_node(const NodeEntry& node) {
    for (auto& n : spider_pool_)
        if (n.id == node.id) { n.endpoint = node.endpoint; return; }
    if (spider_pool_.size() < spider_pool_capacity_) {
        spider_pool_.push_back(node);
        return;
    }
    static thread_local std::mt19937 gen(std::random_device{}());  // pool full → evict a random slot
    spider_pool_[std::uniform_int_distribution<std::size_t>(0, spider_pool_.size() - 1)(gen)] = node;
}

bool Node::spider_contacted(const IpAddress& ip) const {
    return spider_contacted_ips_.count(ip) > 0;
}

void Node::spider_absorb(const KrpcMessage& msg, const Address& from) {
    add_spider_node(NodeEntry(msg.response_id, from));
    for (const auto& n : msg.nodes) add_spider_node(NodeEntry(n.id, Address(n.ip, n.port)));
}

void Node::clear_spider_state() {
    spider_pool_.clear();
    spider_visited_.clear();
    spider_contacted_ips_.clear();
}

void Node::spider_walk(TimePoint now, bool sample, bool passive) {
    static thread_local std::mt19937 gen(std::random_device{}());

    if (spider_visited_.size() >= kMaxSpiderVisited) spider_visited_.clear();
    if (spider_contacted_ips_.size() >= kMaxSpiderContactedIps) spider_contacted_ips_.clear();

    if (spider_pool_.empty()) {
        for (const auto& n : table_.find_closest(self_, spider_pool_capacity_, true)) {
            if (spider_pool_.size() >= spider_pool_capacity_) break;
            spider_pool_.push_back(n);
        }
        if (spider_pool_.empty()) {
            if (now - last_spider_bootstrap_ >= std::chrono::seconds(30)) {
                last_spider_bootstrap_ = now;
                // Reseed from the resolved seed set the facade gave us. The engine has no
                // resolver, so it can only reuse already-resolved Addresses — the hostname
                // defaults live at the facade layer (DhtClient) and are resolved there.
                if (!bootstrap_nodes_.empty()) bootstrap(bootstrap_nodes_, now);
            }
            return;
        }
    }

    // Sampling has its own cursor and rate limit; do not tie its candidate to
    // the random passive walk. Active-only discovery uses our actual ID.
    if (!passive) {
        spider_contacted_ips_.clear();
        if (last_active_walk_ && now - *last_active_walk_ < std::chrono::seconds(1)) {
            if (sample) spider_sample_walk(now);
            return;
        }
        last_active_walk_ = now;
    }

    auto pick = [&] { return std::uniform_int_distribution<std::size_t>(0, spider_pool_.size() - 1)(gen); };
    NodeEntry target = spider_pool_[pick()];
    for (int i = 0; i < 10; ++i) {
        const NodeEntry& cand = spider_pool_[pick()];
        if (spider_visited_.find(cand.id) == spider_visited_.end()) { target = cand; break; }
    }
    spider_visited_.insert(target.id);
    if (passive) spider_contacted_ips_.insert(target.endpoint.ip);

    NodeId random_target;
    { std::uniform_int_distribution<int> b(0, 255); for (auto& x : random_target) x = static_cast<uint8_t>(b(gen)); }

    // find_node toward a random target, posing as a neighbour of the node we ask.
    KrpcMessage q = KrpcProtocol::create_find_node_query("", passive ? neighbor_id(target.id) : self_, random_target);
    auto obs = std::make_shared<CallbackObserver>(target.id, target.endpoint,
                   [this](const KrpcMessage& m, const Address& ep) { spider_absorb(m, ep); });
    rpc_.invoke(q, target.endpoint, obs, now);
    if (sample) spider_sample_walk(now);
}

void Node::spider_sample_walk(TimePoint now) {
    if (!spider_mode_.load() ||
        (last_sample_request_ && now - *last_sample_request_ < std::chrono::seconds(5))) return;
    if (sample_not_before_.size() >= 4096) {
        for (auto it = sample_not_before_.begin(); it != sample_not_before_.end();) {
            if (it->second <= now) it = sample_not_before_.erase(it);
            else ++it;
        }
        if (sample_not_before_.size() >= 4096) return;
    }

    // Round-robin across the first eight bits of the keyspace, selecting an
    // eligible contact in the nearest following prefix. This is a bounded
    // frontier walk, not a claim of exhaustive coverage.
    const NodeEntry* best = nullptr;
    unsigned best_distance = 256;
    for (const auto& candidate : spider_pool_) {
        if (!candidate.endpoint.is_valid() || candidate.endpoint.ip.is_v6() != ipv6_) continue;
        const auto due = sample_not_before_.find(candidate.endpoint.ip);
        if (due != sample_not_before_.end() && now < due->second) continue;
        const unsigned distance = (unsigned(candidate.id[0]) + 256 - sample_prefix_) % 256;
        if (distance < best_distance) {
            best = &candidate;
            best_distance = distance;
        }
    }
    if (!best) return;
    const NodeEntry target = *best;
    sample_prefix_ = (unsigned(target.id[0]) + 1) % 256;
    last_sample_request_ = now;
    sample_not_before_[target.endpoint.ip] = now + std::chrono::minutes(10);
    static thread_local std::mt19937 gen(std::random_device{}());
    NodeId sample_target;
    std::uniform_int_distribution<int> byte(0, 255);
    for (auto& x : sample_target) x = static_cast<uint8_t>(byte(gen));
    sample_target[0] = target.id[0];

    auto sq = KrpcProtocol::create_find_node_query("", self_, sample_target);
    sq.query_type = KrpcQueryType::SampleInfohashes;
    sq.want = want();
    auto sample_obs = std::make_shared<CallbackObserver>(target.id, target.endpoint,
        [this](const KrpcMessage& m, const Address& ep) {
            if (!spider_mode_.load()) return;
            spider_absorb(m, ep);
            if (m.sample_interval < 0) return;
            sample_not_before_[ep.ip] = now_ + std::chrono::seconds((std::max)(300, m.sample_interval));
            LOG_INFO("dht", "BEP51: received " << m.samples.size() << " samples (node has " << m.sample_num << ")");
            for (const auto& hash : m.samples) {
                if (spider_sample_) spider_sample_(hash, ep);
                else if (spider_announce_) spider_announce_(hash, Address{});
            }
        });
    if (rpc_.invoke(sq, target.endpoint, sample_obs, now))
        LOG_INFO("dht", "BEP51: request sent");
}

void Node::get_peers_from_node(const InfoHash& hash, const Address& source,
                               FindPeers::PeersCallback on_peers, TimePoint now) {
    if (!source.is_valid() || source.ip.is_v6() != ipv6_) return;
    auto q = KrpcProtocol::create_get_peers_query("", self_, hash);
    q.want = want();
    auto obs = std::make_shared<CallbackObserver>(NodeId{}, source,
        [this, hash, cb = std::move(on_peers)](const KrpcMessage& m, const Address& ep) {
            if (spider_mode_.load()) spider_absorb(m, ep);
            std::vector<Address> peers;
            for (const auto& peer : m.peers) {
                if (peer.is_valid() && peers.size() < 50) peers.push_back(peer);
            }
            LOG_INFO("dht", "BEP51 direct get_peers " << short_hex(hash) << " peers " << peers.size());
            if (cb) cb(peers);
        });
    if (rpc_.invoke(q, source, obs, now))
        LOG_INFO("dht", "BEP51 direct get_peers sent " << short_hex(hash));
}

#endif  // RATS_SEARCH_FEATURES

} // namespace dht
} // namespace librats
