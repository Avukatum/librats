#include <gtest/gtest.h>
#include "librats/dht/node.h"
#include "librats/dht/transport.h"
#include "librats/dht/krpc.h"

#include <algorithm>
#include <chrono>
#include <memory>
#include <vector>

using namespace librats::dht;
using librats::Address;
using librats::KrpcMessage;
using librats::KrpcNode;
using librats::KrpcProtocol;
using librats::KrpcMessageType;
using librats::KrpcQueryType;

namespace {

class RecordingTransport : public Transport {
public:
    std::vector<std::pair<Address, std::vector<uint8_t>>> sent;
    void send(const Address& to, const std::vector<uint8_t>& d) override { sent.emplace_back(to, d); }
    void clear() { sent.clear(); }
};

NodeId nid(uint8_t v) { NodeId id; id.fill(v); return id; }
TimePoint at(int sec) { return TimePoint{} + std::chrono::seconds(sec); }
std::vector<uint8_t> enc(const KrpcMessage& m) { return KrpcProtocol::encode_message(m); }
std::unique_ptr<KrpcMessage> dec(const std::vector<uint8_t>& d) { return KrpcProtocol::decode_message(d); }

// The most recent datagram decoded; null if nothing was sent.
std::unique_ptr<KrpcMessage> last(RecordingTransport& tp) {
    return tp.sent.empty() ? nullptr : dec(tp.sent.back().second);
}

// The most recent datagram sent to a particular endpoint.
std::unique_ptr<KrpcMessage> to_ep(RecordingTransport& tp, const Address& ep) {
    for (auto it = tp.sent.rbegin(); it != tp.sent.rend(); ++it)
        if (it->first == ep) return dec(it->second);
    return nullptr;
}

} // namespace

TEST(DhtNode, PingServerRespondsAndLearnsSender) {
    RecordingTransport tp;
    Node node(tp, nid(0x01), /*ipv6=*/false);
    const Address from("2.2.2.2", 5000);

    node.on_datagram(enc(KrpcProtocol::create_ping_query("aa", nid(0x09))), from, at(0));

    auto resp = last(tp);
    ASSERT_NE(resp, nullptr);
    EXPECT_EQ(resp->type, KrpcMessageType::Response);
    EXPECT_EQ(resp->transaction_id, "aa");
    EXPECT_EQ(resp->response_id, nid(0x01));      // our own id
    EXPECT_GE(node.routing_table().size(), 1u);   // the querier became a contact
}

TEST(DhtNode, FindNodeServerReturnsClosest) {
    RecordingTransport tp;
    Node node(tp, nid(0x01), false);
    node.routing_table().node_seen(nid(0x40), Address("3.3.3.3", 6), 10);

    node.on_datagram(enc(KrpcProtocol::create_find_node_query("bb", nid(0x09), nid(0x40))),
                     Address("2.2.2.2", 5000), at(0));

    auto resp = last(tp);
    ASSERT_NE(resp, nullptr);
    EXPECT_EQ(resp->type, KrpcMessageType::Response);
    ASSERT_FALSE(resp->nodes.empty());
    EXPECT_EQ(resp->nodes.front().id, nid(0x40));  // the exact target is closest
}

TEST(DhtNode, GetPeersAnnounceRoundTrip) {
    RecordingTransport tp;
    Node node(tp, nid(0x01), false);
    const Address from("2.2.2.2", 5000);
    const InfoHash ih = nid(0x55);

    // 1) get_peers on an unknown hash → nodes + a write token, no peers.
    node.on_datagram(enc(KrpcProtocol::create_get_peers_query("cc", nid(0x09), ih)), from, at(0));
    auto gp = last(tp);
    ASSERT_NE(gp, nullptr);
    EXPECT_TRUE(gp->peers.empty());
    ASSERT_FALSE(gp->token.empty());
    const std::string token = gp->token;

    // 2) announce with that token → an ack, not an error.
    tp.clear();
    node.on_datagram(enc(KrpcProtocol::create_announce_peer_query("dd", nid(0x09), ih, 6881, token, false)),
                     from, at(0));
    auto ack = last(tp);
    ASSERT_NE(ack, nullptr);
    EXPECT_EQ(ack->type, KrpcMessageType::Response);

    // 3) get_peers again now returns the announced peer.
    tp.clear();
    node.on_datagram(enc(KrpcProtocol::create_get_peers_query("ee", nid(0x09), ih)), from, at(0));
    auto gp2 = last(tp);
    ASSERT_NE(gp2, nullptr);
    ASSERT_EQ(gp2->peers.size(), 1u);
    EXPECT_EQ(gp2->peers.front(), Address("2.2.2.2", 6881));
}

TEST(DhtNode, AnnounceWithBadTokenIsRejected) {
    RecordingTransport tp;
    Node node(tp, nid(0x01), false);

    node.on_datagram(enc(KrpcProtocol::create_announce_peer_query("ff", nid(0x09), nid(0x55), 6881, "wrong", false)),
                     Address("2.2.2.2", 5000), at(0));

    auto resp = last(tp);
    ASSERT_NE(resp, nullptr);
    EXPECT_EQ(resp->type, KrpcMessageType::Error);
}

TEST(DhtNode, FloodIsRateLimited) {
    RecordingTransport tp;
    Node node(tp, nid(0x01), false);
    const Address from("7.7.7.7", 5000);

    for (int i = 0; i < 60; ++i)
        node.on_datagram(enc(KrpcProtocol::create_ping_query("aa", nid(0x09))), from, at(0));

    EXPECT_EQ(tp.sent.size(), static_cast<std::size_t>(DosBlocker::kMaxPerWindow));
}

TEST(DhtNode, FindPeersClientLookup) {
    RecordingTransport tp;
    Node node(tp, nid(0x00), false);
    const NodeId target = nid(0x55);
    const Address seed("10.0.0.1", 1);
    node.routing_table().node_seen(nid(0xF0), seed, 20);

    bool done = false;
    std::vector<Address> found;
    node.find_peers(target, {}, [&](const std::vector<Address>& all) { done = true; found = all; }, at(0));

    // It queried the seed with get_peers for our target, asking for our family.
    auto q = to_ep(tp, seed);
    ASSERT_NE(q, nullptr);
    EXPECT_EQ(q->query_type, KrpcQueryType::GetPeers);
    EXPECT_EQ(q->info_hash, target);
    EXPECT_NE(std::find(q->want.begin(), q->want.end(), "n4"), q->want.end());

    // Seed replies with a peer → the lookup completes and delivers it.
    const Address p("5.5.5.1", 100);
    KrpcMessage reply = KrpcProtocol::create_get_peers_response(q->transaction_id, nid(0xF0), {p}, "tok");
    node.on_datagram(enc(reply), seed, at(0));

    EXPECT_TRUE(done);
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found.front(), p);
}

// A reply that names contacts no one is reached at — the wildcard address, port 0 —
// or of the other family's network: none is queried or kept, the rest are.
TEST(DhtNode, ContactsNoOneIsReachedAtAreNeitherQueriedNorKept) {
    RecordingTransport tp;
    Node node(tp, nid(0x00), false);
    const NodeId target = nid(0x55);
    const Address seed("10.0.0.1", 1);
    node.routing_table().node_seen(nid(0xF0), seed, 20);
    node.find_peers(target, {}, {}, at(0));
    auto q = to_ep(tp, seed);
    ASSERT_NE(q, nullptr);

    const Address good("6.6.6.6", 6881);
    const std::vector<KrpcNode> named = {
        KrpcNode(nid(0x56), librats::IpAddress::parse("0.0.0.0").value(), 0),
        KrpcNode(nid(0x57), librats::IpAddress::parse("4.4.4.4").value(), 0),
        KrpcNode(nid(0x58), librats::IpAddress::parse("0.0.0.0").value(), 6881),
        KrpcNode(nid(0x59), librats::IpAddress::parse("2001:db8::1").value(), 6881),
        KrpcNode(nid(0x5A), good.ip, good.port),
    };
    tp.clear();
    node.on_datagram(enc(KrpcProtocol::create_get_peers_response_with_nodes(
                         q->transaction_id, nid(0xF0), named, "tok")),
                     seed, at(0));

    ASSERT_EQ(tp.sent.size(), 1u);
    EXPECT_EQ(tp.sent.front().first, good);
    const auto kept = node.routing_table().find_closest(target, 16, /*include_unconfirmed=*/true);
    for (const auto& entry : kept)
        EXPECT_TRUE(entry.endpoint == seed || entry.endpoint == good) << entry.endpoint.to_string();
}

TEST(DhtNode, BootstrapQueriesRouter) {
    RecordingTransport tp;
    Node node(tp, nid(0x00), false);
    const Address router("9.9.9.9", 6881);

    node.bootstrap({router}, at(0));

    auto q = to_ep(tp, router);
    ASSERT_NE(q, nullptr);
    EXPECT_EQ(q->query_type, KrpcQueryType::GetPeers);
    EXPECT_EQ(q->info_hash, node.self());  // a self-targeted lookup
}

namespace {
// Inject a response from a remote BEP 33 server. The library implements the
// client side only, so its normal response encoder does not emit Bloom filters.
std::vector<uint8_t> enc_scrape(const KrpcMessage& reply) {
    auto root = librats::bencode::decode(enc(reply));
    root["r"]["BFsd"] = librats::BencodeValue(reply.BFsd);
    root["r"]["BFpe"] = librats::BencodeValue(reply.BFpe);
    return root.encode();
}
} // namespace

TEST(DhtNode, Bep33PassiveCacheAvoidsExtraQueries) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    const auto hash = nid(0x55);
    const Address seed("10.0.0.1", 1);
    node.routing_table().node_seen(nid(0xF0), seed, 20);
    node.prepare_scrape(hash, at(0));
    node.set_scrape_peer_available(hash, true, at(0));
    EXPECT_TRUE(tp.sent.empty());
    node.find_peers(hash, {}, {}, at(0));
    auto q = to_ep(tp, seed);
    ASSERT_NE(q, nullptr);
    EXPECT_TRUE(q->scrape);
    auto reply = KrpcProtocol::create_get_peers_response(q->transaction_id, nid(0xF0), {}, "tok");
    reply.BFsd = std::string(256, '\0');
    reply.BFsd[0] = 3;
    reply.BFpe = std::string(256, '\0');
    node.on_datagram(enc_scrape(reply), seed, at(1));
    // Removal of the temporary magnet must not lose the collected sample.
    node.cancel_lookup(hash);
    tp.clear();
    int calls = 0;
    node.request_scrape(hash, [&](const librats::DhtScrapeStats& stats) {
        ++calls;
        EXPECT_EQ(stats.responses, 1u);
        EXPECT_TRUE(stats.seeders && *stats.seeders > 0);
        EXPECT_TRUE(stats.leechers && *stats.leechers == 0);
    }, at(1));
    EXPECT_EQ(calls, 1);
    EXPECT_TRUE(tp.sent.empty());
}

TEST(DhtNode, Bep33JoinsActiveSearchAndSurvivesMetadataRemoval) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    const auto hash = nid(0x55);
    const Address seed("10.0.0.1", 1);
    node.routing_table().node_seen(nid(0xF0), seed, 20);
    node.prepare_scrape(hash, at(0));
    node.set_scrape_peer_available(hash, true, at(0));
    int peer_calls = 0;
    node.find_peers(hash, [&](const std::vector<Address>&) { ++peer_calls; }, {}, at(0));
    auto q = to_ep(tp, seed);
    ASSERT_NE(q, nullptr);
    EXPECT_TRUE(q->scrape);
    tp.clear();
    int calls = 0;
    auto receive = [&](const librats::DhtScrapeStats& stats) {
        ++calls;
        EXPECT_EQ(stats.responses, 1u);
    };
    node.request_scrape(hash, receive, at(0));
    node.request_scrape(hash, receive, at(0));
    node.cancel_lookup(hash);
    EXPECT_TRUE(tp.sent.empty());
    EXPECT_TRUE(node.lookup_active(hash, false));
    auto reply = KrpcProtocol::create_get_peers_response(q->transaction_id, nid(0xF0), {Address("5.5.5.5", 10)}, "tok");
    reply.BFsd = std::string(256, '\0');
    reply.BFpe = std::string(256, '\0');
    node.on_datagram(enc_scrape(reply), seed, at(1));
    EXPECT_EQ(calls, 2);
    EXPECT_EQ(peer_calls, 0);
    EXPECT_TRUE(tp.sent.empty());
}

TEST(DhtNode, Bep33LateSubscriptionFallsBackOnlyAfterOriginalSearch) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    const auto hash = nid(0x55);
    const Address seed("10.0.0.1", 1);
    node.routing_table().node_seen(nid(0xF0), seed, 20);
    node.find_peers(hash, {}, {}, at(0));
    auto q = to_ep(tp, seed);
    ASSERT_NE(q, nullptr);
    EXPECT_FALSE(q->scrape); // no opt-in: ordinary behavior
    tp.clear();
    int calls = 0;
    node.request_scrape(hash, [&](const librats::DhtScrapeStats& stats) {
        ++calls;
        EXPECT_EQ(stats.responses, 0u);
        EXPECT_FALSE(stats.seeders);
        EXPECT_FALSE(stats.leechers);
    }, at(0));
    EXPECT_TRUE(tp.sent.empty());
    node.on_datagram(enc(KrpcProtocol::create_get_peers_response(q->transaction_id, nid(0xF0), {}, "tok")), seed, at(1));
    EXPECT_EQ(calls, 0);
    node.tick(at(1));
    q = to_ep(tp, seed);
    ASSERT_NE(q, nullptr);
    EXPECT_TRUE(q->scrape);
    tp.clear();
    // A legacy node without Bloom filters is unknown, not zero; no retry loop.
    node.on_datagram(enc(KrpcProtocol::create_get_peers_response(q->transaction_id, nid(0xF0), {}, "tok")), seed, at(2));
    node.tick(at(2));
    EXPECT_EQ(calls, 1);
    EXPECT_TRUE(tp.sent.empty());
}

TEST(DhtNode, Bep33CancelledAnnounceFallsBackWithoutAnnouncing) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    const auto hash = nid(0x55);
    const Address seed("10.0.0.1", 1);
    node.routing_table().node_seen(nid(0xF0), seed, 20);
    node.prepare_scrape(hash, at(0));
    node.set_scrape_peer_available(hash, true, at(0));
    node.announce_peer(hash, 6881, false, {}, {}, at(0));
    auto q = to_ep(tp, seed);
    ASSERT_NE(q, nullptr);
    EXPECT_TRUE(q->scrape);
    tp.clear();
    int calls = 0;
    node.request_scrape(hash, [&](const librats::DhtScrapeStats& stats) {
        ++calls;
        EXPECT_EQ(stats.responses, 1u);
    }, at(0));
    EXPECT_TRUE(tp.sent.empty());
    node.cancel_lookup(hash);
    EXPECT_FALSE(node.lookup_active(hash, true));
    EXPECT_TRUE(node.lookup_active(hash, false));
    q = to_ep(tp, seed);
    ASSERT_NE(q, nullptr);
    EXPECT_TRUE(q->scrape);
    tp.clear();
    auto reply = KrpcProtocol::create_get_peers_response(q->transaction_id, nid(0xF0), {}, "tok");
    reply.BFsd = std::string(256, '\0');
    reply.BFpe = std::string(256, '\0');
    node.on_datagram(enc_scrape(reply), seed, at(1));
    EXPECT_EQ(calls, 1);
    EXPECT_TRUE(tp.sent.empty()); // no announce_peer was sent by the fallback
}

TEST(DhtNode, Bep33PreservesPartialSampleOnCancel) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    const auto hash = nid(0x55);
    const Address first("10.0.0.1", 1), second("10.0.0.2", 2);
    node.routing_table().node_seen(nid(0xF0), first, 20);
    node.routing_table().node_seen(nid(0xE0), second, 20);
    node.prepare_scrape(hash, at(0));
    node.set_scrape_peer_available(hash, true, at(0));
    node.find_peers(hash, {}, {}, at(0));
    auto q = to_ep(tp, first);
    ASSERT_NE(q, nullptr);
    auto reply = KrpcProtocol::create_get_peers_response(q->transaction_id, nid(0xF0), {}, "tok");
    reply.BFsd = std::string(256, '\0');
    reply.BFsd[0] = 3;
    reply.BFpe = std::string(256, '\0');
    node.on_datagram(enc_scrape(reply), first, at(1));
    EXPECT_TRUE(node.lookup_active(hash, false));
    node.cancel_lookup(hash);
    tp.clear();
    int calls = 0;
    node.request_scrape(hash, [&](const librats::DhtScrapeStats& stats) {
        ++calls;
        EXPECT_EQ(stats.responses, 1u);
        EXPECT_FALSE(stats.completed);
    }, at(1));
    EXPECT_EQ(calls, 1);
    EXPECT_TRUE(tp.sent.empty());
}

TEST(DhtNode, Bep33StatisticsOnlyDoesNotBlockNormalPeerSearch) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    const auto hash = nid(0x55);
    const Address seed("10.0.0.1", 1);
    node.routing_table().node_seen(nid(0xF0), seed, 20);
    int calls = 0, peer_calls = 0;
    node.request_scrape(hash, [&](const librats::DhtScrapeStats&) { ++calls; }, at(0));
    auto sq = to_ep(tp, seed);
    ASSERT_NE(sq, nullptr);
    EXPECT_TRUE(sq->scrape);
    EXPECT_FALSE(node.peer_lookup_active(hash));
    tp.clear();
    node.find_peers(hash, [&](const std::vector<Address>& peers) {
        peer_calls += static_cast<int>(peers.size());
    }, {}, at(0));
    auto pq = to_ep(tp, seed);
    ASSERT_NE(pq, nullptr);
    EXPECT_FALSE(pq->scrape);
    EXPECT_TRUE(node.peer_lookup_active(hash));
    auto reply = KrpcProtocol::create_get_peers_response(sq->transaction_id, nid(0xF0), {}, "tok");
    reply.BFsd = std::string(256, '\0');
    reply.BFpe = std::string(256, '\0');
    node.on_datagram(enc_scrape(reply), seed, at(1));
    node.on_datagram(enc(KrpcProtocol::create_get_peers_response(pq->transaction_id, nid(0xF0),
        {Address("5.5.5.5", 10)}, "tok")), seed, at(1));
    EXPECT_EQ(calls, 1);
    EXPECT_EQ(peer_calls, 1);
}

TEST(DhtNode, Bep33PreparedHashWithoutMetadataSourceUsesNormalRequests) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    const auto hash = nid(0x55);
    const Address seed("10.0.0.1", 1);
    node.routing_table().node_seen(nid(0xF0), seed, 20);
    node.prepare_scrape(hash, at(0));
    node.find_peers(hash, {}, {}, at(0));
    auto q = to_ep(tp, seed);
    ASSERT_NE(q, nullptr);
    EXPECT_FALSE(q->scrape);
}

TEST(DhtNode, Bep33WorkingSourceStillUsesNormalRequests) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    const auto hash = nid(0x55);
    node.routing_table().node_seen(nid(0xF0), Address("10.0.0.1", 1), 20);
    node.routing_table().node_seen(nid(0xE0), Address("10.0.0.2", 2), 20);
    node.prepare_scrape(hash, at(0));
    node.set_scrape_peer_available(hash, true, at(0));
    int peers = 0;
    node.find_peers(hash, [&](const std::vector<Address>& p) { peers += static_cast<int>(p.size()); }, {}, at(0));
    auto packets = tp.sent;
    int normal = 0, scrape = 0;
    for (const auto& packet : packets) {
        auto q = dec(packet.second);
        if (!q || q->query_type != KrpcQueryType::GetPeers) continue;
        auto id = packet.first.port == 1 ? nid(0xF0) : nid(0xE0);
        if (q->scrape) {
            ++scrape;
            // libtorrent-style response: filters but NO values.
            auto reply = KrpcProtocol::create_get_peers_response(q->transaction_id, id, {}, "tok");
            reply.BFsd = std::string(256, '\0');
            reply.BFpe = std::string(256, '\0');
            node.on_datagram(enc_scrape(reply), packet.first, at(1));
        } else {
            ++normal;
            node.on_datagram(enc(KrpcProtocol::create_get_peers_response(q->transaction_id, id,
                {Address("5.5.5.5", 10)}, "tok")), packet.first, at(1));
        }
    }
    EXPECT_EQ(normal, 1);
    EXPECT_EQ(scrape, 1);
    EXPECT_EQ(peers, 1);
}

TEST(DhtNode, Bep33LostMetadataSourceRestoresNormalQueries) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    const auto hash = nid(0x55);
    const Address seed("10.0.0.1", 1);
    node.routing_table().node_seen(nid(0xF0), seed, 20);
    node.prepare_scrape(hash, at(0));
    node.set_scrape_peer_available(hash, true, at(0));
    node.set_scrape_peer_available(hash, false, at(0));
    node.find_peers(hash, {}, {}, at(0));
    auto q = to_ep(tp, seed);
    ASSERT_NE(q, nullptr);
    EXPECT_FALSE(q->scrape);
}

TEST(DhtNode, Bep33CompletedWithoutFiltersIsNotImmediatelyRepeated) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    const auto hash = nid(0x55);
    const Address seed("10.0.0.1", 1);
    node.routing_table().node_seen(nid(0xF0), seed, 20);
    node.prepare_scrape(hash, at(0));
    node.set_scrape_peer_available(hash, true, at(0));
    node.find_peers(hash, {}, {}, at(0));
    auto q = to_ep(tp, seed);
    ASSERT_NE(q, nullptr);
    EXPECT_TRUE(q->scrape);
    node.on_datagram(enc(KrpcProtocol::create_get_peers_response(q->transaction_id, nid(0xF0), {}, "tok")), seed, at(1));
    node.tick(at(1));
    tp.clear();
    int calls = 0;
    node.request_scrape(hash, [&](const librats::DhtScrapeStats& stats) {
        ++calls;
        EXPECT_TRUE(stats.completed);
        EXPECT_TRUE(stats.requested);
        EXPECT_EQ(stats.responses, 0u);
    }, at(1));
    EXPECT_EQ(calls, 1);
    EXPECT_TRUE(tp.sent.empty());
}

TEST(DhtNode, Bep33LateQueueRequestReusesPendingPassiveSearch) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    const auto hash = nid(0x55);
    const Address seed("10.0.0.1", 1);
    node.routing_table().node_seen(nid(0xF0), seed, 20);
    node.prepare_scrape(hash, at(0));
    node.set_scrape_peer_available(hash, true, at(0));
    node.find_peers(hash, {}, {}, at(0));
    auto q = to_ep(tp, seed);
    ASSERT_NE(q, nullptr);
    EXPECT_TRUE(q->scrape);
    tp.clear();
    // Magnet removal can precede the Qt indexing callback.
    node.cancel_lookup(hash);
    EXPECT_TRUE(node.lookup_active(hash, false));
    EXPECT_FALSE(node.peer_lookup_active(hash));
    int calls = 0;
    node.request_scrape(hash, [&](const librats::DhtScrapeStats& stats) {
        ++calls;
        EXPECT_EQ(stats.responses, 1u);
    }, at(0));
    EXPECT_TRUE(tp.sent.empty());
    auto reply = KrpcProtocol::create_get_peers_response(q->transaction_id, nid(0xF0), {}, "tok");
    reply.BFsd = std::string(256, '\0');
    reply.BFpe = std::string(256, '\0');
    node.on_datagram(enc_scrape(reply), seed, at(1));
    EXPECT_EQ(calls, 1);
    EXPECT_TRUE(tp.sent.empty());
}

TEST(DhtNode, Bep33SubscriberDoesNotChangeNormalPeerSearch) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    const auto hash = nid(0x55);
    const Address first("10.0.0.1", 1), second("10.0.0.2", 2);
    node.routing_table().node_seen(nid(0xF0), first, 20);
    node.prepare_scrape(hash, at(0));
    node.find_peers(hash, {}, {}, at(0));
    auto q = to_ep(tp, first);
    ASSERT_NE(q, nullptr);
    EXPECT_FALSE(q->scrape);
    node.request_scrape(hash, [](const librats::DhtScrapeStats&) {}, at(0));
    tp.clear();
    KrpcNode n;
    n.id = nid(0x50);
    n.ip = second.ip;
    n.port = second.port;
    node.on_datagram(enc(KrpcProtocol::create_get_peers_response_with_nodes(q->transaction_id, nid(0xF0), {n}, "tok")), first, at(1));
    q = to_ep(tp, second);
    ASSERT_NE(q, nullptr);
    EXPECT_FALSE(q->scrape);
}

namespace {
// Each synthetic vote is a response to an actual outstanding query. Isolate
// the bootstrap seed from previously learned contacts so it is always queried.
void external_ip_vote(Node& node, RecordingTransport& tp, int voter, const char* reported, int seconds,
                      uint16_t port = 6881) {
    node.routing_table() = RoutingTable(node.self());
    const Address ep("11." + std::to_string(voter) + ".1.1", port);
    tp.clear();
    node.bootstrap({ep}, at(seconds));
    auto q = to_ep(tp, ep);
    ASSERT_NE(q, nullptr);
    auto reply = KrpcProtocol::create_get_peers_response(q->transaction_id, nid(static_cast<uint8_t>(voter)), {}, "tok");
    reply.external_ip = *librats::IpAddress::parse(reported);
    reply.external_port = 6881;
    node.on_datagram(enc(reply), ep, at(seconds));
    node.tick(at(seconds));
}
} // namespace

TEST(DhtNode, Bep42IgnoresUnmatchedAndWrongEndpointVotes) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    const Address seed("11.1.1.1", 6881);
    node.bootstrap({seed}, at(1));
    auto q = to_ep(tp, seed);
    ASSERT_NE(q, nullptr);
    auto reply = KrpcProtocol::create_get_peers_response(q->transaction_id, nid(1), {}, "tok");
    reply.external_ip = *librats::IpAddress::parse("8.8.8.8");
    reply.external_port = 6881;
    for (int i = 2; i < 22; ++i)
        node.on_datagram(enc(reply), Address("11." + std::to_string(i) + ".1.1", 6881), at(1));
    EXPECT_TRUE(node.external_address().is_unspecified());
    node.on_datagram(enc(reply), seed, at(1));
    for (int i = 2; i < 12; ++i)
        node.on_datagram(enc(reply), Address("11." + std::to_string(i) + ".1.1", 6881), at(2));
    EXPECT_TRUE(node.external_address().is_unspecified());
}

TEST(DhtNode, Bep42RequiresDistinctVotersAndTenVotes) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    for (int i = 0; i < 12; ++i)
        external_ip_vote(node, tp, 1, "8.8.8.8", 1 + i, static_cast<uint16_t>(6881 + i));
    EXPECT_TRUE(node.external_address().is_unspecified());
    for (int i = 2; i <= 9; ++i)
        external_ip_vote(node, tp, i, "8.8.8.8", 20 + i);
    EXPECT_TRUE(node.external_address().is_unspecified());
    external_ip_vote(node, tp, 10, "8.8.8.8", 30);
    EXPECT_EQ(node.external_address().to_string(), "8.8.8.8");
}

TEST(DhtNode, Bep42CountsCurrentAddressAndExpiresOldVotes) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    node.set_external_ip(*librats::IpAddress::parse("8.8.8.8"));
    const auto original = node.self();
    for (int i = 1; i <= 20; ++i)
        external_ip_vote(node, tp, i, "8.8.8.8", 310 + i);
    for (int i = 21; i <= 30; ++i)
        external_ip_vote(node, tp, i, "9.9.9.9", 310 + i);
    EXPECT_EQ(node.external_address().to_string(), "8.8.8.8");
    EXPECT_EQ(node.self(), original);
    for (int i = 31; i <= 39; ++i)
        external_ip_vote(node, tp, i, "9.9.9.9", 620 + i);
    EXPECT_EQ(node.external_address().to_string(), "8.8.8.8");
    external_ip_vote(node, tp, 40, "9.9.9.9", 660);
    EXPECT_EQ(node.external_address().to_string(), "9.9.9.9");
}

TEST(DhtNode, Bep42CooldownPreventsImmediateFlip) {
    RecordingTransport tp;
    Node node(tp, nid(0), false);
    for (int i = 1; i <= 10; ++i)
        external_ip_vote(node, tp, i, "8.8.8.8", i);
    EXPECT_EQ(node.external_address().to_string(), "8.8.8.8");
    const auto original = node.self();
    for (int i = 11; i <= 20; ++i)
        external_ip_vote(node, tp, i, "9.9.9.9", i);
    EXPECT_EQ(node.external_address().to_string(), "8.8.8.8");
    EXPECT_EQ(node.self(), original);
    for (int i = 21; i <= 30; ++i)
        external_ip_vote(node, tp, i, "9.9.9.9", 320 + i);
    EXPECT_EQ(node.external_address().to_string(), "9.9.9.9");
}

// BEP 51 client: validate binary samples and the required interval/num fields.
TEST(DhtNode, Bep51SampleCodec) {
    auto q = KrpcProtocol::create_find_node_query("aa", nid(1), nid(2));
    q.query_type = KrpcQueryType::SampleInfohashes;
    auto decoded = dec(enc(q));
    ASSERT_NE(decoded, nullptr);
    EXPECT_EQ(decoded->query_type, KrpcQueryType::SampleInfohashes);
    EXPECT_EQ(decoded->target_id, nid(2));
    auto root = librats::bencode::decode(enc(KrpcProtocol::create_ping_response("aa", nid(3))));
    root["r"]["interval"] = librats::BencodeValue(int64_t{600});
    root["r"]["num"] = librats::BencodeValue(int64_t{2});
    root["r"]["samples"] = librats::BencodeValue(std::string(20, 'a') + std::string(20, 'b'));
    decoded = dec(root.encode());
    ASSERT_NE(decoded, nullptr);
    EXPECT_EQ(decoded->sample_interval, 600);
    ASSERT_EQ(decoded->samples.size(), 2u);
    EXPECT_EQ(decoded->samples[0], nid('a'));
    EXPECT_EQ(decoded->samples[1], nid('b'));
    root["r"]["samples"] = librats::BencodeValue(std::string(21, 'a'));
    decoded = dec(root.encode());
    ASSERT_NE(decoded, nullptr);
    EXPECT_EQ(decoded->sample_interval, -1);
    EXPECT_TRUE(decoded->samples.empty());
    root["r"]["samples"] = librats::BencodeValue(std::string());
    decoded = dec(root.encode());
    ASSERT_NE(decoded, nullptr);
    EXPECT_EQ(decoded->sample_interval, 600);
    EXPECT_TRUE(decoded->samples.empty());
}

#ifdef RATS_SEARCH_FEATURES
TEST(DhtNode, Bep51SpiderSamplingRespectsIntervalAndKeepsWalk) {
    RecordingTransport tp;
    Node node(tp, nid(1), false);
    const Address seed("8.8.8.8", 6881);
    node.routing_table().node_seen(nid(2), seed, 10);
    node.set_spider_mode(true);
    std::vector<InfoHash> hashes;
    node.set_spider_announce_callback([&](const InfoHash& hash, const Address& peer) {
        EXPECT_FALSE(peer.is_valid());
        hashes.push_back(hash);
    });
    node.spider_walk(at(0), false);
    ASSERT_EQ(tp.sent.size(), 1u);
    EXPECT_EQ(last(tp)->query_type, KrpcQueryType::FindNode);
    tp.clear();
    node.spider_walk(at(1), true);
    ASSERT_EQ(tp.sent.size(), 2u);
    auto q = last(tp);
    ASSERT_NE(q, nullptr);
    EXPECT_EQ(q->query_type, KrpcQueryType::SampleInfohashes);
    EXPECT_EQ(q->sender_id, node.self());
    auto root = librats::bencode::decode(enc(KrpcProtocol::create_ping_response(q->transaction_id, nid(2))));
    root["r"]["interval"] = librats::BencodeValue(int64_t{900});
    root["r"]["num"] = librats::BencodeValue(int64_t{1});
    root["r"]["samples"] = librats::BencodeValue(std::string(20, 'a'));
    node.on_datagram(root.encode(), seed, at(2));
    ASSERT_EQ(hashes.size(), 1u);
    EXPECT_EQ(hashes.front(), nid('a'));
    tp.clear();
    node.spider_walk(at(302), true);
    ASSERT_EQ(tp.sent.size(), 1u);
    EXPECT_EQ(last(tp)->query_type, KrpcQueryType::FindNode);
}
#endif


#ifdef RATS_SEARCH_FEATURES
TEST(DhtNode, SpiderGetPeersIsSeparateFromAnnounce) {
    RecordingTransport tp;
    Node node(tp, nid(1), false);
    const Address from("8.8.8.8", 6881);
    const InfoHash hash = nid(0x55);
    int observed = 0, announced = 0;
    node.set_spider_mode(true);
    node.set_spider_get_peers_callback([&](const InfoHash& h, const Address& ep) {
        EXPECT_EQ(h, hash);
        EXPECT_EQ(ep, from);
        ++observed;
    });
    node.set_spider_announce_callback([&](const InfoHash&, const Address&) { ++announced; });
    node.set_spider_ignore(true);
    node.on_datagram(enc(KrpcProtocol::create_get_peers_query("aa", nid(9), hash)), from, at(1));
    EXPECT_EQ(observed, 1);
    EXPECT_EQ(announced, 0);
    EXPECT_TRUE(tp.sent.empty());
    node.set_spider_mode(false);
    node.on_datagram(enc(KrpcProtocol::create_get_peers_query("bb", nid(9), hash)), from, at(2));
    EXPECT_EQ(observed, 1);
    EXPECT_FALSE(tp.sent.empty());
}

TEST(DhtNode, DirectGetPeersUsesRealIdAndReturnsOnlyPeerAddresses) {
    RecordingTransport tp;
    Node node(tp, nid(1), false);
    const Address source("8.8.8.8", 6881), peer("9.9.9.9", 51413);
    const InfoHash hash = nid(0x55);
    std::vector<Address> peers;
    node.get_peers_from_node(hash, source, [&](const std::vector<Address>& p) { peers = p; }, at(1));
    ASSERT_EQ(tp.sent.size(), 1u);
    EXPECT_EQ(tp.sent.front().first, source);
    auto q = last(tp);
    ASSERT_NE(q, nullptr);
    EXPECT_EQ(q->query_type, KrpcQueryType::GetPeers);
    EXPECT_EQ(q->sender_id, node.self());
    EXPECT_EQ(q->info_hash, hash);
    node.on_datagram(enc(KrpcProtocol::create_get_peers_response(q->transaction_id, nid(9), {peer}, "tok")), source, at(2));
    ASSERT_EQ(peers.size(), 1u);
    EXPECT_EQ(peers.front(), peer);
}
#endif


#ifdef RATS_SEARCH_FEATURES
TEST(DhtNode, SpiderPoolCapacityResize) {
    RecordingTransport tp;
    Node node(tp, nid(0x01), false);
    EXPECT_EQ(node.spider_pool_capacity(), 2000u);
    node.set_spider_pool_capacity(0);
    EXPECT_EQ(node.spider_pool_capacity(), 500u);
    node.set_spider_pool_capacity(10001);
    EXPECT_EQ(node.spider_pool_capacity(), 10000u);

    node.set_spider_pool_capacity(1000);
    node.set_spider_mode(true);
    auto add = [&](unsigned i) {
        NodeId id{};
        id[0] = static_cast<uint8_t>(i >> 8);
        id[1] = static_cast<uint8_t>(i);
        const Address from("11." + std::to_string(i / 256) + "." +
                           std::to_string(i % 256) + ".1", 5000);
        node.on_datagram(enc(KrpcProtocol::create_ping_query("aa", id)), from, at(0));
    };
    for (unsigned i = 1; i <= 700; ++i) add(i);
    ASSERT_EQ(node.spider_pool_size(), 700u);
    node.set_spider_pool_capacity(2000);
    EXPECT_EQ(node.spider_pool_size(), 700u);
    node.set_spider_pool_capacity(500);
    EXPECT_EQ(node.spider_pool_size(), 500u);
    // A duplicate in the retained prefix must update rather than append.
    node.set_spider_pool_capacity(1000);
    add(1);
    EXPECT_EQ(node.spider_pool_size(), 500u);
    add(701);
    EXPECT_EQ(node.spider_pool_size(), 501u);
    node.set_spider_pool_capacity(500);
    add(702);
    EXPECT_EQ(node.spider_pool_size(), 500u);
    node.clear_spider_state();
    EXPECT_EQ(node.spider_pool_size(), 0u);
    EXPECT_EQ(node.spider_pool_capacity(), 500u);
}
#endif
