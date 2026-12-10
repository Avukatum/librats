#include "librats/bittorrent/client.h"
#include "librats/bittorrent/log.h"

#include <algorithm>
#include <chrono>
#include <mutex>
#include <utility>

namespace librats::bittorrent {

Client::Client() : Client(Config{}) {}

Client::Client(Config config)
    : config_(std::move(config))
    , utp_(reactor_)
    , peer_id_(generate_peer_id(config_.peer_id_prefix)) {}

Client::~Client() {
    stop();
}

void Client::open() {
    if (opened_) return;
    opened_ = true;
    for (auto& w : inbound_windows_) w = InboundWindow{};
    inbound_history_ = InboundHistory{};
    open_listener();
    report_connection_diagnostics("begin");
    schedule_reap();
}

void Client::start() {
    open();
    reactor_.start();
}

void Client::stop() {
    if (!opened_) return;
    // Disarm the DHT callbacks BEFORE the reactor goes away: the shared DHT keeps
    // running after us (node teardown is reverse-attach order) and a get_peers reply
    // for a torrent we are about to drop would otherwise post to a destroyed reactor.
    {
        std::lock_guard<std::mutex> lock(dht_guard_->mutex);
        dht_guard_->alive = false;
    }
    reactor_.stop();  // join the loop thread first so nothing touches state concurrently
    opened_ = false;
    report_connection_diagnostics("before_stop");
    if (reap_timer_ != kInvalidTimerId) { reactor_.cancel(reap_timer_); reap_timer_ = kInvalidTimerId; }
    // Claim and close pending sockets before their owners are destroyed.
    while (!pending_connects_.empty()) {
        const auto it = pending_connects_.begin();
        const auto s = it->first;
        auto p = take_pending(s, it->second.id);
        auto& d = connection_diagnostics_[p->group];
        ++d.pending_cancelled;
        d.cancelled_age.add(ConnectionDiagnostics::Clock::now()-p->started);
        close_socket(s);
    }
    for (auto& [hash, t] : torrents_) {
        // Drop the traversal too: nothing consumes its result any more, and it would
        // keep hammering the DHT for a torrent that no longer exists.
        if (dht_) dht_->cancel_search(hash);
        t->stop();
    }
    torrents_.clear();
    connections_.clear();
    if (is_valid_socket(listener_)) { reactor_.remove(listener_); close_socket(listener_); listener_ = RATS_INVALID_SOCKET; }
    // After connections_, so every UtpPeerLink has already handed its stream back.
    utp_.close();
    report_connection_diagnostics("final");
    // Fresh token, so a Client that is start()ed again gets DHT peers delivered.
    // Safe to swap unsynchronised: the reactor thread is joined and the old token is
    // kept alive by whatever callbacks still hold it.
    dht_guard_ = std::make_shared<DhtCallbackGuard>();
}

void Client::open_listener() {
    const bool want_utp = config_.enable_outgoing_utp || config_.enable_incoming_utp;

    // TCP and uTP must answer on the *same* port: a peer learns one number for us
    // (from the tracker, the DHT or PEX) and has to be able to reach us with it
    // over either wire. So the pair is acquired as a pair and retried as one — and
    // which half picks the number is what decides whether the retry buys anything.
    //
    // On a fixed port nothing is picked: TCP takes the number it was given, and the
    // mux either gets the UDP half or moves aside (the DHT case — mainline serves
    // the DHT on the torrent port). On an ephemeral port the *UDP* half chooses and
    // TCP follows it, because UDP is the scarce side. An ephemeral UDP bind is by
    // construction a number nobody holds, while a TCP-chosen number is only a guess
    // about UDP — and a guess a retry cannot improve on, since the OS hands out
    // ephemeral ports in sequence: any block-shaped obstruction (a reserved range,
    // a neighbouring process's mux) takes all eight consecutive attempts with it.
    constexpr int kPairAttempts = 8;
    for (int attempt = 0; attempt < kPairAttempts; ++attempt) {
        // open(0) is idempotent, so this both opens the mux and re-reads its port.
        // A mux that cannot open at all must not cost us the TCP listener too, so
        // it falls back to TCP picking — where there is nothing left to pair with.
        const bool     udp_first = want_utp && config_.listen_port == 0 && utp_.open(0);
        const int      want      = udp_first ? int(utp_.port()) : config_.listen_port;
        const socket_t tcp       = create_tcp_server(want, 16, "", AddressFamily::IPv4);
        if (!is_valid_socket(tcp)) {
            // Only the UDP-first path has anywhere to go: drop this number and let
            // the next bind choose another. On the last go keep the mux anyway —
            // dialling out still works without a listener.
            if (!udp_first || attempt + 1 == kPairAttempts) break;
            utp_.close();
            continue;
        }
        const std::uint16_t port = std::uint16_t(get_bound_port(tcp));
        // Keep this TCP socket when the pair came up, when a fixed port leaves us
        // nowhere to move, or when this was the last go — running out of attempts
        // must not cost us a listener we already hold. Only a retry that is really
        // going to happen may throw one away.
        if (udp_first || !want_utp || utp_.open(port) || config_.listen_port != 0
            || attempt + 1 == kPairAttempts) {
            listener_    = tcp;
            actual_port_ = port;
            break;
        }
        close_socket(tcp);
    }

    // The matching UDP port was taken — most often by our own DHT, which by mainline
    // convention serves the torrent port. An ephemeral one is still worth having:
    // an outgoing dial is answered on the source port of its own SYN, so it does not
    // care what that number is. Only inbound uTP needs the advertised port, and it is
    // the half we give up here. Nothing is lost by trying — with outgoing uTP off
    // there is nothing left for a mux to do, so we do not open one.
    if (want_utp && !utp_.is_open() && config_.enable_outgoing_utp) {
        if (!utp_.open(0)) {
            LOG_WARN("bt.client", "no UDP port available — running without uTP");
        } else if (actual_port_ != 0) {
            LOG_WARN("bt.client", "UDP port " << actual_port_ << " is held by another socket — "
                                  "uTP on port " << utp_.port() << " instead: dialling out works, "
                                  "inbound uTP does not");
        } else {
            // No listener at all, so there is no advertised number to have missed.
            LOG_WARN("bt.client", "uTP on port " << utp_.port() << ", outgoing only");
        }
    }

    // Inbound uTP only means anything on the port peers are told about. On any other
    // number nothing would ever arrive, so say so rather than pretend to listen.
    const bool utp_inbound = utp_.is_open() && utp_.port() == actual_port_
                             && config_.enable_incoming_utp;
    if (utp_.is_open()) {
        utp_.set_accept_incoming(utp_inbound);
        utp_.set_accept_handler([this](utp::Stream& s) { on_utp_accept(s); });
    }

    if (!is_valid_socket(listener_)) {
        // Outgoing uTP may well be up, so this is not the end of the session — but
        // nobody can reach us, which is worth an error either way.
        LOG_ERROR("bt.client", "failed to bind listen port " << config_.listen_port
                               << " — inbound peers disabled");
        return;
    }
    set_socket_nonblocking(listener_);
    reactor_.add(listener_, PollIn, [this](std::uint32_t) { on_accept(); });

    LOG_INFO("bt.client", "listening on port " << actual_port_
                          << (utp_inbound              ? " (TCP + uTP)"
                              : utp_.is_open()         ? " (TCP, uTP outgoing only)"
                                                       : " (TCP)"));
}

void Client::on_accept() {
    for (;;) {
        // Capture the source in the existing accept syscall, including cap rejects.
        sockaddr_in addr{};
#ifdef _WIN32
        int addrlen = sizeof(addr);
#else
        socklen_t addrlen = sizeof(addr);
#endif
        socket_t s = ::accept(listener_, reinterpret_cast<sockaddr*>(&addr), &addrlen);
        if (!is_valid_socket(s)) break;  // drained (non-blocking listener)
        suppress_sigpipe(s);  // not inherited from the listener; raw accept()
        char ipbuf[INET_ADDRSTRLEN]{};
        std::string ip;
        if (addr.sin_family == AF_INET && inet_ntop(AF_INET, &addr.sin_addr, ipbuf, sizeof(ipbuf))) ip = ipbuf;
        const bool rejected = connections_.size() >= kMaxConnections;
        inbound_windows_[0].accept(ip, rejected);
        // Cap total connections so an inbound flood can't exhaust memory / fds (H3).
        // Keep draining the accept queue, but immediately drop anything over the cap.
        if (connections_.size() >= kMaxConnections) {
            ++inbound_tcp_rejected_;
            LOG_DEBUG("bt.client", "connection cap " << kMaxConnections << " reached, dropping inbound");
            close_socket(s);
            continue;
        }
        set_socket_nonblocking(s);

        // Remote source endpoint (for logging / PEX). The peer's *listen* port is
        // learned later from its extended handshake; this is the ephemeral source.
        const std::uint16_t port = ntohs(addr.sin_port);

        adopt_inbound(std::make_unique<TcpPeerLink>(reactor_, s), std::move(ip), port);
    }
}

void Client::adopt_inbound(std::unique_ptr<PeerLink> link, std::string ip, std::uint16_t port) {
    const unsigned window = link->transport() == PeerTransport::Tcp ? 0 : 1;
    auto resolver = [this, window](const InfoHash& ih, PeerConnection::Binding& out) -> bool {
        auto& w = inbound_windows_[window];
        auto it = torrents_.find(ih);
        if (it == torrents_.end() || !it->second) {
            w.classify(ih, inbound_history_, InboundHistory::Clock::now());
            return false;
        }
        if (it->second->is_metadata_only()) ++w.activeMetadata; else ++w.activeNormal;
        out.observer   = it->second.get();
        out.num_pieces = it->second->num_pieces();
        return true;
    };
    // An inbound peer may open either protocol; the connection sniffs which and
    // enforces in_enc_policy. The stream-key resolver is what lets an obfuscated
    // peer name its torrent without ever putting the info-hash on the wire.
    mse::Handshake::SkeyResolver skey =
        [this](const std::uint8_t* obfuscated, const std::uint8_t* req3, InfoHash& out) {
            return resolve_mse_skey(obfuscated, req3, out);
        };
    const unsigned group = link->transport() == PeerTransport::Tcp ? 2 : 5;
    LOG_DEBUG("bt.client", "inbound connection from " << ip << ':' << port);
    auto pc = std::make_unique<PeerConnection>(reactor_, std::move(link), peer_id_,
                                               std::move(resolver), std::move(ip), port,
                                               config_.in_enc_policy, std::move(skey));
    pc->attach_diagnostics(connection_diagnostics_[group], true);
    pc->attach_inbound_diagnostics(inbound_windows_[window]);
    PeerConnection* raw = pc.get();
    connections_.push_back(std::move(pc));
    update_connection_peaks();
    raw->start();
}

void Client::on_utp_accept(utp::Stream& stream) {
    inbound_windows_[1].accept(stream.remote().ip.to_string(), connections_.size() >= kMaxConnections);
    // The stream cap is the manager's; this is the session-wide connection cap. A
    // stream we refuse here is simply left without an observer, which is exactly
    // what tells the manager to reap it on its next pass.
    if (connections_.size() >= kMaxConnections) {
        ++inbound_utp_rejected_;
        LOG_DEBUG("bt.client", "connection cap " << kMaxConnections
                               << " reached, dropping inbound uTP");
        return;
    }
    const Address& from = stream.remote();
    adopt_inbound(std::make_unique<UtpPeerLink>(utp_, stream), from.ip.to_string(), from.port);
}

bool Client::dial_encrypted(bool prefer_encrypted) const noexcept {
    switch (config_.out_enc_policy) {
        case EncPolicy::Forced:   return true;
        case EncPolicy::Disabled: return false;
        case EncPolicy::Enabled:  break;
    }
    return prefer_encrypted;
}

bool Client::resolve_mse_skey(const std::uint8_t* obfuscated, const std::uint8_t* req3_hash,
                              InfoHash& out) const {
    // Linear over the session's torrents: the stream key is deliberately not
    // reversible, so guess-and-check is the only way, and a node holds few enough
    // torrents for one SHA-1 each to be nothing next to the DH that just ran.
    for (const auto& [ih, t] : torrents_) {
        if (mse::skey_matches(obfuscated, req3_hash, ih)) { out = ih; return true; }
    }
    return false;
}

void Client::connect_peer(Torrent& torrent, const PeerList::Endpoint& peer) {
    if (connections_.size() >= kMaxConnections) {
        ++outgoing_cap_rejected_;
        torrent.on_connect_deferred(peer.ip, peer.port);
        return;
    }

    DialOptions opts;
    opts.obfuscate = dial_encrypted(peer.prefer_encrypted);
    // Only an alternating policy has a second encryption form to fall back to. Under
    // Forced or Disabled there is nothing else to try there, so a refusal is a plain
    // failure and the peer should serve its usual backoff.
    const bool enc_alternates = config_.out_enc_policy == EncPolicy::Enabled;

    if (config_.enable_outgoing_utp && peer.prefer_utp && utp_.is_open()) {
        // A uTP dial that never reaches a handshake is worth retrying immediately —
        // over TCP if we have it, otherwise with the other encryption form.
        opts.retry_other_form_on_failure = enc_alternates || config_.enable_outgoing_tcp;
        if (connect_peer_utp(torrent, peer, opts)) return;
    }
    if (!config_.enable_outgoing_tcp) {
        ++outgoing_transport_disabled_;
        torrent.on_connect_deferred(peer.ip, peer.port);
        return;
    }
    opts.retry_other_form_on_failure = enc_alternates;
    connect_peer_tcp(torrent, peer, opts);
}

bool Client::connect_peer_utp(Torrent& torrent, const PeerList::Endpoint& peer, DialOptions opts) {
    // IpAddress::parse rather than the Address(string, port) constructor: that one
    // asserts on anything non-numeric, and while every peer source we have hands us
    // numeric addresses, a dial is not the place to discover otherwise.
    auto& diag = connection_diagnostics_[torrent.is_metadata_only() ? 3 : 4];
    ++diag.dial;
    const auto started = ConnectionDiagnostics::Clock::now();
    const auto ip = IpAddress::parse(peer.ip);
    if (!ip) { ++diag.start_failed; diag.connect_fail.add(ConnectionDiagnostics::Clock::now()-started); return false; }
    utp::Stream* stream = utp_.connect(Address(*ip, peer.port));
    if (stream == nullptr) { ++diag.start_failed; diag.connect_fail.add(ConnectionDiagnostics::Clock::now()-started); return false; }

    // No pending-connect bookkeeping, unlike TCP: the stream accepts the handshake
    // bytes immediately and holds them until its SYN is answered, so there is no
    // half-open state for the Client to track. The stream's own connect timeout and
    // the connection's handshake deadline both still apply.
    auto pc = std::make_unique<PeerConnection>(reactor_,
                                               std::make_unique<UtpPeerLink>(utp_, *stream),
                                               /*outgoing=*/true, torrent.info_hash(), peer_id_,
                                               torrent.num_pieces(), &torrent,
                                               peer.ip, peer.port, opts);
    pc->attach_diagnostics(diag, false);
    LOG_DEBUG("bt.client", "dialing " << peer.ip << ':' << peer.port << " over uTP");
    PeerConnection* raw = pc.get();
    connections_.push_back(std::move(pc));
    update_connection_peaks();
    raw->start();
    return true;
}

void Client::update_connection_peaks() {
    pending_peak_ = (std::max)(pending_peak_, pending_connects_.size());
    total_connections_peak_ = (std::max)(total_connections_peak_, connections_.size() + pending_connects_.size());
}

std::optional<Client::PendingConnect> Client::take_pending(socket_t s, std::uint64_t id,
                                                          bool registered, bool timer_fired) {
    auto it = pending_connects_.find(s);
    if (it == pending_connects_.end() || it->second.id != id) return std::nullopt;
    PendingConnect p = std::move(it->second);
    pending_connects_.erase(it); // claim ownership before removing registrations
    if (!timer_fired && p.deadline != kInvalidTimerId) reactor_.cancel(p.deadline);
    if (registered) reactor_.remove(s);
    return p;
}

Torrent* Client::pending_owner(const PendingConnect& p) {
    auto owner = p.owner.lock();
    if (!owner || !owner->load(std::memory_order_acquire)) return nullptr;
    auto it = torrents_.find(p.hash);
    if (it == torrents_.end() || !it->second) return nullptr;
    return it->second->lifetime_token().lock() == owner ? it->second.get() : nullptr;
}

void Client::cancel_pending_for(Torrent& torrent, bool removed) {
    const auto owner = torrent.lifetime_token().lock();
    for (auto it = pending_connects_.begin(); it != pending_connects_.end();) {
        auto current = it++;
        if (current->second.hash != torrent.info_hash() ||
            current->second.owner.lock() != owner) continue;
        const auto s = current->first;
        auto p = take_pending(s, current->second.id);
        auto& d = connection_diagnostics_[p->group];
        ++d.pending_cancelled;
        if (removed) ++d.cancelled_owner_removed;
        else {
            ++d.cancelled_paused;
            torrent.on_connect_deferred(p->ip, p->port);
        }
        d.cancelled_age.add(ConnectionDiagnostics::Clock::now()-p->started);
        close_socket(s);
    }
}

void Client::connect_peer_tcp(Torrent& torrent, const PeerList::Endpoint& endpoint, DialOptions enc) {
    const unsigned group = torrent.is_metadata_only() ? 0 : 1;
    auto& diag = connection_diagnostics_[group];
    if (pending_connects_.size() >= kMaxPendingTcp) {
        ++diag.pending_cap_rejected;
        torrent.on_connect_deferred(endpoint.ip, endpoint.port);
        return;
    }
    ++diag.dial;
    const auto started = ConnectionDiagnostics::Clock::now();
    socket_t s = tcp_connect_start(endpoint.ip, int(endpoint.port));
    if (!is_valid_socket(s)) {
        // This legacy API does not distinguish local socket creation failures
        // from synchronous remote failures. Preserve its existing classification.
        ++diag.start_failed;
        diag.connect_fail.add(ConnectionDiagnostics::Clock::now()-started);
        torrent.on_connect_failed(endpoint.ip, endpoint.port);
        return;
    }

    const std::uint64_t id = ++next_pending_id_;
    pending_connects_.emplace(s, PendingConnect{kInvalidTimerId, started, group, id,
                                               torrent.info_hash(), torrent.lifetime_token(),
                                               endpoint.ip, endpoint.port});
    update_connection_peaks();
    const bool registered = reactor_.add(s, PollOut, [this, s, id, enc, group](std::uint32_t) {
        auto p = take_pending(s, id);
        auto& d = connection_diagnostics_[group];
        if (!p) { ++d.stale_completion; return; }
        Torrent* t = pending_owner(*p);
        if (!t || !t->accepts_outgoing_connections()) {
            ++d.pending_cancelled;
            if (!t) ++d.stale_completion;
            else { ++d.cancelled_paused; t->on_connect_deferred(p->ip, p->port); }
            d.cancelled_age.add(ConnectionDiagnostics::Clock::now()-p->started);
            close_socket(s);
            return;
        }
        const int error = tcp_connect_result(s);
        if (error != 0) {
            ++d.connect_error;
            d.record_socket_error(error);
            d.connect_fail.add(ConnectionDiagnostics::Clock::now()-p->started);
            close_socket(s);
            t->on_connect_failed(p->ip, p->port);
            return;
        }
        d.connect_ok.add(ConnectionDiagnostics::Clock::now()-p->started);
        t->note_metadata_tcp_connected();
        if (connections_.size() >= kMaxConnections) {
            // The TCP handshake succeeded but there is no PeerConnection slot.
            ++d.connected;
            ++d.promotion_cap_rejected;
            close_socket(s);
            t->on_connect_deferred(p->ip, p->port);
            return;
        }
        auto pc = std::make_unique<PeerConnection>(reactor_,
                                                   std::make_unique<TcpPeerLink>(reactor_, s),
                                                   /*outgoing=*/true, t->info_hash(), peer_id_,
                                                   t->num_pieces(), t, p->ip, p->port, enc);
        pc->attach_diagnostics(d, true);
        PeerConnection* raw = pc.get();
        connections_.push_back(std::move(pc));
        update_connection_peaks();
        raw->start();
    });
    if (!registered) {
        auto p = take_pending(s, id, false);
        ++diag.poll_add_failed;
        ++diag.pending_cancelled;
        diag.cancelled_age.add(ConnectionDiagnostics::Clock::now()-started);
        close_socket(s);
        if (p) if (auto* t = pending_owner(*p)) t->on_connect_deferred(p->ip, p->port);
        return;
    }

    // Install the timer only after a successful poll registration. No I/O
    // callbacks can run here until this reactor-thread method returns.
    pending_connects_.at(s).deadline = reactor_.schedule(config_.connect_timeout, [this, s, id, group] {
        auto p = take_pending(s, id, true, true);
        auto& d = connection_diagnostics_[group];
        if (!p) { ++d.stale_completion; return; }
        close_socket(s);
        Torrent* t = pending_owner(*p);
        if (!t || !t->accepts_outgoing_connections()) {
            ++d.pending_cancelled;
            if (!t) ++d.stale_completion;
            else { ++d.cancelled_paused; t->on_connect_deferred(p->ip, p->port); }
            d.cancelled_age.add(ConnectionDiagnostics::Clock::now()-p->started);
            return;
        }
        ++d.connect_timeout;
        d.connect_fail.add(ConnectionDiagnostics::Clock::now()-p->started);
        LOG_DEBUG("bt.client", "connect to " << p->ip << ':' << p->port << " timed out after "
                               << config_.connect_timeout.count() << " ms");
        t->on_connect_failed(p->ip, p->port);
    });
}

void Client::metadata_source_available(const InfoHash& info_hash, bool available) {
    if (dht_) dht_->set_scrape_peer_available(info_hash, available);
}

void Client::find_peers_via_dht(const InfoHash& info_hash,
                                std::function<void(const std::string&, std::uint16_t)> on_peer) {
    if (!dht_ || !dht_->is_running()) return;
    // DhtClient delivers results on its own thread; marshal them onto the reactor.
    // Re-resolve the torrent by info-hash before invoking on_peer: the torrent may
    // have been removed between the get_peers request and its (seconds-later) reply,
    // and on_peer captures the Torrent by pointer — dereferencing it after removal is
    // a use-after-free of peer_list_ (same H10 hazard fixed in connect_peer). Removal
    // happens only on the reactor thread, so a torrent present here stays alive for
    // the whole callback.
    // The guard covers the *other* half of that hazard: the whole Client may be gone
    // by the time the reply lands, since the shared DHT is torn down after us. Held
    // for the post() only — the work itself still runs on the reactor.
    dht_->find_peers(info_hash, [this, guard = dht_guard_, info_hash, on_peer](const std::vector<Address>& peers,
                                                                              const InfoHash&) {
        std::lock_guard<std::mutex> lock(guard->mutex);
        if (!guard->alive) return;  // Client stopped/destroyed — its reactor is gone
        reactor_.post([this, info_hash, peers, on_peer] {
            if (torrents_.find(info_hash) == torrents_.end()) return;  // torrent gone
            for (const Address& a : peers) on_peer(a.ip.to_string(), a.port);
        });
    });
}

#ifdef RATS_SEARCH_FEATURES
void Client::prioritize_dht_node(const InfoHash& hash, const Address& source) {
    if (!dht_ || !dht_->is_running()) return;
    auto* torrent = get_torrent(hash);
    if (!torrent || !torrent->is_metadata_only()) return;
    auto token = torrent->lifetime_token();
    dht_->get_peers_from_node(hash, source,
        [this, guard = dht_guard_, hash, token](const std::vector<Address>& peers, const InfoHash&) {
            std::lock_guard<std::mutex> lock(guard->mutex);
            if (!guard->alive) return;
            reactor_.post([this, hash, peers, token] {
                auto alive = token.lock();
                if (!alive || !alive->load(std::memory_order_acquire)) return;
                auto it = torrents_.find(hash);
                if (it == torrents_.end() || it->second->has_metadata()) return;
                for (const auto& peer : peers) it->second->add_peer(peer.ip.to_string(), peer.port);
            });
        });
}
#endif

void Client::announce_to_dht(const InfoHash& info_hash, std::uint16_t port,
                             std::function<void(const std::string&, std::uint16_t)> on_peer) {
    // Publish ourselves to the info-hash's DHT nodes so other clients' get_peers
    // find us (BEP 5). DhtClient is the node's shared, thread-safe instance.
    if (!dht_ || !dht_->is_running()) return;
    if (!on_peer) { dht_->announce_peer(info_hash, port); return; }
    // An announce runs a get_peers traversal of its own, so it discovers the same
    // peers a find_peers would. Deliver them through the identical guarded marshal
    // as find_peers_via_dht (see the reasoning there) instead of discarding them.
    dht_->announce_peer(info_hash, port,
                        [this, guard = dht_guard_, info_hash, on_peer](const std::vector<Address>& peers,
                                                                      const InfoHash&) {
        std::lock_guard<std::mutex> lock(guard->mutex);
        if (!guard->alive) return;  // Client stopped/destroyed — its reactor is gone
        reactor_.post([this, info_hash, peers, on_peer] {
            if (torrents_.find(info_hash) == torrents_.end()) return;  // torrent gone
            for (const Address& a : peers) on_peer(a.ip.to_string(), a.port);
        });
    });
}

Torrent* Client::add_torrent(const TorrentInfo& info, const std::string& save_path) {
    return run_on_reactor([&] { return add_torrent_impl(info, save_path); });
}

Torrent* Client::add_torrent_impl(const TorrentInfo& info, const std::string& save_path) {
    if (!info.is_valid() || !info.has_metadata()) {
        LOG_WARN("bt.client", "rejected invalid/incomplete torrent");
        return nullptr;
    }
    const InfoHash ih = info.info_hash();
    if (auto* existing = get_torrent(ih)) {
        if (!existing->is_metadata_only()) return existing;
        remove_torrent_impl(ih);
    }

    const std::string path = save_path.empty() ? config_.download_path : save_path;
    auto t = std::make_unique<Torrent>(reactor_, *this, info, path);
    Torrent* raw = t.get();
    torrents_.emplace(ih, std::move(t));
    LOG_INFO("bt.client", "added torrent " << short_hash(ih) << " \"" << info.name() << "\" → " << path);
    raw->start();
    return raw;
}

Torrent* Client::add_magnet(const std::string& magnet_uri, const std::string& save_path) {
    return run_on_reactor([&] { return add_magnet_impl(magnet_uri, save_path, /*resume=*/false); });
}

Torrent* Client::add_magnet_resumed(const std::string& magnet_uri, const std::string& save_path) {
    return run_on_reactor([&] { return add_magnet_impl(magnet_uri, save_path, /*resume=*/true); });
}

Torrent* Client::add_metadata_magnet(const std::string& magnet_uri, bool prefer_dht_node) {
    return run_on_reactor([&] { return add_magnet_impl(magnet_uri, "", false, true, prefer_dht_node); });
}

Torrent* Client::add_magnet_impl(const std::string& magnet_uri, const std::string& save_path, bool resume,
                                bool metadata_only, bool prefer_dht_node) {
    auto info = TorrentInfo::from_magnet(magnet_uri);
    if (!info || !info->is_valid()) {
        LOG_WARN("bt.client", "rejected invalid magnet uri");
        return nullptr;
    }
    const InfoHash ih = info->info_hash();
    if (auto* existing = get_torrent(ih)) {
        if (metadata_only) return nullptr;
        if (!existing->is_metadata_only()) return existing;
        remove_torrent_impl(ih);
    }

    const std::string path = save_path.empty() ? config_.download_path : save_path;
    auto t = std::make_unique<Torrent>(reactor_, *this, *info, path);
    Torrent* raw = t.get();
    torrents_.emplace(ih, std::move(t));
    if (metadata_only) raw->set_metadata_only(prefer_dht_node);
    // Resume must be applied before start(); it completes the metadata + trusted have
    // set if a resume file exists next to the download.
    if (resume && raw->try_load_resume_data())
        LOG_INFO("bt.client", "restored resume data for " << short_hash(ih));
    if (!metadata_only || librats::Logger::getInstance().metadata_detail_enabled())
        LOG_INFO("bt.client", "added magnet" << (resume ? " (resumed) " : " ") << short_hash(ih) << " → " << path);
    raw->start();
    return raw;
}

Torrent* Client::add_torrent_with_resume(const TorrentInfo& info, const ResumeData& resume,
                                         const std::string& save_path) {
    return run_on_reactor([&] { return add_torrent_with_resume_impl(info, resume, save_path); });
}

Torrent* Client::add_torrent_with_resume_impl(const TorrentInfo& info, const ResumeData& resume,
                                              const std::string& save_path) {
    if (!info.is_valid()) return nullptr;
    const InfoHash ih = info.info_hash();
    if (auto* existing = get_torrent(ih)) {
        if (!existing->is_metadata_only()) return existing;
        remove_torrent_impl(ih);
    }

    const std::string path = save_path.empty() ? config_.download_path : save_path;
    auto t = std::make_unique<Torrent>(reactor_, *this, info, path);
    Torrent* raw = t.get();
    torrents_.emplace(ih, std::move(t));
    raw->load_resume_data(resume);  // must precede start()
    raw->start();
    return raw;
}

Torrent* Client::add_torrent_for_seeding(const TorrentInfo& info, const std::string& save_path) {
    return run_on_reactor([&]() -> Torrent* {
        if (!info.is_valid() || !info.has_metadata()) return nullptr;
        ResumeData rd;
        rd.info_hash = info.info_hash();
        rd.have      = Bitfield(info.num_pieces(), true);  // assume every piece is present
        return add_torrent_with_resume_impl(info, rd, save_path);
    });
}

void Client::save_all_resume_data() {
    run_on_reactor([&] { for (auto& [hash, t] : torrents_) t->save_resume_data(); });
}

Torrent* Client::get_torrent(const InfoHash& info_hash) {
    auto it = torrents_.find(info_hash);
    return it == torrents_.end() ? nullptr : it->second.get();
}

void Client::remove_torrent(const InfoHash& info_hash, bool /*delete_files*/) {
    run_on_reactor([&] { remove_torrent_impl(info_hash); });
}

void Client::remove_torrent_impl(const InfoHash& info_hash) {
    auto it = torrents_.find(info_hash);
    if (it == torrents_.end()) return;
    if (!it->second->is_metadata_only() || librats::Logger::getInstance().metadata_detail_enabled())
        LOG_INFO("bt.client", "removed torrent " << short_hash(info_hash));
    cancel_pending_for(*it->second, true);
    it->second->stop();  // closes the peers the torrent has registered in its peer list
    // stop() only closes connections the torrent knows about (its peers_ list). An
    // *outgoing* connection that has completed connect() but not yet the wire
    // handshake holds obs_ = this torrent, yet is not in peers_ until on_handshake —
    // so stop() misses it. Erasing the torrent now would leave that live connection
    // with a dangling observer, and its next message (handshake reply + payload in
    // one segment) dereferences the freed Torrent → use-after-free crashing in
    // dispatch(). Close every remaining live connection bound to this info-hash
    // while the torrent is still alive (close() fires on_closed() on it).
    for (auto& pc : connections_)
        if (!pc->closed() && pc->info_hash() == info_hash) pc->close("torrent removed");
    if (it->second->is_metadata_only())
        inbound_history_.remember(info_hash, it->second->has_metadata(), InboundHistory::Clock::now());
    torrents_.erase(it);
    // Stop the DHT traversal started for this torrent: its result has no consumer
    // left, and letting it run keeps a lookup alive for a hash we no longer hold.
    if (dht_) dht_->cancel_search(info_hash);
    // File deletion is not yet implemented; the torrent's data is left on disk.
}

TorrentStatus Client::torrent_status(const InfoHash& info_hash) {
    return run_on_reactor([&]() -> TorrentStatus {
        TorrentStatus s;
        auto it = torrents_.find(info_hash);
        if (it == torrents_.end() || !it->second) return s;
        const Torrent*     t    = it->second.get();
        const TorrentInfo& info = t->torrent_info();
        s.exists       = true;
        s.name         = info.name();
        s.has_metadata = t->has_metadata();
        s.is_complete  = t->is_complete();
        s.paused       = t->is_paused();
        s.progress     = t->progress();
        s.downloaded   = t->bytes_downloaded();
        s.uploaded     = t->bytes_uploaded();
        s.num_peers    = t->num_peers();
        if (info.has_metadata()) {
            s.total_size = std::uint64_t(info.total_size());
            for (const FileEntry& f : info.files().files())
                s.files.push_back({f.path, f.size});
        }
        return s;
    });
}

std::optional<TorrentInfo> Client::torrent_metadata(const InfoHash& info_hash) {
    return run_on_reactor([&]() -> std::optional<TorrentInfo> {
        auto it = torrents_.find(info_hash);
        if (it == torrents_.end() || !it->second) return std::nullopt;
        const Torrent* t = it->second.get();
        if (!t->has_metadata()) return std::nullopt;
        // Copy the info out under reactor ownership; TorrentInfo is a value type,
        // so the caller gets a standalone snapshot safe to use off-thread.
        return t->torrent_info();
    });
}

void Client::pause_torrent(const InfoHash& info_hash) {
    run_on_reactor([&] {
        auto it = torrents_.find(info_hash);
        if (it != torrents_.end() && it->second) {
            it->second->pause();
            cancel_pending_for(*it->second, false);
        }
    });
}

void Client::resume_torrent(const InfoHash& info_hash) {
    run_on_reactor([&] {
        auto it = torrents_.find(info_hash);
        if (it != torrents_.end() && it->second) it->second->resume();
    });
}

bool Client::save_resume_data(const InfoHash& info_hash) {
    return run_on_reactor([&]() -> bool {
        auto it = torrents_.find(info_hash);
        return it != torrents_.end() && it->second && it->second->save_resume_data();
    });
}

std::vector<Torrent*> Client::torrents() {
    std::vector<Torrent*> out;
    out.reserve(torrents_.size());
    for (auto& [hash, t] : torrents_) out.push_back(t.get());
    return out;
}

Torrent* Client::add_torrent_file(const std::string& path, const std::string& save_path) {
    auto info = TorrentInfo::from_file(path);  // pure parse — safe off the reactor thread
    if (!info) return nullptr;
    return run_on_reactor([&] { return add_torrent_impl(*info, save_path); });
}

std::size_t Client::total_peers() const {
    std::size_t n = 0;
    for (const auto& [hash, t] : torrents_) n += t->num_peers();
    return n;
}

void Client::schedule_reap() {
    if (!opened_) return;
    const auto due = ConnectionDiagnostics::Clock::now() + std::chrono::seconds(1);
    reap_timer_ = reactor_.schedule(std::chrono::seconds(1), [this, due] {
        const auto now = ConnectionDiagnostics::Clock::now();
        reap_lateness_.add(now-due);
        reap_closed();
        sample_rates();
        if (now-last_connection_report_ >= std::chrono::seconds(60))
            report_connection_diagnostics("periodic");
        schedule_reap();
    });
}

void Client::report_connection_diagnostics(const char* phase) {
    Torrent::report_metadata_diagnostics(phase);
    const auto now = ConnectionDiagnostics::Clock::now();
    last_connection_report_ = now;
    inbound_history_.prune(now);
    if (std::string(phase) == "begin") {
        for (auto& w : inbound_windows_) w.start = now;
    } else if (std::string(phase) == "periodic" || std::string(phase) == "final") {
        auto tcp = inbound_windows_[0].report(now, inbound_history_);
        auto& u = inbound_windows_[1];
        const bool utp_activity = u.accepted || u.lifetime.count || u.freedWithoutClose || u.parsed ||
            u.extended || u.previousEstimate ||
            std::any_of(u.events.begin(), u.events.end(), [](auto n) { return n != 0; });
        auto utp = u.report(now, inbound_history_);
        LOG_INFO("bt.diag", "BT inbound stats phase=" << phase << " group=tcp_in" << tcp);
        if (utp_activity) LOG_INFO("bt.diag", "BT inbound stats phase=" << phase << " group=utp_in" << utp);
    }
    std::array<std::uint64_t,6> active{}, connected{}, handshaken{}, closed_waiting{},
        oldest_prehandshake_ms{}, pending{}, oldest_pending_ms{};
    auto age = [now](auto started) -> std::uint64_t {
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now-started).count();
        return ms > 0 ? static_cast<std::uint64_t>(ms) : 0;
    };
    for (const auto& pc : connections_) {
        if (!pc->diagnostics()) continue;
        const auto i = std::size_t(pc->diagnostics()-connection_diagnostics_.data());
        if (pc->closed()) { ++closed_waiting[i]; continue; }
        ++active[i];
        if (pc->diagnostic_transport_up()) ++connected[i];
        if (pc->handshake_done()) ++handshaken[i];
        else oldest_prehandshake_ms[i] = (std::max)(oldest_prehandshake_ms[i], age(pc->diagnostic_created()));
    }
    for (const auto& [socket, p] : pending_connects_) {
        ++pending[p.group];
        oldest_pending_ms[p.group] = (std::max)(oldest_pending_ms[p.group], age(p.started));
    }
    std::size_t metadata_jobs = 0;
    for (const auto& [hash,t] : torrents_) if (t->is_metadata_only()) ++metadata_jobs;
    LOG_INFO("bt.diag", "BT state phase=" << phase << " torrents=" << torrents_.size()
             << " metadataTorrents=" << metadata_jobs << " peerObjects=" << connections_.size()
             << " pendingTcp=" << pending_connects_.size() << " utpStreams=" << utp_.num_streams()
             << " connectionCap=" << kMaxConnections << " pendingCap=" << kMaxPendingTcp
             << " pendingPeak=" << pending_peak_ << " totalConnectionsPeak=" << total_connections_peak_
             << " registeredHandlers=" << reactor_.diagnostic_handlers()
             << " timerHeap=" << reactor_.diagnostic_timer_heap()
             << " timerTombstones=" << reactor_.diagnostic_timer_tombstones()
             << " reapLagCount=" << reap_lateness_.count << " reapLagSumMs=" << reap_lateness_.sum_ms
             << " reapLagMaxMs=" << reap_lateness_.max_ms
             << " outgoingCapRejected=" << outgoing_cap_rejected_ << " inboundTcpRejected=" << inbound_tcp_rejected_
             << " inboundUtpRejected=" << inbound_utp_rejected_ << " outgoingTransportDisabled=" << outgoing_transport_disabled_);
    static const char* names[] = {"tcp_metadata_out","tcp_download_out","tcp_in","utp_metadata_out","utp_download_out","utp_in"};
    for (std::size_t i=0; i<connection_diagnostics_.size(); ++i) {
        const auto& d = connection_diagnostics_[i];
        LOG_INFO("bt.diag", "BT connections phase=" << phase << " group=" << names[i]
                 << " dial=" << d.dial << " startFailed=" << d.start_failed << " connectTimeout=" << d.connect_timeout
                 << " connectError=" << d.connect_error << " orphan=" << d.orphan << " pendingCancelled=" << d.pending_cancelled
                 << " pollAddFailed=" << d.poll_add_failed << " created=" << d.created << " connected=" << d.connected
                 << " cancelledOwnerRemoved=" << d.cancelled_owner_removed << " cancelledPaused=" << d.cancelled_paused
                 << " staleCompletion=" << d.stale_completion << " pendingCapRejected=" << d.pending_cap_rejected
                 << " promotionCapRejected=" << d.promotion_cap_rejected
                 << " cancelledAgeN=" << d.cancelled_age.count << " cancelledAgeSumMs=" << d.cancelled_age.sum_ms
                 << " cancelledAgeMs=" << d.cancelled_age.max_ms
                 << " handshake=" << d.handshake << " extended=" << d.extended << " metadataSource=" << d.metadata_source
                 << " extendedHandshakeTxAttempt=" << d.extended_tx_attempt << " listenPortAdvertisedAttempt=" << d.listen_port_advertised_attempt
                 << " metadataSuccess=" << d.metadata_success << " closed=" << d.closed << " freed=" << d.freed
                 << " freedWithoutClose=" << d.freed_without_close << " preconnectClosed=" << d.preconnect_closed
                 << " prehandshakeClosed=" << d.prehandshake_closed << " localRelease=" << d.local_release
                 << " timeoutClose=" << d.timeout_close << " resetClose=" << d.reset_close << " ioClose=" << d.io_close
                 << " eofClose=" << d.eof_close << " protocolClose=" << d.protocol_close << " otherClose=" << d.other_close
                 << " active=" << active[i] << " activeConnected=" << connected[i] << " activeHandshake=" << handshaken[i]
                 << " closedWaitingReap=" << closed_waiting[i] << " oldestPreHandshakeMs=" << oldest_prehandshake_ms[i]
                 << " pending=" << pending[i] << " oldestPendingMs=" << oldest_pending_ms[i]
                 << " connectOkN=" << d.connect_ok.count << " connectOkSumMs=" << d.connect_ok.sum_ms
                 << " connectOkMaxMs=" << d.connect_ok.max_ms << " connectFailN=" << d.connect_fail.count
                 << " connectFailSumMs=" << d.connect_fail.sum_ms << " connectFailMaxMs=" << d.connect_fail.max_ms
                 << " handshakeN=" << d.handshake_latency.count << " handshakeSumMs=" << d.handshake_latency.sum_ms
                 << " handshakeMaxMs=" << d.handshake_latency.max_ms);
        for (const auto& e : d.socket_errors)
            if (e.count) LOG_INFO("bt.diag", "BT socket error phase=" << phase << " group=" << names[i]
                                  << " code=" << e.code << " count=" << e.count);
        if (d.socket_errors_other) LOG_INFO("bt.diag", "BT socket error phase=" << phase << " group=" << names[i]
                                          << " code=other count=" << d.socket_errors_other);
    }
}

void Client::reap_closed() {
    connections_.erase(
        std::remove_if(connections_.begin(), connections_.end(),
                       [](const std::unique_ptr<PeerConnection>& pc) { return pc->closed(); }),
        connections_.end());
}

void Client::sample_rates() {
    std::uint64_t down = 0, up = 0;
    for (auto& [hash, t] : torrents_) {
        down += t->bytes_downloaded();
        up   += t->bytes_uploaded();
    }
    const auto now = std::chrono::steady_clock::now();
    if (last_sample_.time_since_epoch().count() != 0) {
        const double dt = std::chrono::duration<double>(now - last_sample_).count();
        if (dt > 0) {
            // Counters are monotonic, but guard against a torrent being removed
            // between samples (which would make the aggregate drop).
            const std::uint64_t d_down = down >= last_down_bytes_ ? down - last_down_bytes_ : 0;
            const std::uint64_t d_up   = up   >= last_up_bytes_   ? up   - last_up_bytes_   : 0;
            down_rate_.store(std::uint64_t(double(d_down) / dt), std::memory_order_relaxed);
            up_rate_.store(std::uint64_t(double(d_up) / dt), std::memory_order_relaxed);
        }
    }
    last_down_bytes_ = down;
    last_up_bytes_   = up;
    last_sample_     = now;
}

} // namespace librats::bittorrent
