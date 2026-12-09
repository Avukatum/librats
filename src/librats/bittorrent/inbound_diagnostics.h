#pragma once
#include "librats/bittorrent/connection_diagnostics.h"
#include "librats/bittorrent/types.h"
#include <algorithm>
#include <cmath>
#include <list>
#include <iterator>
#include <map>
#include <sstream>
#include <unordered_map>

namespace librats::bittorrent {
// Reactor-owned, observational only. No raw identifiers are written to INFO.
struct InboundHistory {
    using Clock = ConnectionDiagnostics::Clock;
    static constexpr std::size_t capacity = 262144;
    using List = std::list<std::pair<InfoHash, Clock::time_point>>;
    List order;
    struct Entry { List::iterator pos; bool verified; };
    std::map<InfoHash, Entry> entries;
    std::uint64_t expired = 0, evicted = 0;
    void prune(Clock::time_point now) {
        while (!order.empty() && now - order.front().second >= std::chrono::hours(6)) {
            entries.erase(order.front().first); order.pop_front(); ++expired;
        }
    }
    void remember(const InfoHash& h, bool verified, Clock::time_point now) {
        prune(now);
        auto it = entries.find(h);
        if (it != entries.end()) {
            it->second.verified = verified;
            it->second.pos->second = now;
            order.splice(order.end(), order, it->second.pos);
            return;
        }
        if (entries.size() == capacity) {
            entries.erase(order.front().first); order.pop_front(); ++evicted;
        }
        order.emplace_back(h, now);
        entries.emplace(h, Entry{std::prev(order.end()), verified});
    }
};
struct InboundHll {
    std::array<std::uint8_t,4096> registers{};
    void add(const std::string& key) noexcept {
        std::uint64_t h = 14695981039346656037ULL;
        for (unsigned char c : key) { h ^= c; h *= 1099511628211ULL; }
        h ^= h >> 33; h *= 0xff51afd7ed558ccdULL;
        h ^= h >> 33; h *= 0xc4ceb9fe1a85ec53ULL; h ^= h >> 33;
        auto& reg = registers[h & 4095];
        h >>= 12;
        unsigned rank = 1;
        while (rank <= 52 && !(h & 1)) { ++rank; h >>= 1; }
        if (rank > reg) reg = static_cast<std::uint8_t>(rank);
    }
    std::uint64_t estimate() const noexcept {
        double sum = 0; unsigned zero = 0;
        for (auto v : registers) { sum += std::ldexp(1.0, -int(v)); if (!v) ++zero; }
        constexpr double m = 4096;
        double e = (0.7213 / (1 + 1.079 / m)) * m * m / sum;
        if (e <= 2.5*m && zero) e = m * std::log(m / zero);
        return static_cast<std::uint64_t>(e + .5);
    }
};
struct InboundWindow {
    using Clock = ConnectionDiagnostics::Clock;
    static constexpr std::size_t capacity = 16384;
    struct Frequency {
        std::unordered_map<std::string,std::uint32_t> counts;
        std::uint64_t repeats=0, overflow=0, missing=0;
        void add(const std::string& key) {
            if (key.empty()) { ++missing; return; }
            auto it=counts.find(key);
            if (it != counts.end()) { ++it->second; ++repeats; }
            else if (counts.size() < capacity) counts.emplace(key,1);
            else ++overflow;
        }
        void report(std::ostream& out, const char* tag) const {
            std::array<std::uint32_t,10> top{};
            std::uint64_t singles=0,total=0;
            for (const auto& p:counts) {
                if (p.second==1) ++singles;
                if (p.second>top.back()) {
                    top.back()=p.second;
                    for (std::size_t i=9;i && top[i]>top[i-1];--i) std::swap(top[i],top[i-1]);
                }
            }
            for (auto n:top) total+=n;
            out<<" unique"<<tag<<"="<<counts.size()<<" repeat"<<tag<<"="<<repeats
               <<" single"<<tag<<"="<<singles<<" maxPer"<<tag<<"="<<top[0]
               <<" top10"<<tag<<"="<<total<<" overflow"<<tag<<"="<<overflow<<" missing"<<tag<<"="<<missing;
        }
    };
    enum Close { UnknownTorrent, BadHeader, MseUnknownKey, MseError, EncryptionRefused,
        HashMismatch, Malformed, Oversize, OtherProtocol, HandshakeTimeout, IdleTimeout,
        OtherTimeout, Eof, Reset, Io, Local, Other, CloseCount };
    enum Event { Advertised, RequestRx, RequestTx, DataRx, DataTx, DataTxAccepted, RejectRx, RejectTx, Verified, PieceRequestRx, EventCount };
    std::uint64_t accepted=0, rejected=0, parsed=0, bound=0, extended=0, freedWithoutClose=0;
    std::uint64_t activeMetadata=0, activeNormal=0, recent=0, recentVerified=0, unknown=0, mismatch=0;
    std::array<std::uint64_t,6> recentAge{};
    std::array<std::uint64_t,CloseCount> closes{};
    std::array<std::uint64_t,EventCount> events{}, eventPeers{};
    std::uint64_t bytesRx=0, bytesTx=0, bytesTxAccepted=0, txMarkerOverflow=0;
    ConnectionDiagnostics::Latency lifetime, unknownLifetime, mseLifetime;
    Frequency ips, rejectedIps, hashes;
    InboundHll sessionIps;
    std::uint64_t previousEstimate=0;
    Clock::time_point start=Clock::now();
    void accept(const std::string& ip, bool reject) {
        ++accepted; ips.add(ip);
        if (!ip.empty()) sessionIps.add(ip);
        if (reject) { ++rejected; rejectedIps.add(ip); }
    }
    void hash(const InfoHash& h) {
        ++parsed;
        hashes.add(std::string(reinterpret_cast<const char*>(h.data()),h.size()));
    }
    void classify(const InfoHash& h, InboundHistory& history, Clock::time_point now) {
        auto it=history.entries.find(h);
        if (it==history.entries.end() || now-it->second.pos->second>=std::chrono::hours(6)) { ++unknown; return; }
        ++recent; if (it->second.verified) ++recentVerified;
        const auto sec=std::chrono::duration_cast<std::chrono::seconds>(now-it->second.pos->second).count();
        ++recentAge[sec<10?0:sec<60?1:sec<300?2:sec<1800?3:sec<7200?4:5];
    }
    static Close category(const std::string& r) {
        if (r=="unknown torrent") return UnknownTorrent;
        if (r=="bad protocol header") return BadHeader;
        if (r.find("MSE stream key names a torrent")!=std::string::npos) return MseUnknownKey;
        if (r.find("MSE handshake failed:")==0) return MseError;
        if (r=="plaintext peer refused: encryption required") return EncryptionRefused;
        if (r.find("info-hash")!=std::string::npos) return HashMismatch;
        if (r=="malformed message") return Malformed;
        if (r=="oversize message") return Oversize;
        if (r=="handshake timeout") return HandshakeTimeout;
        if (r=="idle timeout") return IdleTimeout;
        if (r.find("timeout")!=std::string::npos || r.find("timed out")!=std::string::npos) return OtherTimeout;
        if (r=="peer closed connection") return Eof;
        if (r.find("reset")!=std::string::npos) return Reset;
        if (r=="recv error" || r=="send error" || r=="socket error") return Io;
        if (r=="torrent stopped" || r=="torrent removed" || r=="torrent paused") return Local;
        if (r.find("handshake")!=std::string::npos || r.find("protocol")!=std::string::npos) return OtherProtocol;
        return Other;
    }
    void close(const std::string& reason, Clock::duration age) {
        const auto c=category(reason); ++closes[c]; lifetime.add(age);
        if (c==UnknownTorrent) unknownLifetime.add(age);
        if (c==MseUnknownKey || c==MseError) mseLifetime.add(age);
    }
    void note(Event e, std::uint32_t& flags, std::size_t bytes=0) noexcept {
        ++events[e];
        const std::uint32_t bit=std::uint32_t(1)<<e;
        if (!(flags&bit)) { flags|=bit; ++eventPeers[e]; }
        if (e==DataRx) bytesRx+=bytes;
        if (e==DataTx) bytesTx+=bytes;
        if (e==DataTxAccepted) bytesTxAccepted+=bytes;
    }
    std::string report(Clock::time_point now, const InboundHistory& hist) {
        std::ostringstream o;
        o<<" scope=window windowMs="<<std::chrono::duration_cast<std::chrono::milliseconds>(now-start).count()
         <<" accepted="<<accepted<<" adopted="<<accepted-rejected<<" capRejected="<<rejected;
        ips.report(o,"IPs"); rejectedIps.report(o,"RejectedIPs"); hashes.report(o,"Hashes");
        const auto estimate=sessionIps.estimate();
        o<<" sessionIPsEstimate="<<estimate<<" sessionIPsEstimateDelta="<<(estimate>=previousEstimate?estimate-previousEstimate:0)
         <<" wireHashParsed="<<parsed<<" handshakeBound="<<bound<<" extendedHandshake="<<extended
         <<" activeMetadata="<<activeMetadata<<" activeNormal="<<activeNormal<<" recentHash="<<recent
         <<" recentVerified="<<recentVerified<<" unknownHash="<<unknown<<" hashMismatch="<<mismatch;
        const char* ages[]={"recentLt10s","recentLt60s","recentLt5m","recentLt30m","recentLt2h","recentLt6h"};
        for (unsigned i=0;i<6;++i) o<<" "<<ages[i]<<"="<<recentAge[i];
        const char* reasons[]={"unknownTorrent","badProtocolHeader","mseUnknownKey","mseError","encryptionRefused",
          "infoHashMismatch","malformedMessage","oversizeMessage","otherProtocol","handshakeTimeout","idleTimeout",
          "otherTimeout","eof","reset","ioError","localClose","otherClose"};
        std::uint64_t closed=0;
        for (unsigned i=0;i<CloseCount;++i) { o<<" "<<reasons[i]<<"="<<closes[i]; closed+=closes[i]; }
        o<<" closed="<<closed<<" freedWithoutClose="<<freedWithoutClose;
        const char* ev[]={"metadataAdvertised","metadataRequestsRx","metadataRequestsTx","metadataDataRx",
          "metadataDataTxQueued","metadataDataTxAccepted","metadataRejectRx","metadataRejectTxAttempt","metadataVerified","pieceRequestsRx"};
        for (unsigned i=0;i<EventCount;++i) o<<" "<<ev[i]<<"="<<events[i]<<" "<<ev[i]<<"PeersFirst="<<eventPeers[i];
        o<<" metadataBytesRx="<<bytesRx<<" metadataBytesTxQueued="<<bytesTx
         <<" metadataBytesTxAccepted="<<bytesTxAccepted<<" txMarkerOverflow="<<txMarkerOverflow;
        auto latency=[&](const char* n,const ConnectionDiagnostics::Latency& l){
            o<<" "<<n<<"N="<<l.count<<" "<<n<<"SumMs="<<l.sum_ms<<" "<<n<<"MaxMs="<<l.max_ms<<" "<<n<<"Buckets=";
            for(unsigned i=0;i<6;++i) {if(i)o<<',';o<<l.buckets[i];}
        };
        latency("life",lifetime); latency("unknownLife",unknownLifetime); latency("mseLife",mseLifetime);
        o<<" historySize="<<hist.entries.size()<<" historyExpiredTotal="<<hist.expired<<" historyEvictedTotal="<<hist.evicted;
        auto saved=sessionIps;
        *this=InboundWindow{}; sessionIps=saved; previousEstimate=estimate; start=now;
        return o.str();
    }
};
} // namespace librats::bittorrent
