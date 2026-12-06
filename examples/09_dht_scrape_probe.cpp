#include "librats/dht/dht.h"
#include "librats/dht/id.h"
#include "librats/dht/scrape.h"
#include "librats/util/logger.h"
#include <algorithm>
#include <chrono>
#include <cctype>
#include <cmath>
#include <future>
#include <iomanip>
#include <iostream>
#include <thread>

using namespace librats;
using namespace std::chrono_literals;

static bool self_test() {
    // Official BEP 33 vector: 1256 addresses, expected estimate 1224.9308.
    const std::string hex =
        "F6C3F5EAA07FFD91BDE89F777F26FB2BFF37BDB8FB2BBAA2FD3DDDE7BACFFF75EE7CCBAE"
        "FE5EEDB1FBFAFF67F6ABFF5E43DDBCA3FD9B9FFDF4FFD3E9DFF12D1BDF59DB53DBE9FA5B"
        "7FF3B8FDFCDE1AFB8BEDD7BE2F3EE71EBBBFE93BCDEEFE148246C2BC5DBFF7E7EFDCF24F"
        "D8DC7ADFFD8FFFDFDDFFF7A4BBEEDF5CB95CE81FC7FCFF1FF4FFFFDFE5F7FDCBB7FD79B3"
        "FA1FC77BFE07FFF905B7B7FFC7FEFEFFE0B8370BB0CD3F5B7F2BD93FEB4386CFDD6F7FD5"
        "BFAF2E9EBFFFFEECD67ADBF7C67F17EFD5D75EBA6FFEBA7FFF47A91EB1BFBB53E8ABFB57"
        "62ABE8FF237279BFEFBFEEF5FFC5FEBFDFE5ADFFADFEE1FB737FFFFBFD9F6AEFFEEE76B6"
        "FD8F72EF";
    if (hex.size() != 512) return false;
    std::string raw;
    for (std::size_t i = 0; i < hex.size(); i += 2)
        raw.push_back(static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    dht::ScrapeAccumulator accumulator;
    if (accumulator.result(0).seeders) return false;
    std::string a(raw), b(raw);
    for (std::size_t i = 0; i < raw.size(); ++i) {
        a[i] = static_cast<char>(static_cast<unsigned char>(raw[i]) & 0x55);
        b[i] = static_cast<char>(static_cast<unsigned char>(raw[i]) & 0xaa);
    }
    const std::string empty(256, '\0');
    accumulator.add(a, empty);
    accumulator.add(b, empty);
    accumulator.add(a, empty);
    accumulator.add("bad", empty);
    auto stats = accumulator.result(0);
    if (!stats.seeders || !stats.leechers || stats.responses != 3 ||
        std::abs(*stats.seeders - 1224.9308) > 0.001 || *stats.leechers != 0.0) return false;
    dht::ScrapeAccumulator saturated;
    saturated.add(std::string(256, static_cast<char>(0xff)), empty);
    if (saturated.result(0).seeders) return false;
    auto q = KrpcProtocol::create_get_peers_query("t1", NodeId{}, InfoHash{});
    auto legacy = KrpcProtocol::decode_message(KrpcProtocol::encode_message(q));
    if (!legacy || legacy->scrape) return false;
    q.scrape = true;
    auto decoded = KrpcProtocol::decode_message(KrpcProtocol::encode_message(q));
    if (!decoded || !decoded->scrape) return false;
    auto wire = BencodeValue::create_dict();
    wire["t"] = BencodeValue("t1");
    wire["y"] = BencodeValue("r");
    auto r = BencodeValue::create_dict();
    r["id"] = BencodeValue(std::string(20, 'a'));
    r["BFsd"] = BencodeValue(raw);
    r["BFpe"] = BencodeValue(empty);
    wire["r"] = r;
    auto reply = KrpcProtocol::decode_message(wire.encode());
    if (!reply || reply->BFsd != raw || reply->BFpe != empty) return false;
    r["BFpe"] = BencodeValue("bad");
    wire["r"] = r;
    reply = KrpcProtocol::decode_message(wire.encode());
    if (!reply || !reply->BFpe.empty()) return false;
    std::cout << "BEP 33 self-test OK: " << std::fixed << std::setprecision(4)
              << *stats.seeders << " (expected 1224.9308)\n";
    return true;
}
static void print_estimate(const char* label, std::optional<double> value) {
    std::cout << label << ": ";
    if (value) std::cout << std::fixed << std::setprecision(1) << *value;
    else std::cout << "unknown";
    std::cout << '\n';
}
static int probe(const std::string& hex) {
    if (hex.size() != 40 || !std::all_of(hex.begin(), hex.end(), [](unsigned char c) {
        return std::isxdigit(c) != 0;
    })) {
        std::cerr << "Expected a 40-character v1 info_hash\n";
        return 2;
    }
    DhtClient client(0);
    if (!client.start() || !client.bootstrap(DhtClient::get_default_bootstrap_nodes())) {
        std::cerr << "DHT start/bootstrap failed\n";
        return 1;
    }
    std::cout << "Bootstrapping DHT...\n";
    const auto deadline = std::chrono::steady_clock::now() + 60s;
    while (client.get_routing_table_size() < 8 && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(500ms);
    std::cout << "Routing table: " << client.get_routing_table_size() << " nodes\n";
    auto completion = std::make_shared<std::promise<DhtScrapeStats>>();
    auto future = completion->get_future();
    const auto hash = dht::from_hex(hex);
    if (!client.find_peers(hash, {}, [completion](const DhtScrapeStats& stats) {
        completion->set_value(stats);
    })) return 1;
    if (future.wait_for(90s) != std::future_status::ready) {
        std::cerr << "Lookup did not finish in 90 seconds; no estimate\n";
        client.cancel_search(hash);
        return 1;
    }
    const auto stats = future.get();
    std::cout << "Valid BEP 33 responses: " << stats.responses << '\n'
              << "Unique peer endpoints: " << stats.peer_endpoints << '\n';
    print_estimate("Estimated seed IPs", stats.seeders);
    print_estimate("Estimated non-seed IPs", stats.leechers);
    client.stop();
    return 0;
}
int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: dht_scrape_probe --self-test | INFO_HASH\n";
        return 2;
    }
    if (std::string(argv[1]) == "--self-test") return self_test() ? 0 : 1;
    if (!init_socket_library()) return 1;
    Logger::getInstance().set_log_level(LogLevel::WARN);
    const auto code = probe(argv[1]);
    cleanup_socket_library();
    return code;
}
