// One UDP datagram from a remote peer into a fresh DHT node, through the public
// Dht::periodic(buf, len, from, now) entry point: NetworkEngine::processMessage ->
// ParsedMessage::msgpack_unpack (errors, requests, field selections, values, nodes) -> request
// handlers, routing table. A fresh node per input, so each result depends only on that input.
#include "mock_socket.h"
#include <opendht/dht.h>
#include <random>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    dht::Config config {};
    config.node_id = dht::InfoHash::get("mayhem-fuzz-node");
    auto sock = std::make_unique<fuzz::MockSocket>();
    dht::Dht node(std::move(sock), config, {}, std::make_unique<std::mt19937_64>(42));
    const auto from = fuzz::ipv4("10.0.0.1", 4222);
    try {
        node.periodic(data, size, from, dht::clock::now());
    } catch (const std::exception&) {
        // periodic() may propagate a rejection of malformed input; not a defect.
    }
    return 0;
}
