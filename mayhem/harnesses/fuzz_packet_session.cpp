// A short session of UDP datagrams from up to four remote peers into one fresh DHT node, through
// the public Dht::periodic(). Reaches the stateful paths a single packet cannot: announce/put into
// storage (storageStore, quota eviction in expireStore), listen/refresh, value-fragment reassembly,
// replies to the node's own requests.
//
// Input: repeated records  [ctl:u8][len:u16 big-endian][len bytes of datagram]
//   ctl bits 0-1: source peer (10.0.0.10 .. 10.0.0.13)
//   ctl bits 2-6: advance the node's clock by that many seconds before delivery
//   ctl bit 7   : "use my write token": if the datagram is a msgpack map whose "a" map has a
//                 "token" entry, its value is replaced by the token this node last sent to that
//                 peer. The token is an HMAC over the peer address with a per-node secret the
//                 fuzzer cannot know (a challenge, like a nonce); without this, no announce is
//                 ever accepted and the storage code is unreachable.
// A fresh node per input, so each result depends only on that input.
#include "mock_socket.h"
#include <opendht/dht.h>
#include <msgpack.hpp>
#include <random>

namespace {

bool keyIs(const msgpack::object& o, const char* k)
{
    size_t n = strlen(k);
    return o.type == msgpack::type::STR && o.via.str.size == n && memcmp(o.via.str.ptr, k, n) == 0;
}

const msgpack::object* mapGet(const msgpack::object& m, const char* k)
{
    if (m.type != msgpack::type::MAP)
        return nullptr;
    for (uint32_t i = 0; i < m.via.map.size; i++)
        if (keyIs(m.via.map.ptr[i].key, k))
            return &m.via.map.ptr[i].val;
    return nullptr;
}

// The token the node sent to `peer` in its last reply ("r" map, "token" entry), if any.
bool lastToken(const fuzz::MockSocket& s, const dht::SockAddr& peer, dht::Blob& out)
{
    auto it = s.sent.find(peer.toString());
    if (it == s.sent.end())
        return false;
    try {
        auto oh = msgpack::unpack((const char*) it->second.data(), it->second.size());
        auto r = mapGet(oh.get(), "r");
        if (!r)
            return false;
        auto t = mapGet(*r, "token");
        if (!t || (t->type != msgpack::type::BIN && t->type != msgpack::type::STR))
            return false;
        out.assign((const uint8_t*) t->via.bin.ptr, (const uint8_t*) t->via.bin.ptr + t->via.bin.size);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

// Re-pack `pkt` with its "a"."token" value replaced by `token`; returns false if it has none.
bool withToken(const uint8_t* pkt, size_t len, const dht::Blob& token, msgpack::sbuffer& out)
{
    try {
        auto oh = msgpack::unpack((const char*) pkt, len);
        msgpack::object root = oh.get();
        if (root.type != msgpack::type::MAP)
            return false;
        for (uint32_t i = 0; i < root.via.map.size; i++) {
            auto& kv = root.via.map.ptr[i];
            if (!keyIs(kv.key, "a") || kv.val.type != msgpack::type::MAP)
                continue;
            for (uint32_t j = 0; j < kv.val.via.map.size; j++) {
                auto& akv = kv.val.via.map.ptr[j];
                if (keyIs(akv.key, "token")) {
                    akv.val.type = msgpack::type::BIN;
                    akv.val.via.bin.ptr = (const char*) token.data();
                    akv.val.via.bin.size = token.size();
                    msgpack::pack(out, root);
                    return true;
                }
            }
        }
    } catch (const std::exception&) {
    }
    return false;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    dht::Config config {};
    config.node_id = dht::InfoHash::get("mayhem-fuzz-node");
    config.max_req_per_sec = -1;
    config.max_peer_req_per_sec = -1;
    config.max_store_size = 8 * 1024; // small, so a few announces reach the quota/eviction code
    config.max_store_keys = 64;
    auto sockp = std::make_unique<fuzz::MockSocket>();
    auto& sock = *sockp;
    sock.record = true;
    dht::Dht node(std::move(sockp), config, {}, std::make_unique<std::mt19937_64>(42));

    static const char* peers[4] = {"10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13"};
    auto now = dht::clock::now();
    size_t off = 0;
    int packets = 0;
    while (off + 3 <= size && packets++ < 64) {
        uint8_t ctl = data[off];
        size_t len = (size_t(data[off + 1]) << 8) | data[off + 2];
        off += 3;
        len = std::min(len, size - off);
        const uint8_t* pkt = data + off;
        off += len;

        const auto from = fuzz::ipv4(peers[ctl & 3], 4222);
        now += std::chrono::seconds((ctl >> 2) & 0x1f);
        msgpack::sbuffer patched;
        dht::Blob token;
        if ((ctl & 0x80) && lastToken(sock, from, token) && withToken(pkt, len, token, patched)) {
            pkt = (const uint8_t*) patched.data();
            len = patched.size();
        }
        try {
            node.periodic(pkt, len, from, now);
        } catch (const std::exception&) {
        }
    }
    return 0;
}
