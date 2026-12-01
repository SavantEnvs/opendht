// Seed generator (not part of the build): wires two in-memory DHT nodes together, makes one ping,
// put, get and listen against the other, and writes every datagram they exchange, plus values,
// queries, JSON, crypto objects and a saved state, as seeds under mayhem/<target>/testsuite/.
// Regenerate inside the commit image (as root, mayhem/ bind-mounted at /m):
//   clang++ -std=c++17 -I/mayhem/include -DOPENDHT_JSONCPP $(pkg-config --cflags jsoncpp) mayhem/seedgen.cpp \
//     mayhem/out/build-tests/libopendht.a $(pkg-config --libs gnutls nettle hogweed libargon2 fmt jsoncpp simdutf) \
//     -lpthread -o /tmp/sg && /tmp/sg /m
#include "harnesses/mock_socket.h"
#include <opendht/dht.h>
#include <opendht/crypto.h>
#include <opendht/default_types.h>
#include <fstream>
#include <random>
#include <vector>

using namespace dht;
static std::string outdir;
static void save(const std::string& t, const std::string& name, const Blob& b)
{
    std::string d = outdir + "/" + t + "/testsuite";
    std::system(("mkdir -p " + d).c_str());
    std::ofstream(d + "/" + name, std::ios::binary).write((const char*) b.data(), b.size());
}
static Blob B(const std::string& s) { return Blob(s.begin(), s.end()); }

struct Q : net::DatagramSocket {
    SockAddr me;
    std::vector<std::pair<SockAddr, Blob>> out;
    Q(SockAddr a) : me(a) {}
    int sendTo(const SockAddr& d, const uint8_t* p, size_t n, bool) override { out.emplace_back(d, Blob(p, p + n)); return 0; }
    bool hasIPv4() const override { return true; }
    bool hasIPv6() const override { return false; }
    const SockAddr& getBoundRef(sa_family_t) const override { return me; }
    void stop() override {}
};

int main(int, char** argv)
{
    outdir = argv[1];
    auto aaddr = fuzz::ipv4("10.0.0.1", 4222), baddr = fuzz::ipv4("10.0.0.2", 4222);
    auto qa = std::make_unique<Q>(aaddr), qb = std::make_unique<Q>(baddr);
    auto &sa = *qa, &sb = *qb;
    Config ca {}, cb {};
    ca.node_id = InfoHash::get("seed-a");
    cb.node_id = InfoHash::get("mayhem-fuzz-node");
    Dht a(std::move(qa), ca, {}, std::make_unique<std::mt19937_64>(1));
    Dht b(std::move(qb), cb, {}, std::make_unique<std::mt19937_64>(2));
    auto key = InfoHash::get("seed-key");
    auto now = clock::now();
    a.pingNode(baddr);
    int n = 0, round = 0;
    Blob session;
    while (round++ < 40) {
        if (round == 3) {
            a.put(key, std::make_shared<Value>(B("hello from the fuzz seed generator")), DoneCallback {}, time_point::max(), false);
            a.get(key, [](const std::vector<Sp<Value>>&) { return true; }, DoneCallbackSimple {});
        }
        if (round == 5)
            a.listen(key, [](const std::vector<Sp<Value>>&, bool) { return true; });
        now += std::chrono::seconds(1);
        a.periodic(nullptr, 0, SockAddr {}, now);
        b.periodic(nullptr, 0, SockAddr {}, now);
        for (auto& [d, p] : std::exchange(sa.out, {})) {
            save("fuzz-packet", "a2b_" + std::to_string(n++), p);
            if (session.size() < 20000) {
                session.push_back(0x80 | 4); // peer 0, +1s, use the node's write token
                session.push_back(p.size() >> 8);
                session.push_back(p.size() & 0xff);
                session.insert(session.end(), p.begin(), p.end());
            }
            b.periodic(p.data(), p.size(), aaddr, now);
        }
        for (auto& [d, p] : std::exchange(sb.out, {})) {
            save("fuzz-packet", "b2a_" + std::to_string(n++), p);
            a.periodic(p.data(), p.size(), baddr, now);
        }
    }
    save("fuzz-packet-session", "ping_put_get_listen", session);

    auto id = crypto::generateIdentity("seed", {}, 2048);
    Value v(B("value payload"));
    v.id = 42;
    v.type = 3;
    save("fuzz-value", "plain", packMsg(v));
    auto sv = std::make_shared<Value>(B("signed payload"));
    sv->sign(*id.first);
    save("fuzz-value", "signed", packMsg(*sv));
    auto ev = sv->encrypt(*id.first, id.first->getPublicKey());
    save("fuzz-value", "encrypted", packMsg(ev));
    save("fuzz-value-json", "plain.json", B(Json::writeString(Json::StreamWriterBuilder {}, v.toJson())));
    save("fuzz-value-json", "signed.json", B(Json::writeString(Json::StreamWriterBuilder {}, sv->toJson())));
    NodeStats ns {};
    ns.good_nodes = 3;
    save("fuzz-value-json", "nodestats.json", B(Json::writeString(Json::StreamWriterBuilder {}, ns.toJson())));
    NodeInfo ni {};
    ni.id = key;
    ni.node_id = key;
    ni.ipv4 = ns;
    save("fuzz-value-json", "nodeinfo.json", B(Json::writeString(Json::StreamWriterBuilder {}, ni.toJson())));

    save("fuzz-certificate", "cert.der", id.second->getPacked());
    save("fuzz-certificate", "cert.pem", B(id.second->toString(true)));
    const auto& pk = id.first->getPublicKey();
    Blob pkb;
    pk.pack(pkb);
    auto pfx = [](uint8_t s, Blob b) { b.insert(b.begin(), s); return b; };
    save("fuzz-crypto-objects", "pubkey.der", pfx(0, pkb));
    save("fuzz-crypto-objects", "pubkey.pem", pfx(0, B(pk.toString())));
    save("fuzz-crypto-objects", "privkey.der", pfx(1, id.first->serialize()));
    crypto::RevocationList crl;
    crl.revoke(*id.second);
    crl.sign(*id.first, *id.second);
    save("fuzz-crypto-objects", "crl.der", pfx(2, crl.getPacked()));
    crypto::CertificateRequest csr;
    csr.setName("seed");
    csr.sign(*id.first);
    save("fuzz-crypto-objects", "csr.der", pfx(3, csr.pack()));
    save("fuzz-crypto-objects", "aes.bin", pfx(4, crypto::aesEncrypt(B("secret"), Blob(32, 0x42))));

    for (auto& [name, q] : std::vector<std::pair<std::string, std::string>> {
             {"select_where", "SELECT id,value_type WHERE id=42,seq=3"},
             {"select_star", "SELECT * WHERE user_type=hello"},
             {"where_owner", "WHERE owner_pk_hash=1234567890abcdef1234567890abcdef12345678,value_type=3"},
             {"select_only", "SELECT seq,owner_pk"}})
        save("fuzz-query", name, B(q));

    save("fuzz-default-types", "dhtmessage", pfx(0, packMsg(DhtMessage("svc", B("data")))));
    save("fuzz-default-types", "immessage", pfx(1, packMsg(ImMessage(7, "hi", 123))));
    save("fuzz-default-types", "trustrequest", pfx(2, packMsg(TrustRequest("svc", "conv", B("payload")))));
    save("fuzz-default-types", "icecandidates", pfx(3, packMsg(IceCandidates(9, B("candidates")))));
    save("fuzz-default-types", "ipservice", pfx(4, packMsg(IpServiceAnnouncement(aaddr))));

    std::string st = outdir + "/state.tmp";
    b.saveState(st);
    std::ifstream in(st, std::ios::binary);
    Blob sb2((std::istreambuf_iterator<char>(in)), {});
    save("fuzz-load-state", "saved_state", sb2);
    std::remove(st.c_str());
    return 0;
}
