// OpenDHT's built-in application value types as they are decoded from a received Value's data:
// DhtMessage, ImMessage, TrustRequest, IceCandidates, IpServiceAnnouncement. First byte selects.
#include <opendht/default_types.h>
#include <msgpack.hpp>
#include <sstream>

template <typename T>
static void decode(const msgpack::object& o)
{
    T t;
    t.msgpack_unpack(o);
    msgpack::sbuffer b;
    msgpack::pack(b, t);
}

template <>
void decode<dht::DhtMessage>(const msgpack::object& o)
{
    dht::DhtMessage t;
    t.msgpack_unpack(o);
    std::ostringstream ss;
    ss << t;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;
    const uint8_t sel = data[0] % 5;
    try {
        if (sel == 4) {
            dht::IpServiceAnnouncement a(dht::Blob(data + 1, data + size));
            std::ostringstream ss;
            ss << a;
            return 0;
        }
        auto oh = msgpack::unpack((const char*) data + 1, size - 1);
        const auto& o = oh.get();
        switch (sel) {
        case 0: decode<dht::DhtMessage>(o); break;
        case 1: decode<dht::ImMessage>(o); break;
        case 2: decode<dht::TrustRequest>(o); break;
        case 3: decode<dht::IceCandidates>(o); break;
        }
    } catch (const std::exception&) {
    }
    return 0;
}
