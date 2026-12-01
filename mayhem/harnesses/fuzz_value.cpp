// A dht::Value as it arrives msgpack-encoded inside a DHT reply/announce: Value::msgpack_unpack
// (body, fields, owner public key, signature, recipient, cypher), signature check, JSON export
// and re-serialisation.
#include <opendht/value.h>
#include <opendht/crypto.h>
#include <msgpack.hpp>
#include <sstream>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    try {
        auto oh = msgpack::unpack((const char*) data, size);
        dht::Value v(oh.get());
        (void) v.checkSignature();
        (void) v.size();
        std::ostringstream ss;
        ss << v;
        (void) v.toJson();
        auto packed = dht::packMsg(v);
        auto again = dht::unpackMsg<dht::Value>(packed);
        (void) (again == v);
    } catch (const std::exception&) {
    }
    return 0;
}
