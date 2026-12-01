// The SQL-like query language peers and proxy clients send ("SELECT id,seq WHERE value_type=3"):
// dht::Query / Select / Where string parsers, then msgpack round-trip and matching.
#include <opendht/value.h>
#include <sstream>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    try {
        dht::Query q(std::string_view((const char*) data, size));
        std::ostringstream ss;
        ss << q;
        auto packed = dht::packMsg(q);
        auto back = dht::unpackMsg<dht::Query>(packed);
        (void) q.isSatisfiedBy(back);
        (void) back.isSatisfiedBy(dht::Query {});
        (void) q.toString();
    } catch (const std::exception&) {
    }
    return 0;
}
