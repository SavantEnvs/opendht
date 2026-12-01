// The JSON forms the DHT proxy client/server exchange over HTTP: dht::Value(Json::Value) (base64
// data, ids, owner key, signature), NodeInfo and NodeStats. jsoncpp parses, OpenDHT decodes.
#include <opendht/value.h>
#include <opendht/callbacks.h>
#include <json/json.h>
#include <memory>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    Json::CharReaderBuilder b;
    std::unique_ptr<Json::CharReader> reader(b.newCharReader());
    Json::Value json;
    std::string errs;
    if (!reader->parse((const char*) data, (const char*) data + size, &json, &errs))
        return 0;
    try {
        dht::Value v(json);
        (void) v.toJson();
    } catch (const std::exception&) {
    }
    try {
        dht::NodeInfo ni(json);
        (void) ni.toJson();
    } catch (const std::exception&) {
    }
    try {
        dht::NodeStats ns(json);
        (void) ns.toJson();
    } catch (const std::exception&) {
    }
    return 0;
}
