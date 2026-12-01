// A node's saved-state file (Config::persist_path / Dht::loadState): msgpack NodeExport list and
// exported value sets, inserted into the routing table and storage of a fresh node.
#include "mock_socket.h"
#include <opendht/dht.h>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    const char* tmp = getenv("TMPDIR");
    std::string path = std::string(tmp && *tmp ? tmp : "/tmp") + "/opendht-state-XXXXXX";
    int fd = mkstemp(path.data());
    if (fd < 0)
        return 0;
    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0)
            break;
        off += w;
    }
    close(fd);
    // Remove the scratch file however loadState returns (normal, std::exception or anything else).
    struct Unlink {
        const std::string& p;
        ~Unlink() { unlink(p.c_str()); }
    } unlink_guard {path};
    {
        dht::Config config {};
        config.node_id = dht::InfoHash::get("mayhem-fuzz-node");
        dht::Dht node(std::make_unique<fuzz::MockSocket>(), config, {}, std::make_unique<std::mt19937_64>(42));
        try {
            node.loadState(path);
        } catch (const std::exception&) {
        }
    }
    return 0;
}
