// In-memory net::DatagramSocket for the OpenDHT packet harnesses: nothing touches the network.
// sendTo() records the last datagram sent to each destination so a session harness can read the
// write token the node handed out.
#pragma once
#include <opendht/network_utils.h>
#include <opendht/sockaddr.h>
#include <arpa/inet.h>
#include <cstring>
#include <map>
#include <string>

namespace fuzz {

inline dht::SockAddr ipv4(const char* ip, uint16_t port)
{
    sockaddr_in sin {};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    inet_pton(AF_INET, ip, &sin.sin_addr);
    return dht::SockAddr((const sockaddr*) &sin, sizeof(sin));
}

class MockSocket final : public dht::net::DatagramSocket
{
public:
    MockSocket() : bound4_(ipv4("10.0.0.2", 4222)) {}
    int sendTo(const dht::SockAddr& dest, const uint8_t* data, size_t size, bool) override
    {
        if (record)
            sent[dest.toString()] = dht::Blob(data, data + size);
        return 0;
    }
    bool hasIPv4() const override { return true; }
    bool hasIPv6() const override { return false; }
    const dht::SockAddr& getBoundRef(sa_family_t family) const override
    {
        return family == AF_INET6 ? bound6_ : bound4_;
    }
    std::vector<dht::SockAddr> resolve(const std::string&, const std::string&) override { return {}; }
    void stop() override {}

    bool record {false};
    std::map<std::string, dht::Blob> sent;

private:
    dht::SockAddr bound4_;
    dht::SockAddr bound6_ {};
};

} // namespace fuzz
