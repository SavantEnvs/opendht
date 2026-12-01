// An X.509 certificate (chain) as a peer presents it, PEM or DER: dht::crypto::Certificate's
// GnuTLS-backed import plus the accessors OpenDHT derives identity from.
#include <opendht/crypto.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    try {
        dht::crypto::Certificate c(data, size);
        (void) c.getId();
        (void) c.getLongId();
        (void) c.getName();
        (void) c.getUID();
        (void) c.getIssuerName();
        (void) c.getIssuerUID();
        (void) c.getAltNames();
        (void) c.getActivation();
        (void) c.getExpiration();
        (void) c.isCA();
        (void) c.toString(true);
        (void) c.getPacked();
        (void) c.getPublicKey().getId();
        if (c.issuer)
            (void) c.issuer->getId();
    } catch (const std::exception&) {
    }
    return 0;
}
