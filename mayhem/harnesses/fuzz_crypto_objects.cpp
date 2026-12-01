// The other byte formats dht::crypto imports: public key, private key (no password, so no
// argon2 work per input), certificate revocation list, certificate signing request, and the
// AES-GCM container (salt / ciphertext split, fixed 256-bit key). The first byte selects the type.
#include <opendht/crypto.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;
    const uint8_t sel = data[0] % 5;
    data++;
    size--;
    try {
        switch (sel) {
        case 0: {
            dht::crypto::PublicKey pk(data, size);
            (void) pk.getId();
            (void) pk.getLongId();
            (void) pk.toString();
            dht::Blob b;
            pk.pack(b);
            break;
        }
        case 1: {
            dht::crypto::PrivateKey k(data, size);
            (void) k.getPublicKey().getId();
            (void) k.serialize();
            break;
        }
        case 2: {
            dht::crypto::RevocationList crl(dht::Blob(data, data + size));
            (void) crl.getNumber();
            (void) crl.getIssuerName();
            (void) crl.getIssuerUID();
            (void) crl.getUpdateTime();
            (void) crl.getNextUpdateTime();
            (void) crl.toString();
            (void) crl.getPacked();
            break;
        }
        case 3: {
            dht::crypto::CertificateRequest csr(data, size);
            (void) csr.getName();
            (void) csr.getUID();
            (void) csr.verify();
            (void) csr.toString();
            break;
        }
        case 4: {
            static const dht::Blob key(32, 0x42);
            (void) dht::crypto::aesGetSalt(data, size);
            (void) dht::crypto::aesGetEncrypted(data, size);
            (void) dht::crypto::aesDecrypt(data, size, key);
            break;
        }
        }
    } catch (const std::exception&) {
    }
    return 0;
}
