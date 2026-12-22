#pragma once
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
namespace lfc::update {
// A platform adapter must use a reviewed cryptographic implementation;
// receipt verification has no unsigned fallback.
struct Crypto {
    virtual ~Crypto()=default;
    virtual bool ed25519(std::span<const unsigned char> key,std::span<const unsigned char> message,std::span<const unsigned char> signature) const=0;
    virtual std::string sha256(std::span<const unsigned char> bytes) const=0;
};
struct P256Crypto {
    virtual ~P256Crypto()=default;
    virtual bool ecdsa_sha256(std::span<const unsigned char> point,std::span<const unsigned char> message,std::span<const unsigned char> signature) const=0;
};
struct Verified {
    std::string status,version,sha256,name,release_id,manifest_sha256;
    std::int64_t sequence,size,expires_epoch;
    bool install_allowed() const noexcept{return false;}
};
Verified verify_receipt(std::string_view raw,std::span<const unsigned char> signature,std::span<const unsigned char> key,
    std::string_view lane,std::string_view channel,std::string_view host,std::string_view installed_version,
    std::string_view installed_digest,std::int64_t minimum_sequence,std::int64_t now,const Crypto&);
Verified verify_p256_receipt(std::string_view raw,std::span<const unsigned char> signature,std::span<const unsigned char> point,
    std::string_view host_key_id,std::string_view lane,std::string_view channel,std::string_view host,std::string_view installed_version,
    std::string_view installed_digest,std::int64_t minimum_sequence,std::int64_t now,const P256Crypto&);
}
