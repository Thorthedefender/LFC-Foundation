#include "update_source.hpp"
#include <stdexcept>
namespace lfc::update {
Verified check_p256_metadata(OfferSource& source,std::span<const unsigned char> point,std::string_view host_key_id,
    std::string_view lane,std::string_view channel,std::string_view host,std::string_view installed_version,
    std::string_view installed_digest,std::int64_t minimum_sequence,std::int64_t now,const P256Crypto& crypto){
    if(source.channel()!=channel||(channel!="development-test"&&channel!="bench-fixture-test")||
        (lane!="staff-windows"&&lane!="attendee-staff-android"&&lane!="owner-windows"&&lane!="owner-android"))
        throw std::invalid_argument("Fixed native update lane required");
    auto raw=source.fetch(std::string(lane)+".offer.json",4096);
    auto signature=source.fetch(std::string(lane)+".offer.p256",64);
    if(raw.empty()||raw.size()>4096||signature.size()!=64)throw std::runtime_error("Native metadata size");
    auto result=verify_p256_receipt(std::string_view(reinterpret_cast<const char*>(raw.data()),raw.size()),signature,point,host_key_id,
        lane,channel,host,installed_version,installed_digest,minimum_sequence,now,crypto);
    source.validate_offer(result);return result;
}
}
