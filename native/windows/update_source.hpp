#pragma once
#include "update_receipt.hpp"
#include <vector>
#include <stdexcept>
namespace lfc::update {
struct OfferSource {
    virtual ~OfferSource()=default;
    virtual std::vector<unsigned char> fetch(std::string_view fixed_name,std::size_t limit)=0;
    virtual std::vector<unsigned char> fetch_artifact(std::string_view,std::size_t){throw std::runtime_error("Artifact staging unavailable");}
    virtual void validate_offer(const Verified&){}
    virtual std::string_view channel() const noexcept=0;
};
Verified check_p256_metadata(OfferSource&,std::span<const unsigned char> point,std::string_view host_key_id,
    std::string_view lane,std::string_view channel,std::string_view host,std::string_view installed_version,
    std::string_view installed_digest,std::int64_t minimum_sequence,std::int64_t now,const P256Crypto&);
}
