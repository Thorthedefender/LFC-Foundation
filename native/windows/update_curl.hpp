#pragma once
#include "update_source.hpp"
#include <string>
namespace lfc::update {
/** Portable local fixture transport only; no libcurl shipped in native EXE. */
class CurlOfferSource final:public OfferSource {
    std::string origin_,ca_,channel_;
    std::vector<unsigned char> get(std::string_view name,std::size_t limit,bool artifact);
public:
    CurlOfferSource(std::string origin,std::string ca,std::string channel);
    std::vector<unsigned char> fetch(std::string_view fixed_name,std::size_t limit)override;
    std::vector<unsigned char> fetch_artifact(std::string_view name,std::size_t limit)override;
    std::string_view channel()const noexcept override{return channel_;}
};
}
