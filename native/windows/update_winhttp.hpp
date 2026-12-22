#pragma once
#include "update_source.hpp"
#include <string>
namespace lfc::update {
/** Fixed loopback only, Windows trusted certificate store; no trust bypass. */
class WinHttpOfferSource final:public OfferSource {
    unsigned short port_;
    std::string channel_;
    std::vector<unsigned char> get(std::string_view name,std::size_t limit,bool artifact);
public:
    WinHttpOfferSource(unsigned short port,std::string channel);
    std::vector<unsigned char> fetch(std::string_view fixed_name,std::size_t limit)override;
    std::vector<unsigned char> fetch_artifact(std::string_view name,std::size_t limit)override;
    std::string_view channel()const noexcept override{return channel_;}
};
}
