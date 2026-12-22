#pragma once
#include "bench_profile.hpp"
namespace lfc::bench {
struct OpenSslProfile final:ProfileCrypto {
    std::string sha256(std::span<const unsigned char>)const override;
    std::string spki_pin(std::span<const unsigned char>)const override;
    bool verify(std::span<const unsigned char>,std::span<const unsigned char>,std::span<const unsigned char>,std::string_view,std::int64_t)const override;
};
}
