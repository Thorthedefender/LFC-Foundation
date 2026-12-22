#pragma once
#include "update_stage.hpp"
namespace lfc::update {
class CngP256 final:public P256Crypto,public StageHasher {
public:
    std::string sha256(std::span<const unsigned char>)const override;
    bool ecdsa_sha256(std::span<const unsigned char> point,std::span<const unsigned char> message,std::span<const unsigned char> signature)const override;
};
}
