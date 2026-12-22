#pragma once
#include "update_receipt.hpp"
namespace lfc::update {
class CngP256 final:public P256Crypto {
public:
    bool ecdsa_sha256(std::span<const unsigned char> point,std::span<const unsigned char> message,std::span<const unsigned char> signature)const override;
};
}
