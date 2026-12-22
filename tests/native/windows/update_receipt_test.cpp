#include "update_receipt.hpp"
#include <openssl/evp.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <vector>
using namespace lfc::update;
namespace {
class OpenSSLTest final:public Crypto {
public:
    bool ed25519(std::span<const unsigned char> key,std::span<const unsigned char> message,std::span<const unsigned char> signature)const override{
        std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> p(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,nullptr,key.data(),key.size()),EVP_PKEY_free);
        std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
        return p&&ctx&&EVP_DigestVerifyInit(ctx.get(),nullptr,nullptr,nullptr,p.get())==1&&
               EVP_DigestVerify(ctx.get(),signature.data(),signature.size(),message.data(),message.size())==1;
    }
    std::string sha256(std::span<const unsigned char> data)const override{
        unsigned char out[32];unsigned int len=0;
        if(EVP_Digest(data.data(),data.size(),out,&len,EVP_sha256(),nullptr)!=1||len!=32)throw std::runtime_error("Digest failed");
        std::string hex;for(auto b:out){hex+="0123456789abcdef"[b>>4];hex+="0123456789abcdef"[b&15];}return hex;
    }
};
std::vector<unsigned char> read(const char* path){
    std::ifstream stream(path,std::ios::binary);if(!stream)throw std::runtime_error("Fixture missing");
    return {std::istreambuf_iterator<char>(stream),{}};
}
}
int main(int argc,char** argv){
    try{
        if(argc!=11)throw std::runtime_error("Fixture args");
        auto raw=read(argv[1]),sig=read(argv[2]),key=read(argv[3]);
        auto result=verify_receipt(std::string_view(reinterpret_cast<const char*>(raw.data()),raw.size()),sig,key,argv[4],argv[5],argv[6],argv[7],argv[8],std::stoll(argv[9]),std::stoll(argv[10]),OpenSSLTest{});
        if(result.install_allowed())throw std::runtime_error("Incorrect install gate");
        std::cout<<result.status<<" "<<result.version<<" "<<result.sha256<<" "<<result.sequence<<"\n";
        return 0;
    }catch(...){return 2;}
}
