#include "update_receipt.hpp"
#include "update_curl.hpp"
#include "update_stage.hpp"
#include "test_stage_store.hpp"
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/ecdsa.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <vector>
using namespace lfc::update;
namespace {
class OpenSSLTest final:public Crypto,public P256Crypto,public StageHasher {
public:
    bool ed25519(std::span<const unsigned char> key,std::span<const unsigned char> message,std::span<const unsigned char> signature)const override{
        std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> p(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,nullptr,key.data(),key.size()),EVP_PKEY_free);
        std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
        return p&&ctx&&EVP_DigestVerifyInit(ctx.get(),nullptr,nullptr,nullptr,p.get())==1&&
               EVP_DigestVerify(ctx.get(),signature.data(),signature.size(),message.data(),message.size())==1;
    }
    bool ecdsa_sha256(std::span<const unsigned char> point,std::span<const unsigned char> message,std::span<const unsigned char> signature)const override{
        const unsigned char prefix[]={0x30,0x59,0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07,0x03,0x42,0x00};
        std::vector<unsigned char> public_der(std::begin(prefix),std::end(prefix));public_der.insert(public_der.end(),point.begin(),point.end());
        const unsigned char* ptr=public_der.data();
        std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> p(d2i_PUBKEY(nullptr,&ptr,static_cast<long>(public_der.size())),EVP_PKEY_free);
        std::unique_ptr<ECDSA_SIG,decltype(&ECDSA_SIG_free)> sig(ECDSA_SIG_new(),ECDSA_SIG_free);
        std::unique_ptr<BIGNUM,decltype(&BN_free)> r(BN_bin2bn(signature.data(),32,nullptr),BN_free),s(BN_bin2bn(signature.data()+32,32,nullptr),BN_free);
        if(!p||!sig||!r||!s||ECDSA_SIG_set0(sig.get(),r.get(),s.get())!=1)return false;
        r.release();s.release();
        int length=i2d_ECDSA_SIG(sig.get(),nullptr);if(length<=0||length>80)return false;
        std::vector<unsigned char> der(static_cast<std::size_t>(length));auto dest=der.data();
        if(i2d_ECDSA_SIG(sig.get(),&dest)!=length)return false;
        std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
        return ctx&&EVP_DigestVerifyInit(ctx.get(),nullptr,EVP_sha256(),nullptr,p.get())==1&&
               EVP_DigestVerify(ctx.get(),der.data(),der.size(),message.data(),message.size())==1;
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
        if(argc==14&&std::string_view(argv[1])=="stage"){
            CurlOfferSource source(argv[2],argv[3],argv[6]);auto point=read(argv[4]);
            test::Store store(argv[13]);OpenSSLTest crypto;
            auto result=stage_p256_offer(source,store,point,argv[12],argv[5],argv[6],argv[7],argv[8],argv[9],std::stoll(argv[10]),
                [&]{return std::stoll(argv[11]);},crypto,crypto);
            std::cout<<result.status<<" "<<result.name<<" "<<result.version<<" "<<result.sequence<<"\n";return 0;
        }
        if(argc==3&&std::string_view(argv[1])=="pe"){return windows_x64_package(read(argv[2]))?0:2;}
        if(argc==13&&std::string_view(argv[1])=="https"){
            CurlOfferSource source(argv[2],argv[3],argv[6]);auto point=read(argv[4]);
            auto result=check_p256_metadata(source,point,argv[12],argv[5],argv[6],argv[7],argv[8],argv[9],std::stoll(argv[10]),std::stoll(argv[11]),OpenSSLTest{});
            if(result.install_allowed())throw std::runtime_error("Incorrect install gate");
            std::cout<<result.status<<" "<<result.version<<" "<<result.sha256<<" "<<result.sequence<<"\n";return 0;
        }
        if(argc!=11&&argc!=12)throw std::runtime_error("Fixture args");
        auto raw=read(argv[1]),sig=read(argv[2]),key=read(argv[3]);
        std::string_view receipt(reinterpret_cast<const char*>(raw.data()),raw.size());
        auto result=argc==12?verify_p256_receipt(receipt,sig,key,argv[11],argv[4],argv[5],argv[6],argv[7],argv[8],std::stoll(argv[9]),std::stoll(argv[10]),OpenSSLTest{}):
            verify_receipt(receipt,sig,key,argv[4],argv[5],argv[6],argv[7],argv[8],std::stoll(argv[9]),std::stoll(argv[10]),OpenSSLTest{});
        if(result.install_allowed())throw std::runtime_error("Incorrect install gate");
        std::cout<<result.status<<" "<<result.version<<" "<<result.sha256<<" "<<result.sequence<<"\n";
        return 0;
    }catch(...){return 2;}
}
