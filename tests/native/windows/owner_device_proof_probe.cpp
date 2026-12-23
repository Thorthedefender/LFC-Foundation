#include "owner_device_proof.hpp"
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <cassert>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <vector>
std::string read(const std::string&p){std::ifstream f(p,std::ios::binary);if(!f)throw std::runtime_error("file");return {std::istreambuf_iterator<char>(f),{}};}
std::string hash(std::string_view raw){
    unsigned char out[32];unsigned n=0;
    if(EVP_Digest(raw.data(),raw.size(),out,&n,EVP_sha256(),nullptr)!=1||n!=32)throw std::runtime_error("digest");
    std::string s;for(auto b:out){s+="0123456789abcdef"[b>>4];s+="0123456789abcdef"[b&15];}return s;
}
int main(int argc,char**argv){
    if(argc!=2)return 2;
    std::string root=argv[1];auto meta=read(root+"/meta.txt");std::istringstream stream(meta);std::vector<std::string> v;
    for(std::string line;std::getline(stream,line);)v.push_back(line);
    assert(v.size()==6);
    auto token=read(root+"/test-token.txt"),pub=read(root+"/public.der"),priv=read(root+"/disposable-private.der"),body=read(root+"/body.json"),message=read(root+"/challenge.bin");
    for(int i=0;i<3;i++){
        bool denied=false;auto altered=message;if(i==0)altered[0]^=1;
        try{(void)lfc::owner_device::verified_transcript(v[0],altered,v[1],v[2],i==1?"fd12::99":v[3],v[4],token,v[5],i==2?"{}":body,pub,hash);}
        catch(const std::invalid_argument&){denied=true;}
        assert(denied);
    }
    auto verified=lfc::owner_device::verified_transcript(v[0],message,v[1],v[2],v[3],v[4],token,v[5],body,pub,hash);
    auto p=reinterpret_cast<const unsigned char*>(priv.data());
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(d2i_AutoPrivateKey(nullptr,&p,static_cast<long>(priv.size())),EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    if(!key||!ctx||EVP_DigestSignInit(ctx.get(),nullptr,EVP_sha256(),nullptr,key.get())!=1)throw std::runtime_error("sign init");
    std::size_t n=0;
    if(EVP_DigestSign(ctx.get(),nullptr,&n,reinterpret_cast<const unsigned char*>(verified.data()),verified.size())!=1)throw std::runtime_error("sign size");
    std::vector<unsigned char> signature(n);
    if(EVP_DigestSign(ctx.get(),signature.data(),&n,reinterpret_cast<const unsigned char*>(verified.data()),verified.size())!=1)throw std::runtime_error("sign");
    std::ofstream out(root+"/signature.bin",std::ios::binary);out.write(reinterpret_cast<const char*>(signature.data()),static_cast<std::streamsize>(n));
    return out?0:1;
}
