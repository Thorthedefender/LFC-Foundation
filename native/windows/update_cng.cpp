#include "update_cng.hpp"
#include <windows.h>
#include <bcrypt.h>
#include <array>
#include <cstring>
#include <vector>
#include <stdexcept>
namespace lfc::update {
namespace {
struct Algorithm {
    BCRYPT_ALG_HANDLE value=nullptr;
    ~Algorithm(){if(value)BCryptCloseAlgorithmProvider(value,0);}
};
struct Hash {
    BCRYPT_HASH_HANDLE value=nullptr;
    ~Hash(){if(value)BCryptDestroyHash(value);}
};
struct Key {
    BCRYPT_KEY_HANDLE value=nullptr;
    ~Key(){if(value)BCryptDestroyKey(value);}
};
}
std::string CngP256::sha256(std::span<const unsigned char> bytes)const{
    if(bytes.empty()||bytes.size()>67108864)throw std::invalid_argument("Native test hash size");
    Algorithm sha;
    if(BCryptOpenAlgorithmProvider(&sha.value,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)throw std::runtime_error("CNG SHA unavailable");
    ULONG length=0,returned=0;
    if(BCryptGetProperty(sha.value,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&length),sizeof(length),&returned,0)<0||
        returned!=sizeof(length)||length==0||length>1048576)throw std::runtime_error("CNG SHA unavailable");
    std::vector<unsigned char> storage(length);Hash hash;std::array<unsigned char,32> digest{};
    if(BCryptCreateHash(sha.value,&hash.value,storage.data(),length,nullptr,0,0)<0||
        BCryptHashData(hash.value,const_cast<PUCHAR>(bytes.data()),static_cast<ULONG>(bytes.size()),0)<0||
        BCryptFinishHash(hash.value,digest.data(),static_cast<ULONG>(digest.size()),0)<0)throw std::runtime_error("CNG SHA unavailable");
    constexpr char hex[]="0123456789abcdef";std::string result;
    for(auto value:digest){result.push_back(hex[value>>4]);result.push_back(hex[value&15]);}return result;
}
bool CngP256::ecdsa_sha256(std::span<const unsigned char> point,std::span<const unsigned char> message,std::span<const unsigned char> signature)const{
    if(point.size()!=65||point.front()!=4||signature.size()!=64||message.empty()||message.size()>8192)return false;
    Algorithm sha,ecdsa;Key key;
    if(BCryptOpenAlgorithmProvider(&sha.value,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0||
       BCryptOpenAlgorithmProvider(&ecdsa.value,BCRYPT_ECDSA_P256_ALGORITHM,nullptr,0)<0)return false;
    std::array<unsigned char,32> digest{};
    ULONG object_length=0,returned=0;
    if(BCryptGetProperty(sha.value,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&object_length),sizeof(object_length),&returned,0)<0||
       returned!=sizeof(object_length)||object_length==0||object_length>1048576)return false;
    std::vector<unsigned char> storage(object_length);
    Hash hash;
    if(BCryptCreateHash(sha.value,&hash.value,storage.data(),object_length,nullptr,0,0)<0||
       BCryptHashData(hash.value,const_cast<PUCHAR>(message.data()),static_cast<ULONG>(message.size()),0)<0||
       BCryptFinishHash(hash.value,digest.data(),static_cast<ULONG>(digest.size()),0)<0)return false;
    const BCRYPT_ECCKEY_BLOB header{BCRYPT_ECDSA_PUBLIC_P256_MAGIC,32};
    std::array<unsigned char,sizeof(header)+64> blob{};
    std::memcpy(blob.data(),&header,sizeof(header));std::memcpy(blob.data()+sizeof(header),point.data()+1,64);
    if(BCryptImportKeyPair(ecdsa.value,nullptr,BCRYPT_ECCPUBLIC_BLOB,&key.value,blob.data(),static_cast<ULONG>(blob.size()),0)<0)return false;
    return BCryptVerifySignature(key.value,nullptr,digest.data(),static_cast<ULONG>(digest.size()),
        const_cast<PUCHAR>(signature.data()),static_cast<ULONG>(signature.size()),0)>=0;
}
}
