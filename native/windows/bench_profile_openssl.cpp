#include "bench_profile_openssl.hpp"
#include <openssl/evp.h>
#include <openssl/x509v3.h>
#include <openssl/rsa.h>
#include <array>
#include <algorithm>
#include <memory>
#include <ctime>
namespace lfc::bench {
std::string OpenSslProfile::sha256(std::span<const unsigned char> bytes)const{
    std::array<unsigned char,32> out{};unsigned n=0;
    if(EVP_Digest(bytes.data(),bytes.size(),out.data(),&n,EVP_sha256(),nullptr)!=1||n!=out.size())return {};
    std::string hex;for(auto c:out){hex+="0123456789abcdef"[c>>4];hex+="0123456789abcdef"[c&15];}return hex;
}
std::string OpenSslProfile::spki_pin(std::span<const unsigned char> der)const{
    if(der.empty()||der.size()>4096)return {};
    const unsigned char* ptr=der.data();
    std::unique_ptr<X509,decltype(&X509_free)> cert(d2i_X509(nullptr,&ptr,static_cast<long>(der.size())),X509_free);
    if(!cert||ptr!=der.data()+der.size())return {};
    auto* spki=X509_get_X509_PUBKEY(cert.get());
    int n=i2d_X509_PUBKEY(spki,nullptr);
    if(n<=0||n>4096)return {};
    std::vector<unsigned char> encoded(static_cast<std::size_t>(n));
    auto* out=encoded.data();
    if(i2d_X509_PUBKEY(spki,&out)!=n)return {};
    std::array<unsigned char,32> digest{};unsigned done=0;
    if(EVP_Digest(encoded.data(),encoded.size(),digest.data(),&done,EVP_sha256(),nullptr)!=1||done!=digest.size())return {};
    std::array<unsigned char,45> text{};
    if(EVP_EncodeBlock(text.data(),digest.data(),static_cast<int>(digest.size()))!=44)return {};
    return "sha256//"+std::string(reinterpret_cast<char*>(text.data()),44);
}
bool OpenSslProfile::verify(std::span<const unsigned char> der,std::span<const unsigned char> message,std::span<const unsigned char> signature,std::string_view host,std::int64_t now)const{
    if(der.empty()||der.size()>4096||signature.size()!=256||!private_ipv4(host)||now<=0||now>4102444800LL)return false;
    const unsigned char* ptr=der.data();
    std::unique_ptr<X509,decltype(&X509_free)> cert(d2i_X509(nullptr,&ptr,static_cast<long>(der.size())),X509_free);
    if(!cert||ptr!=der.data()+der.size())return false;
    const int encoded_size=i2d_X509(cert.get(),nullptr);
    if(encoded_size!=static_cast<int>(der.size()))return false;
    std::vector<unsigned char> encoded(der.size());auto* out=encoded.data();
    if(i2d_X509(cert.get(),&out)!=encoded_size||!std::equal(encoded.begin(),encoded.end(),der.begin()))return false;
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> pub(X509_get_pubkey(cert.get()),EVP_PKEY_free);
    if(!pub||EVP_PKEY_base_id(pub.get())!=EVP_PKEY_RSA||EVP_PKEY_bits(pub.get())!=2048||
        X509_NAME_cmp(X509_get_subject_name(cert.get()),X509_get_issuer_name(cert.get()))!=0||X509_verify(cert.get(),pub.get())!=1)return false;
    std::time_t t=static_cast<std::time_t>(now);
    if(X509_cmp_time(X509_get0_notBefore(cert.get()),&t)!=-1||X509_cmp_time(X509_get0_notAfter(cert.get()),&t)!=1)return false;
    std::unique_ptr<BASIC_CONSTRAINTS,decltype(&BASIC_CONSTRAINTS_free)> constraints(static_cast<BASIC_CONSTRAINTS*>(X509_get_ext_d2i(cert.get(),NID_basic_constraints,nullptr,nullptr)),BASIC_CONSTRAINTS_free);
    if(!constraints||!constraints->ca)return false;
    std::unique_ptr<GENERAL_NAMES,decltype(&GENERAL_NAMES_free)> names(static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(cert.get(),NID_subject_alt_name,nullptr,nullptr)),GENERAL_NAMES_free);
    if(!names||sk_GENERAL_NAME_num(names.get())!=1)return false;
    const GENERAL_NAME* name=sk_GENERAL_NAME_value(names.get(),0);
    if(!name||name->type!=GEN_IPADD||ASN1_STRING_length(name->d.iPAddress)!=4)return false;
    auto ip=ASN1_STRING_get0_data(name->d.iPAddress);
    auto actual=std::to_string(ip[0])+"."+std::to_string(ip[1])+"."+std::to_string(ip[2])+"."+std::to_string(ip[3]);
    if(actual!=host)return false;
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);EVP_PKEY_CTX* pc=nullptr;
    return ctx&&EVP_DigestVerifyInit(ctx.get(),&pc,EVP_sha256(),nullptr,pub.get())==1&&EVP_PKEY_CTX_set_rsa_padding(pc,RSA_PKCS1_PADDING)==1&&
        EVP_DigestVerifyUpdate(ctx.get(),message.data(),message.size())==1&&EVP_DigestVerifyFinal(ctx.get(),signature.data(),signature.size())==1;
}
}
