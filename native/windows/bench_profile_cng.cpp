#include "bench_profile_cng.hpp"
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <array>
#include <cstring>
#include <memory>
namespace lfc::bench {
namespace {
bool hash_bytes(std::span<const unsigned char> bytes,std::array<unsigned char,32>& digest){
    if(bytes.size()>32768)return false;
    DWORD n=static_cast<DWORD>(digest.size());
    return CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM,0,nullptr,bytes.data(),static_cast<DWORD>(bytes.size()),digest.data(),&n)&&n==digest.size();
}
struct CertClose{void operator()(const CERT_CONTEXT* c)const noexcept{if(c)CertFreeCertificateContext(c);}};
struct LocalClose{void operator()(void* p)const noexcept{if(p)LocalFree(p);}};
struct Key{BCRYPT_KEY_HANDLE value=nullptr;~Key(){if(value)BCryptDestroyKey(value);}};
bool exact_ip(PCCERT_CONTEXT cert,std::string_view host){
    auto* ext=CertFindExtension(szOID_SUBJECT_ALT_NAME2,cert->pCertInfo->cExtension,cert->pCertInfo->rgExtension);
    if(!ext)return false;
    CERT_ALT_NAME_INFO* info=nullptr;DWORD cb=0;
    if(!CryptDecodeObjectEx(X509_ASN_ENCODING,X509_ALTERNATE_NAME,ext->Value.pbData,ext->Value.cbData,CRYPT_DECODE_ALLOC_FLAG,nullptr,&info,&cb))return false;
    std::unique_ptr<void,LocalClose> hold(info);
    if(!info||info->cAltEntry!=1||info->rgAltEntry[0].dwAltNameChoice!=CERT_ALT_NAME_IP_ADDRESS||info->rgAltEntry[0].IPAddress.cbData!=4)return false;
    const auto* p=info->rgAltEntry[0].IPAddress.pbData;
    return p&&(std::to_string(p[0])+"."+std::to_string(p[1])+"."+std::to_string(p[2])+"."+std::to_string(p[3]))==host;
}
bool ca_cert(PCCERT_CONTEXT cert){
    auto* ext=CertFindExtension(szOID_BASIC_CONSTRAINTS2,cert->pCertInfo->cExtension,cert->pCertInfo->rgExtension);
    if(!ext)return false;
    CERT_BASIC_CONSTRAINTS2_INFO* info=nullptr;DWORD cb=0;
    if(!CryptDecodeObjectEx(X509_ASN_ENCODING,X509_BASIC_CONSTRAINTS2,ext->Value.pbData,ext->Value.cbData,CRYPT_DECODE_ALLOC_FLAG,nullptr,&info,&cb))return false;
    std::unique_ptr<void,LocalClose> hold(info);
    return info&&info->fCA;
}
}
std::string CngProfile::sha256(std::span<const unsigned char> bytes)const{
    std::array<unsigned char,32> out{};if(!hash_bytes(bytes,out))return {};
    std::string hex;
    for(auto c:out){hex+="0123456789abcdef"[c>>4];hex+="0123456789abcdef"[c&15];}
    return hex;
}
std::string CngProfile::spki_pin(std::span<const unsigned char> der)const{
    if(der.empty()||der.size()>4096)return {};
    std::unique_ptr<const CERT_CONTEXT,CertClose> cert(CertCreateCertificateContext(X509_ASN_ENCODING,der.data(),static_cast<DWORD>(der.size())));
    if(!cert||cert->cbCertEncoded!=der.size())return {};
    unsigned char* encoded=nullptr;DWORD size=0;
    if(!CryptEncodeObjectEx(X509_ASN_ENCODING,X509_PUBLIC_KEY_INFO,&cert->pCertInfo->SubjectPublicKeyInfo,CRYPT_ENCODE_ALLOC_FLAG,nullptr,&encoded,&size))return {};
    std::unique_ptr<void,LocalClose> storage(encoded);
    std::array<unsigned char,32> digest{};
    if(!hash_bytes(std::span<const unsigned char>(encoded,size),digest))return {};
    std::array<char,45> text{};DWORD written=static_cast<DWORD>(text.size());
    if(!CryptBinaryToStringA(digest.data(),static_cast<DWORD>(digest.size()),CRYPT_STRING_BASE64|CRYPT_STRING_NOCRLF,text.data(),&written)||written!=44)return {};
    return "sha256//"+std::string(text.data(),44);
}
bool CngProfile::verify(std::span<const unsigned char> der,std::span<const unsigned char> message,std::span<const unsigned char> signature,std::string_view host,std::int64_t now)const{
    if(der.empty()||der.size()>4096||signature.size()!=256||!private_ipv4(host)||now<=0||now>4102444800LL)return false;
    std::unique_ptr<const CERT_CONTEXT,CertClose> cert(CertCreateCertificateContext(X509_ASN_ENCODING,der.data(),static_cast<DWORD>(der.size())));
    if(!cert||cert->cbCertEncoded!=der.size()||std::memcmp(cert->pbCertEncoded,der.data(),der.size())!=0)return false;
    auto c=cert.get();
    if(!CertCompareCertificateName(X509_ASN_ENCODING,&c->pCertInfo->Subject,&c->pCertInfo->Issuer))return false;
    unsigned san_count=0,ca_count=0;
    for(DWORD i=0;i<c->pCertInfo->cExtension;++i){
        auto* oid=c->pCertInfo->rgExtension[i].pszObjId;if(!oid)return false;
        if(std::strcmp(oid,szOID_SUBJECT_ALT_NAME2)==0)++san_count;
        if(std::strcmp(oid,szOID_BASIC_CONSTRAINTS2)==0)++ca_count;
    }
    if(san_count!=1||ca_count!=1||!ca_cert(c)||!exact_ip(c,host))return false;
    ULARGE_INTEGER ticks{};ticks.QuadPart=(static_cast<ULONGLONG>(now)+11644473600ULL)*10000000ULL;
    FILETIME ft{ticks.LowPart,ticks.HighPart};
    if(CertVerifyTimeValidity(&ft,c->pCertInfo)!=0||!CryptVerifyCertificateSignatureEx(0,X509_ASN_ENCODING,CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT,const_cast<PCERT_CONTEXT>(c),CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT,const_cast<PCERT_CONTEXT>(c),0,nullptr))return false;
    Key pub;
    if(!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING,&c->pCertInfo->SubjectPublicKeyInfo,0,nullptr,&pub.value))return false;
    ULONG bits=0,done=0;
    if(BCryptGetProperty(pub.value,BCRYPT_KEY_LENGTH,reinterpret_cast<PUCHAR>(&bits),sizeof(bits),&done,0)<0||bits!=2048||done!=sizeof(bits))return false;
    std::array<unsigned char,32> digest{};
    if(!hash_bytes(message,digest))return false;
    BCRYPT_PKCS1_PADDING_INFO pad{BCRYPT_SHA256_ALGORITHM};
    return BCryptVerifySignature(pub.value,&pad,digest.data(),static_cast<ULONG>(digest.size()),const_cast<PUCHAR>(signature.data()),static_cast<ULONG>(signature.size()),BCRYPT_PAD_PKCS1)>=0;
}
}
