#include "update_receipt.hpp"
#include <array>
#include <algorithm>
#include <map>
#include <regex>
#include <stdexcept>
#include <vector>
namespace lfc::update {
namespace {
constexpr char domain_bytes[]="LFC-Ecosystem/native-offer/v1\0";
constexpr std::string_view domain(domain_bytes,sizeof(domain_bytes)-1);
constexpr char p256_domain_bytes[]="LFC-Ecosystem/native-offer-p256/v1\0";
constexpr std::string_view p256_domain(p256_domain_bytes,sizeof(p256_domain_bytes)-1);
constexpr std::array<std::string_view,20> keys={"audience","channel","compatibility_sha256","created_epoch","expires_epoch",
    "host_platform","identity","install_allowed","key_id","lane","manifest_sha256","name","platform","profile",
    "release_id","schema_version","sequence","sha256","size","version"};
[[noreturn]] void deny(){throw std::invalid_argument("Native test receipt denied");}
bool match(std::string_view value,const std::regex& grammar){return std::regex_match(value.begin(),value.end(),grammar);}
bool one_of(std::string_view v,std::initializer_list<std::string_view> values){for(auto x:values)if(v==x)return true;return false;}
using Fields=std::map<std::string,std::string,std::less<>>;
Fields parse(std::string_view raw){
    for(unsigned char c:raw)if(c<33||c>126)deny();
    if(raw.size()<2||raw.front()!='{'||raw.back()!='}')deny();
    raw.remove_prefix(1);raw.remove_suffix(1);
    Fields out;
    static const std::regex quoted(R"("[A-Za-z0-9_.-]+")"),number(R"(0|[1-9][0-9]{0,9})");
    for(std::size_t i=0;i<keys.size();++i){
        auto key=keys[i];auto prefix="\""+std::string(key)+"\":";
        if(!raw.starts_with(prefix))deny();
        raw.remove_prefix(prefix.size());auto comma=raw.find(',');
        if((i+1==keys.size())!=(comma==std::string_view::npos))deny();
        auto value=raw.substr(0,comma);
        if(key=="install_allowed"){if(value!="false")deny();}
        else if(one_of(key,{"created_epoch","expires_epoch","schema_version","sequence","size"})){
            if(!match(value,number))deny();
        }else{
            if(!match(value,quoted))deny();
            value.remove_prefix(1);value.remove_suffix(1);
        }
        out.emplace(key,value);
        if(comma==std::string_view::npos)break;
        raw.remove_prefix(comma+1);
    }
    return out;
}
int version(std::string_view value){
    static const std::regex grammar(R"(0\.1\.0-dev\.(0|[1-9][0-9]{0,5}))");
    if(!match(value,grammar))deny();
    return std::stoi(std::string(value.substr(value.rfind('.')+1)));
}
}
namespace {
Verified verify_body(std::string_view raw,std::string_view host_key_id,
    std::string_view lane,std::string_view channel,std::string_view host,std::string_view installed_version,
    std::string_view installed_digest,std::int64_t minimum_sequence,std::int64_t now){
    auto d=parse(raw);
    std::string identity,audience,platform,extension;
    if(lane=="attendee-staff-android"){identity="lfc.android";audience="attendee-and-staff";platform="android-api26";extension=".apk";}
    else if(lane=="owner-android"){identity="lfc.owner.android";audience="owner-only";platform="android-api26";extension=".apk";}
    else if(lane=="staff-windows"){identity="lfc-windows-staff";audience="staff-only";platform="windows-x64";extension=".exe";}
    else if(lane=="owner-windows"){identity="lfc-owner-windows";audience="owner-only";platform="windows-x64";extension=".exe";}
    else deny();
    static const std::regex hash("[a-f0-9]{64}"),uuid("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"),
      name("[A-Za-z0-9][A-Za-z0-9_.-]{0,126}");
    if(d.at("schema_version")!="1"||d.at("profile")!="test"||d.at("install_allowed")!="false"||d.at("lane")!=lane||
       d.at("identity")!=identity||d.at("audience")!=audience||d.at("platform")!=platform||d.at("channel")!=channel||
       !one_of(channel,{"development-test","bench-fixture-test"})||d.at("host_platform")!=host||
       !one_of(host,{"linux-x86_64-cpython312","linux-armv7-cpython312","linux-aarch64-cpython312","linux-armv7-cpython313"})||
       !match(host_key_id,hash)||d.at("key_id")!=host_key_id||!match(d.at("release_id"),uuid)||!match(d.at("name"),name)||!d.at("name").ends_with(extension))deny();
    for(auto field:{"manifest_sha256","compatibility_sha256","sha256"})if(!match(d.at(field),hash))deny();
    auto begin=std::stoll(d.at("created_epoch")),end=std::stoll(d.at("expires_epoch")),
         sequence=std::stoll(d.at("sequence")),size=std::stoll(d.at("size"));
    if(begin<=0||begin>=end||end>4102444800LL||end-begin>604800||now<begin||now>=end||sequence<1||sequence>2147483647||
       minimum_sequence<0||minimum_sequence>2147483647||sequence<minimum_sequence||size<1||size>67108864||!match(installed_digest,hash))deny();
    int candidate=version(d.at("version")),installed=version(installed_version);
    if(candidate<installed||(candidate==installed&&d.at("sha256")!=installed_digest))deny();
    return {candidate==installed?"current":"update-available-test-only",d.at("version"),d.at("sha256"),d.at("name"),
        d.at("release_id"),d.at("manifest_sha256"),sequence,size,end};
}
constexpr std::array<unsigned char,32> order={0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51};
constexpr std::array<unsigned char,32> half={0x7f,0xff,0xff,0xff,0x80,0x00,0x00,0x00,0x7f,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xde,0x73,0x7d,0x56,0xd3,0x8b,0xcf,0x42,0x79,0xdc,0xe5,0x61,0x7e,0x31,0x92,0xa8};
bool nonzero(std::span<const unsigned char> bytes){return std::any_of(bytes.begin(),bytes.end(),[](auto b){return b!=0;});}
bool canonical_p256(std::span<const unsigned char> signature){
    if(signature.size()!=64)return false;
    auto r=signature.first(32),s=signature.last(32);
    return nonzero(r)&&nonzero(s)&&std::lexicographical_compare(r.begin(),r.end(),order.begin(),order.end())&&
           !std::lexicographical_compare(half.begin(),half.end(),s.begin(),s.end());
}
}
Verified verify_receipt(std::string_view raw,std::span<const unsigned char> signature,std::span<const unsigned char> key,
    std::string_view lane,std::string_view channel,std::string_view host,std::string_view installed_version,
    std::string_view installed_digest,std::int64_t minimum_sequence,std::int64_t now,const Crypto& crypto){
    if(raw.empty()||raw.size()>4096||signature.size()!=64||key.size()!=32)deny();
    std::vector<unsigned char> message(domain.begin(),domain.end());message.insert(message.end(),raw.begin(),raw.end());
    if(!crypto.ed25519(key,message,signature))deny();
    return verify_body(raw,crypto.sha256(key),lane,channel,host,installed_version,installed_digest,minimum_sequence,now);
}
Verified verify_p256_receipt(std::string_view raw,std::span<const unsigned char> signature,std::span<const unsigned char> point,
    std::string_view host_key_id,std::string_view lane,std::string_view channel,std::string_view host,std::string_view installed_version,
    std::string_view installed_digest,std::int64_t minimum_sequence,std::int64_t now,const P256Crypto& crypto){
    if(raw.empty()||raw.size()>4096||point.size()!=65||point.front()!=4||!canonical_p256(signature))deny();
    std::vector<unsigned char> message(p256_domain.begin(),p256_domain.end());message.insert(message.end(),raw.begin(),raw.end());
    if(!crypto.ecdsa_sha256(point,message,signature))deny();
    return verify_body(raw,host_key_id,lane,channel,host,installed_version,installed_digest,minimum_sequence,now);
}
}
