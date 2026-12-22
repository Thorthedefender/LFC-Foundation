#include "bench_profile.hpp"
#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <set>
#include <stdexcept>

namespace lfc::bench {
namespace {
[[noreturn]] void deny(){throw std::invalid_argument("Synthetic native bench profile denied");}
constexpr std::array<std::string_view,3> outer={"cert","payload","signature"};
constexpr std::array<std::string_view,19> inner={"audience","badge_key","ca_sha256","device","event","expires_epoch","fixture_epoch","host","issued_epoch","org",
    "port_attendee","port_console","port_logistics","port_offline","port_owner","port_staff_public","port_website_public","profile","schema_version"};
constexpr std::array<std::string_view,27> inner_update={"audience","badge_key","ca_sha256","device","event","expires_epoch","fixture_epoch","host","issued_epoch","org",
    "port_attendee","port_console","port_logistics","port_offline","port_owner","port_staff_public","port_update","port_website_public","profile","schema_version",
    "update_channel","update_host_key_id","update_host_platform","update_manifest_sha256","update_public_point","update_release_id","update_sequence"};
constexpr std::array<std::string_view,7> ports={"port_attendee","port_console","port_logistics","port_offline","port_owner","port_staff_public","port_website_public"};
constexpr char domain_bytes[]="LFC-Native-Bench-Profile/v1\0";
constexpr std::string_view domain(domain_bytes,sizeof(domain_bytes)-1);
constexpr char update_domain_bytes[]="LFC-Native-Bench-Profile/v2\0";
constexpr std::string_view update_domain(update_domain_bytes,sizeof(update_domain_bytes)-1);
using Fields=std::map<std::string,std::string,std::less<>>;
bool decimal(std::string_view s){return !s.empty()&&s.size()<=10&&(s.size()==1||s.front()!='0')&&std::all_of(s.begin(),s.end(),[](char c){return c>='0'&&c<='9';});}
bool alnum(char c){return (c>='0'&&c<='9')||(c>='a'&&c<='z')||(c>='A'&&c<='Z');}
bool hex(char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');}
bool digest(std::string_view s){return s.size()==64&&std::all_of(s.begin(),s.end(),hex);}
bool uuid(std::string_view s){
    if(s.size()!=36||s[14]!='4'||(s[19]!='8'&&s[19]!='9'&&s[19]!='a'&&s[19]!='b'))return false;
    for(std::size_t i=0;i<s.size();++i)if(i==8||i==13||i==18||i==23){if(s[i]!='-')return false;}else if(!hex(s[i]))return false;
    return true;
}
template <std::size_t N> Fields parse(std::string_view raw,const std::array<std::string_view,N>& keys,bool envelope){
    if(raw.size()<2||raw.size()>(envelope?16384:4096)||raw.front()!='{'||raw.back()!='}')deny();
    for(unsigned char c:raw)if(c<33||c>126)deny();
    raw.remove_prefix(1);raw.remove_suffix(1);Fields out;
    for(std::size_t i=0;i<N;++i){
        auto key=keys[i];auto prefix="\""+std::string(key)+"\":";
        if(!raw.starts_with(prefix))deny();
        raw.remove_prefix(prefix.size());auto comma=raw.find(',');
        if((i+1==N)!=(comma==std::string_view::npos))deny();
        auto value=raw.substr(0,comma);
        bool numeric=!envelope&&(key.starts_with("port_")||key.ends_with("_epoch")||key=="schema_version"||key=="update_sequence");
        if(numeric){if(!decimal(value))deny();}
        else{
            if(value.size()<3||value.front()!='"'||value.back()!='"')deny();
            value.remove_prefix(1);value.remove_suffix(1);
            for(char c:value)if(!alnum(c)&&!(envelope?(c=='+'||c=='/'||c=='='):(c=='.'||c=='_'||c=='-')))deny();
        }
        out.emplace(key,value);
        if(comma==std::string_view::npos)break;
        raw.remove_prefix(comma+1);
    }
    return out;
}
int symbol(char c){
    if(c>='A'&&c<='Z')return c-'A';
    if(c>='a'&&c<='z')return c-'a'+26;
    if(c>='0'&&c<='9')return c-'0'+52;
    if(c=='+')return 62;
    if(c=='/')return 63;
    return -1;
}
std::vector<unsigned char> decode(std::string_view s,std::size_t limit){
    if(s.empty()||s.size()%4||s.size()>4*((limit+2)/3))deny();
    std::vector<unsigned char> out;out.reserve(s.size()/4*3);
    for(std::size_t i=0;i<s.size();i+=4){
        int a=symbol(s[i]),b=symbol(s[i+1]),c=symbol(s[i+2]),d=symbol(s[i+3]);
        if(a<0||b<0)deny();
        out.push_back(static_cast<unsigned char>((a<<2)|(b>>4)));
        if(c<0){if(s[i+2]!='='||s[i+3]!='='||i+4!=s.size()||(b&15))deny();continue;}
        out.push_back(static_cast<unsigned char>((b<<4)|(c>>2)));
        if(d<0){if(s[i+3]!='='||i+4!=s.size()||(c&3))deny();continue;}
        out.push_back(static_cast<unsigned char>((c<<6)|d));
    }
    if(out.empty()||out.size()>limit)deny();
    return out;
}
std::int64_t number(const Fields& row,std::string_view key){auto i=row.find(key);if(i==row.end())deny();return std::stoll(i->second);}
bool contains(const std::set<std::string_view>& set,std::string_view key){return set.contains(key);}
}
bool private_ipv4(std::string_view s)noexcept{
    std::array<unsigned,4> octets{};
    for(std::size_t i=0;i<4;++i){
        auto dot=s.find('.');
        if((i==3)!=(dot==std::string_view::npos))return false;
        auto part=s.substr(0,dot);
        if(part.empty()||part.size()>3||(part.size()>1&&part.front()=='0'))return false;
        auto [p,ec]=std::from_chars(part.data(),part.data()+part.size(),octets[i]);
        if(ec!=std::errc()||p!=part.data()+part.size()||octets[i]>255)return false;
        if(i<3)s.remove_prefix(dot+1);
    }
    return octets[0]==10||(octets[0]==172&&octets[1]>=16&&octets[1]<=31)||(octets[0]==192&&octets[1]==168);
}
std::string preview_fingerprint(std::string_view envelope,const ProfileCrypto& crypto){
    return crypto.sha256(decode(parse(envelope,outer,true).at("cert"),4096));
}
Profile verify_profile(std::string_view envelope,std::string_view audience,std::string_view expected,std::int64_t now,const ProfileCrypto& crypto){
    const auto e=parse(envelope,outer,true);
    auto cert=decode(e.at("cert"),4096),payload=decode(e.at("payload"),4096),sig=decode(e.at("signature"),256);
    if(sig.size()!=256||!digest(expected)||crypto.sha256(cert)!=expected)deny();
    std::string_view raw(reinterpret_cast<const char*>(payload.data()),payload.size());
    bool with_update=raw.find("\"schema_version\":2,")!=std::string_view::npos;
    auto d=with_update?parse(raw,inner_update,false):parse(raw,inner,false);
    if(d.at("schema_version")!=(with_update?"2":"1")||d.at("profile")!="test"||d.at("audience")!=audience||d.at("ca_sha256")!=expected||
        !private_ipv4(d.at("host"))||!uuid(d.at("org"))||!uuid(d.at("event"))||!uuid(d.at("device")))deny();
    auto issued=number(d,"issued_epoch"),expires=number(d,"expires_epoch"),fixture=number(d,"fixture_epoch");
    if(issued<=0||now<issued||now>=expires||expires>4102444800LL||expires-issued>1800||fixture<=0||fixture>4102444800LL)deny();
    std::set<std::string_view> active;
    if(audience=="staff-windows")active={"port_console","port_logistics","port_offline"};
    else if(audience=="owner-windows")active={"port_owner"};
    else deny(); // Windows binary must never accept imported Android lane.
    if(d.at("badge_key")!="-")deny();
    Profile out{std::string(audience),d.at("host"),d.at("org"),d.at("event"),d.at("device"),std::string(expected),d.at("badge_key"),{},issued,expires,fixture,{},cert};
    std::set<unsigned> unique;
    for(auto p:ports){
        auto v=number(d,p);
        if(contains(active,p)){
            if(v<1||v>65535||!unique.insert(static_cast<unsigned>(v)).second)deny();
            out.ports.emplace(std::string(p.substr(5)),static_cast<unsigned>(v));
        }else if(v!=0)deny();
    }
    if(with_update){
        auto port=number(d,"port_update"),sequence=number(d,"update_sequence");
        auto point=d.at("update_public_point");
        if(port<1||port>65535||!unique.insert(static_cast<unsigned>(port)).second||sequence<1||sequence>2147483647||
           d.at("update_channel")!="development-test"||d.at("update_host_platform")!="linux-armv7-cpython313"||
           !digest(d.at("update_host_key_id"))||!digest(d.at("update_manifest_sha256"))||!uuid(d.at("update_release_id"))||
           point.size()!=130||!point.starts_with("04")||!std::all_of(point.begin(),point.end(),hex))deny();
        auto value=[](char c)->unsigned{return c<='9'?c-'0':c-'a'+10;};
        std::vector<unsigned char> bytes;for(std::size_t i=0;i<point.size();i+=2)bytes.push_back(static_cast<unsigned char>(value(point[i])*16+value(point[i+1])));
        out.ports.emplace("update",static_cast<unsigned>(port));out.update=UpdateProfile{d.at("update_channel"),d.at("update_host_platform"),
            d.at("update_host_key_id"),d.at("update_manifest_sha256"),d.at("update_release_id"),std::move(bytes),sequence};
    }
    auto signed_domain=with_update?update_domain:domain;
    std::vector<unsigned char> message(signed_domain.begin(),signed_domain.end());message.insert(message.end(),payload.begin(),payload.end());
    if(!crypto.verify(cert,message,sig,out.host,now))deny();
    out.spki_pin=crypto.spki_pin(cert);
    if(out.spki_pin.size()!=52||!out.spki_pin.starts_with("sha256//"))deny();
    return out;
}
std::string Profile::origin(std::string_view role)const{
    auto i=ports.find(role);if(i==ports.end())deny();return "https://"+host+":"+std::to_string(i->second);
}
Lifetime::Lifetime(const Profile& p,std::int64_t wall,std::int64_t tick):origin_wall_(wall),last_wall_(wall),origin_tick_(tick),last_tick_(tick),deadline_(0),fixture_(0){
    if(wall<p.issued_epoch||wall>=p.expires_epoch||tick<0||p.expires_epoch-wall>1800||tick>std::numeric_limits<std::int64_t>::max()-1800000)deny();
    deadline_=tick+(p.expires_epoch-wall)*1000;fixture_=p.fixture_epoch+wall-p.issued_epoch;
}
bool Lifetime::active(std::int64_t wall,std::int64_t tick)noexcept{
    if(invalid_)return false;
    if(wall<last_wall_||tick<last_tick_||tick>=deadline_||wall-origin_wall_>=(deadline_-origin_tick_)/1000){invalid_=true;return false;}
    last_wall_=wall;last_tick_=tick;return true;
}
std::int64_t Lifetime::fixture_clock(std::int64_t wall,std::int64_t tick){if(!active(wall,tick))deny();return fixture_+(tick-origin_tick_)/1000;}
}
