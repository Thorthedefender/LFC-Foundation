#include "update_stage.hpp"
#include <chrono>
#include <regex>
#include <stdexcept>

namespace lfc::update {
namespace {
[[noreturn]] void deny(){throw std::runtime_error("Native test staging denied");}
std::uint32_t read(std::span<const unsigned char> bytes,std::size_t offset,unsigned size){
    if(offset>bytes.size()||size>bytes.size()-offset)deny();
    std::uint32_t value=0;
    for(unsigned i=0;i<size;++i)value|=std::uint32_t(bytes[offset+i])<<(i*8);
    return value;
}
void verify(std::span<const unsigned char> bytes,const Verified& offer,const StageHasher& hasher){
    if(bytes.size()!=static_cast<std::size_t>(offer.size)||hasher.sha256(bytes)!=offer.sha256||
        !windows_x64_package(bytes))deny();
}
}
bool valid_windows_artifact_name(std::string_view name){
    static const std::regex grammar(R"(lfc-(owner-)?windows-0\.1\.0-dev\.[1-9][0-9]{0,8}\.exe)");
    return std::regex_match(name.begin(),name.end(),grammar);
}
bool valid_windows_artifact(std::string_view lane,std::string_view version,std::string_view name){
    if(!valid_windows_artifact_name(name))return false;
    std::string prefix;
    if(lane=="staff-windows")prefix="lfc-windows-";
    else if(lane=="owner-windows")prefix="lfc-owner-windows-";
    else return false;
    return name==prefix+std::string(version)+".exe";
}
bool windows_x64_package(std::span<const unsigned char> bytes){
    try{
        if(bytes.size()<256||read(bytes,0,2)!=0x5a4d)return false;
        auto pe=static_cast<std::size_t>(read(bytes,0x3c,4));
        if(pe<64||pe>bytes.size()-24||read(bytes,pe,4)!=0x4550)return false;
        auto sections=read(bytes,pe+6,2),optional_size=read(bytes,pe+20,2),chars=read(bytes,pe+22,2);
        auto optional=pe+24;auto section_table=optional+optional_size;
        if(read(bytes,pe+4,2)!=0x8664||sections<1||sections>96||optional_size<112||
           (chars&0x0002)==0||(chars&0x2000)!=0||section_table>bytes.size()||sections*40>bytes.size()-section_table||
           read(bytes,optional,2)!=0x20b||(read(bytes,optional+68,2)!=2&&read(bytes,optional+68,2)!=3))return false;
        auto entry=read(bytes,optional+16,4),image=read(bytes,optional+56,4),headers=read(bytes,optional+60,4);
        if(entry==0||entry>=image||headers<section_table+sections*40||headers>bytes.size())return false;
        bool entry_executable=false;
        for(std::size_t i=0;i<sections;++i){
            auto section=section_table+40*i;
            auto virtual_size=read(bytes,section+8,4),virtual_address=read(bytes,section+12,4);
            auto raw_size=read(bytes,section+16,4),raw_offset=read(bytes,section+20,4),flags=read(bytes,section+36,4);
            if(raw_size&&(raw_offset<headers||raw_offset>bytes.size()||raw_size>bytes.size()-raw_offset))return false;
            if(virtual_address>=image||virtual_size>image-virtual_address)return false;
            if((flags&0x20000000)&&entry>=virtual_address&&entry-virtual_address<virtual_size&&entry-virtual_address<raw_size)entry_executable=true;
        }
        return entry_executable;
    }catch(const std::exception&){return false;}
}
StageResult stage_p256_offer(OfferSource& source,StageStore& store,std::span<const unsigned char> point,std::string_view host_key_id,
    std::string_view lane,std::string_view channel,std::string_view host,std::string_view installed_version,
    std::string_view installed_digest,std::int64_t minimum_sequence,const StageClock& clock,const P256Crypto& crypto,const StageHasher& hasher){
    if((lane!="staff-windows"&&lane!="owner-windows")||!clock)deny();
    auto begin=clock();auto steady=std::chrono::steady_clock::now();
    auto offer=check_p256_metadata(source,point,host_key_id,lane,channel,host,installed_version,installed_digest,minimum_sequence,begin,crypto);
    if(!valid_windows_artifact(lane,offer.version,offer.name)||offer.install_allowed())deny();
    auto fresh=[&]{
        source.validate_offer(offer);auto now=clock();auto elapsed=std::chrono::steady_clock::now()-steady;
        if(now<begin||now>=offer.expires_epoch||elapsed>=std::chrono::seconds(75)||
            elapsed>=std::chrono::seconds(offer.expires_epoch-begin))deny();
    };
    fresh();auto result=[&](std::string status){return StageResult{std::move(status),offer.name,offer.version,offer.sequence};};
    if(offer.status=="current")return result("current-no-stage");
    if(offer.status!="update-available-test-only")deny();
    auto directory="r-"+std::to_string(offer.sequence)+"-"+offer.release_id+"-"+std::string(lane);
    auto size=static_cast<std::size_t>(offer.size);
    if(auto prior=store.existing(directory,offer.name,size)){
        verify(*prior,offer,hasher);fresh();return result("already-verified-test-staging");
    }
    fresh();
    // Bounded bytes over fixed TLS; limit comes only from freshly signed receipt.
    auto bytes=source.fetch_artifact(offer.name,size);
    verify(bytes,offer,hasher);fresh();
    store.publish(directory,offer.name,bytes);
    auto reread=store.existing(directory,offer.name,size);
    if(!reread)deny();
    verify(*reread,offer,hasher);fresh();
    return result("verified-test-staging-only");
}
}
