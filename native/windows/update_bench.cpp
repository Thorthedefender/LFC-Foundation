#include "update_bench.hpp"
#include "bench_tls_internal.hpp"
#include <stdexcept>
namespace lfc::update {
namespace {
[[noreturn]] void deny(){throw std::runtime_error("Signed private test update source unavailable");}
constexpr std::string_view baseline="0.1.0-dev.0",zero="0000000000000000000000000000000000000000000000000000000000000000";
}
BenchOfferSource::BenchOfferSource(bench::BenchTls& session,StageClock wall,StageClock tick):session_(session),wall_(std::move(wall)),tick_(std::move(tick)){
    scope();
}
const bench::UpdateProfile& BenchOfferSource::scope(){
    if(!wall_||!tick_||!session_.active(wall_(),tick_())||!session_.profile().update)deny();
    return *session_.profile().update;
}
std::vector<unsigned char> BenchOfferSource::fetch(std::string_view name,std::size_t limit){
    scope();const auto& profile=session_.profile();
    auto json=profile.audience+".offer.json",sig=profile.audience+".offer.p256";
    if((name!=json&&name!=sig)||limit<1||limit>(name==json?4096:64))deny();
    if(name==json){authorized_.clear();authorized_size_=0;}
    auto result=bench::detail::pinned_public_get(profile.origin("update"),profile.certificate,profile.spki_pin,
        "/development-test/"+std::string(name),name==json?"application/json":"application/octet-stream",limit,false);
    scope();return result;
}
std::vector<unsigned char> BenchOfferSource::fetch_artifact(std::string_view name,std::size_t size){
    scope();const auto& profile=session_.profile();
    if(authorized_!=name||authorized_size_!=size||!valid_windows_artifact_name(name))deny();
    auto result=bench::detail::pinned_public_get(profile.origin("update"),profile.certificate,profile.spki_pin,
        "/development-test/"+std::string(name),"application/octet-stream",size,true);
    scope();return result;
}
void BenchOfferSource::validate_offer(const Verified& offer){
    const auto& update=scope();const auto& profile=session_.profile();
    if(offer.release_id!=update.release_id||offer.manifest_sha256!=update.manifest_sha256||offer.sequence!=update.sequence||
       !valid_windows_artifact(profile.audience,offer.version,offer.name)||offer.install_allowed())deny();
    if(offer.status=="update-available-test-only"){authorized_=offer.name;authorized_size_=static_cast<std::size_t>(offer.size);}
}
Verified BenchOfferSource::check_bound(const P256Crypto& crypto){
    const auto& update=scope();return check_p256_metadata(*this,update.public_point,update.host_key_id,session_.profile().audience,
        update.channel,update.host_platform,baseline,zero,update.sequence,wall_(),crypto);
}
StageResult BenchOfferSource::stage_bound(StageStore& store,const P256Crypto& crypto,const StageHasher& hasher){
    const auto& update=scope();return stage_p256_offer(*this,store,update.public_point,update.host_key_id,session_.profile().audience,
        update.channel,update.host_platform,baseline,zero,update.sequence,wall_,crypto,hasher);
}
}
