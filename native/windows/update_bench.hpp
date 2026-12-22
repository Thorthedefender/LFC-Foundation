#pragma once
#include "update_stage.hpp"
#include "bench_tls.hpp"
namespace lfc::update {
// Constructed only from the existing verified, independently confirmed v2 bench
// profile. Its public update port is distinct from credential-bearing services.
class BenchOfferSource final:public OfferSource {
    bench::BenchTls& session_;
    StageClock wall_,tick_;
    std::string authorized_;
    std::size_t authorized_size_=0;
    const bench::UpdateProfile& scope();
public:
    BenchOfferSource(bench::BenchTls&,StageClock wall,StageClock tick);
    std::vector<unsigned char> fetch(std::string_view,std::size_t)override;
    std::vector<unsigned char> fetch_artifact(std::string_view,std::size_t)override;
    void validate_offer(const Verified&)override;
    std::string_view channel()const noexcept override{return "development-test";}
    Verified check_bound(const P256Crypto&);
    StageResult stage_bound(StageStore&,const P256Crypto&,const StageHasher&);
};
}
