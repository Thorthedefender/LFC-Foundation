#include "bench_tls.hpp"
#include "bench_tls_internal.hpp"
#include "bench_routes.hpp"
#include <stdexcept>
namespace lfc::bench {
BenchTls::BenchTls(std::string_view envelope,std::string_view audience,std::string_view fingerprint,
                   const ProfileCrypto& crypto,std::int64_t wall,std::int64_t tick):
    profile_(verify_profile(envelope,audience,fingerprint,wall,crypto)),lifetime_(profile_,wall,tick){}
std::string BenchTls::request(std::string_view role,bool get,std::string_view path,std::string_view body,
                             std::string_view proof,std::string_view reg,std::int64_t wall,std::int64_t tick){
    if(!active(wall,tick)||!permitted(profile_,role,get,path,proof,reg)||
       (get?!body.empty():body.empty()||body.size()>32768))throw std::invalid_argument("Synthetic bench request denied");
    return detail::pinned_request(profile_.origin(role),profile_.certificate,profile_.spki_pin,get,path,body,proof,reg);
}
}
