#pragma once
#include "bench_profile.hpp"
namespace lfc::bench {
// Profile is verified at construction, not supplied as a mutable config or URL.
// No system trust-store changes, unverified fallback or redirects.
class BenchTls {
    const Profile profile_;
    Lifetime lifetime_;
public:
    BenchTls(std::string_view envelope,std::string_view audience,std::string_view independent_fingerprint,
             const ProfileCrypto&,std::int64_t wall,std::int64_t tick);
    const Profile& profile()const noexcept{return profile_;}
    bool active(std::int64_t wall,std::int64_t tick)noexcept{return lifetime_.active(wall,tick);}
    std::int64_t fixture_clock(std::int64_t wall,std::int64_t tick){return lifetime_.fixture_clock(wall,tick);}
    std::string request(std::string_view role,bool get,std::string_view path,std::string_view body,
                        std::string_view proof,std::string_view registration_proof,
                        std::int64_t wall,std::int64_t tick);
};
}
