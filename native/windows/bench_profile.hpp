#pragma once
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <optional>
namespace lfc::bench {
// Only explicit independently confirmed test CA and exact signed metadata.
struct ProfileCrypto {
    virtual ~ProfileCrypto()=default;
    virtual std::string sha256(std::span<const unsigned char>) const=0;
    virtual std::string spki_pin(std::span<const unsigned char>) const=0;
    virtual bool verify(std::span<const unsigned char> certificate,std::span<const unsigned char> message,
                        std::span<const unsigned char> signature,std::string_view private_host,std::int64_t now)const=0;
};
struct UpdateProfile {
    std::string channel,host_platform,host_key_id,manifest_sha256,release_id;
    std::vector<unsigned char> public_point;
    std::int64_t sequence;
};
struct Profile {
    std::string audience,host,org,event,device,fingerprint,badge_key,spki_pin;
    std::int64_t issued_epoch,expires_epoch,fixture_epoch;
    std::map<std::string,unsigned,std::less<>> ports;
    std::vector<unsigned char> certificate;
    std::optional<UpdateProfile> update=std::nullopt;
    std::string origin(std::string_view role)const;
};
bool private_ipv4(std::string_view) noexcept;
std::string preview_fingerprint(std::string_view envelope,const ProfileCrypto&);
Profile verify_profile(std::string_view envelope,std::string_view audience,std::string_view independently_confirmed_fingerprint,
                       std::int64_t now,const ProfileCrypto&);
// Latched time fence, supplied OS wall/monotonic seconds and milliseconds.
class Lifetime {
    std::int64_t origin_wall_,last_wall_,origin_tick_,last_tick_,deadline_,fixture_;
    bool invalid_=false;
public:
    Lifetime(const Profile&,std::int64_t wall,std::int64_t tick);
    bool active(std::int64_t wall,std::int64_t tick)noexcept;
    std::int64_t fixture_clock(std::int64_t wall,std::int64_t tick);
};
}
