#pragma once
#include "update_source.hpp"
#include <functional>
#include <optional>

namespace lfc::update {
// Storage owns an application-private directory. Existing entries are never
// silently removed/replaced. The package is only data; no OS launch/install.
struct StageStore {
    virtual ~StageStore()=default;
    virtual std::optional<std::vector<unsigned char>> existing(std::string_view directory,std::string_view name,std::size_t size)=0;
    virtual void publish(std::string_view directory,std::string_view name,std::span<const unsigned char>)=0;
};
struct StageHasher {
    virtual ~StageHasher()=default;
    virtual std::string sha256(std::span<const unsigned char>)const=0;
};
struct StageResult {std::string status,name,version;std::int64_t sequence;};
using StageClock=std::function<std::int64_t()>;
bool valid_windows_artifact(std::string_view lane,std::string_view version,std::string_view name);
bool valid_windows_artifact_name(std::string_view name);
bool windows_x64_package(std::span<const unsigned char>);
StageResult stage_p256_offer(OfferSource&,StageStore&,std::span<const unsigned char> point,std::string_view host_key_id,
    std::string_view lane,std::string_view channel,std::string_view host,std::string_view installed_version,
    std::string_view installed_digest,std::int64_t minimum_sequence,const StageClock&,const P256Crypto&,const StageHasher&);
}
