#pragma once
#include "bench_profile.hpp"
namespace lfc::bench {
// A fixed profile admits only the typed provider paths and required proof lanes.
bool permitted(const Profile&,std::string_view role,bool get,std::string_view path,
               std::string_view proof,std::string_view registration_proof) noexcept;
}
