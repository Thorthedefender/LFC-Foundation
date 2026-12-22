#pragma once
#include <span>
#include <string>
#include <string_view>
namespace lfc::bench::detail {
// Internal TLS primitive, used by scoped BenchTls only; portable test also exercises
// this primitive with a disposable loopback certificate. No application UI exposes it.
std::string pinned_request(std::string_view origin,std::span<const unsigned char> certificate,
                           std::string_view spki_pin,bool get,std::string_view path,std::string_view body,
                           std::string_view proof,std::string_view registration_proof);
}
