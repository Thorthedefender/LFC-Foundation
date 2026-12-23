#pragma once
#include <functional>
#include <string>
#include <string_view>

namespace lfc::owner_device {
// Byte-string SHA-256 adapter (OS cryptography in native consumer); returns lowercase hex.
using Sha256 = std::function<std::string(std::string_view)>;
std::string request_digest(std::string_view path, std::string_view body,
                           std::string_view audience, std::string_view device, const Sha256&);
std::string verified_transcript(std::string_view challenge_id, std::string_view server_message,
    std::string_view audience, std::string_view device, std::string_view approved_ipv6,
    std::string_view approved_fingerprint, std::string_view owner_proof, std::string_view path,
    std::string_view body, std::string_view public_spki_der, const Sha256&);
}
