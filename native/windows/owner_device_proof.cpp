#include "owner_device_proof.hpp"
#include <regex>
#include <set>
#include <stdexcept>

namespace lfc::owner_device {
namespace {
[[noreturn]] void deny(){throw std::invalid_argument("Exact owner device challenge denied");}
const std::string id=R"([a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12})";
const std::regex route("/owner/v1/(windows|android)/orgs/("+id+")/events/("+id+")/devices/("+id+")/([a-z-]+)");
const std::set<std::string> commands={"enroll","session-open","session-status","step-up","session-close","revoke",
    "targets-list","target-status","server-preview","server-approve","server-execute","server-diagnostics",
    "server-config-preview","app-status","app-preview","app-approve","app-execute","db-status","db-preview",
    "db-approve","db-execute","summary-status","update-status",
    "device-admin-list","device-admin-preview","device-admin-approve","device-admin-execute","promotion-list","promotion-preview","promotion-approve","promotion-execute","bench-check-review","bench-check-queue"};
bool match(std::string_view s,const std::regex&r){return std::regex_match(s.begin(),s.end(),r);}
bool hex64(std::string_view s){static const std::regex r("[a-f0-9]{64}");return match(s,r);}
std::string digest(std::string_view raw,const Sha256& sha){
    if(!sha){deny();}
    auto h=sha(raw);if(!hex64(h)){deny();}return h;
}
}
std::string request_digest(std::string_view path,std::string_view body,std::string_view audience,
        std::string_view device,const Sha256& sha){
    if(path.size()>512||body.empty()||body.size()>8192){deny();}
    std::match_results<std::string_view::const_iterator> m;
    if(!std::regex_match(path.begin(),path.end(),m,route)||!commands.contains(m[5].str())||
       m[4].str()!=device||("lfc-owner-"+m[1].str()+"-api")!=audience){deny();}
    return digest("LFC-OWNER-REQUEST-V1\nPOST\n"+std::string(path)+"\n"+digest(body,sha),sha);
}
std::string verified_transcript(std::string_view challenge_id,std::string_view server_message,
        std::string_view audience,std::string_view device,std::string_view approved_ipv6,
        std::string_view approved_fingerprint,std::string_view owner_proof,std::string_view path,
        std::string_view body,std::string_view public_spki_der,const Sha256& sha){
    static const std::regex peer("[a-f0-9:]{2,39}"), token("[A-Za-z0-9_-]{43}"), uuid(id);
    if(!hex64(challenge_id)||!hex64(approved_fingerprint)||!match(device,uuid)||
       !match(approved_ipv6,peer)||approved_ipv6.find(':')==std::string_view::npos||
       !match(owner_proof,token)||public_spki_der.empty()||public_spki_der.size()>256||
       digest(public_spki_der,sha)!=approved_fingerprint||server_message.size()>2048){deny();}
    auto request=request_digest(path,body,audience,device,sha);
    auto exact="LFC-OWNER-DEVICE-V1\n{\"audience\":\""+std::string(audience)+"\",\"challenge\":\""+std::string(challenge_id)+
        "\",\"device\":\""+std::string(device)+"\",\"peer_ipv6\":\""+std::string(approved_ipv6)+
        "\",\"proof_sha256\":\""+digest(owner_proof,sha)+"\",\"request_sha256\":\""+request+
        "\",\"spki_sha256\":\""+std::string(approved_fingerprint)+"\"}";
    if(exact!=server_message){deny();}
    return exact;
}
}
