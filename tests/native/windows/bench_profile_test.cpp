#include "bench_profile.hpp"
#include "bench_routes.hpp"
#include "bench_tls.hpp"
#include "bench_tls_internal.hpp"
#include "update_bench.hpp"
#ifdef _WIN32
#include "bench_profile_cng.hpp"
using Crypto=lfc::bench::CngProfile;
#else
#include "bench_profile_openssl.hpp"
using Crypto=lfc::bench::OpenSslProfile;
#endif
#include <cassert>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
std::string read(const char* path){
    std::ifstream in(path,std::ios::binary);
    if(!in)throw std::runtime_error("Missing fixture");
    return std::string(std::istreambuf_iterator<char>(in),{});
}
int main(int argc,char** argv){
    using namespace lfc::bench;
    try{
        Crypto crypto;
        if(argc==7&&std::string_view(argv[1])=="public"){
            auto der=read(argv[2]);auto bytes=std::span(reinterpret_cast<const unsigned char*>(der.data()),der.size());
            const auto pin=std::string_view(argv[3])=="auto"?crypto.spki_pin(bytes):std::string(argv[3]);
            auto raw=detail::pinned_public_get(argv[4],bytes,pin,argv[5],"application/octet-stream",std::stoul(argv[6]),true);
            std::cout<<std::string(raw.begin(),raw.end())<<'\n';return 0;
        }
        if(argc==7&&std::string_view(argv[1])=="tls"){
            auto der=read(argv[2]);auto bytes=std::span(reinterpret_cast<const unsigned char*>(der.data()),der.size());
            const auto pin=std::string_view(argv[3])=="auto"?crypto.spki_pin(bytes):std::string(argv[3]);
            auto value=detail::pinned_request(argv[4],bytes,pin,false,argv[5],"{}",argv[6],"");
            std::cout<<value<<'\n';return 0;
        }
        if(argc!=6||std::string_view(argv[1])!="profile")return 2;
        auto raw=read(argv[2]);const auto now=std::stoll(argv[5]);auto p=verify_profile(raw,argv[3],argv[4],now,crypto);
        assert(preview_fingerprint(raw,crypto)==p.fingerprint);
        Lifetime time(p,now,1000);assert(time.active(now,1000));
        assert(time.fixture_clock(now,1000)==p.fixture_epoch+now-p.issued_epoch);
        assert(!time.active(now-1,2001)&&!time.active(now,2002));
        Lifetime timeout(p,now,0);assert(!timeout.active(now,(p.expires_epoch-now)*1000));
        Lifetime wall(p,now,0);assert(!wall.active(p.expires_epoch,0));
        auto scope="/v1/orgs/"+p.org+"/events/"+p.event;
        if(p.audience=="staff-windows"){
            assert(permitted(p,"console",false,"/staff"+scope+"/console/session-info","test-proof",{}));
            assert(!permitted(p,"console",false,"/staff"+scope+"/console/unknown","test-proof",{}));
            for(auto role_command:{"hr-role-roster","hr-role-preview","hr-role-request","hr-role-review","hr-role-approve","hr-role-commit"}) assert(!permitted(p,"console",false,"/staff"+scope+"/console/"+role_command,"test-proof",{}));
            assert(permitted(p,"logistics",true,"/staff"+scope+"/logistics/dashboard","test-proof",{}));
            assert(!permitted(p,"logistics",true,"/staff"+scope+"/logistics/dashboard","test-proof","reg-proof"));
            const auto offline="/staff"+scope+"/offline-console/"+p.device+"/lease";
            assert(permitted(p,"offline",false,offline,"test-proof","reg-proof"));
            assert(!permitted(p,"offline",false,offline,"test-proof",{}));
            assert(!permitted(p,"console",false,offline,"test-proof","reg-proof"));
            assert(!permitted(p,"owner",false,offline,"test-proof","reg-proof"));
        }else{
            const auto route="/owner/v1/windows/orgs/"+p.org+"/events/"+p.event+"/devices/"+p.device+"/targets-list";
            assert(permitted(p,"owner",false,route,"test-proof",{}));
            assert(!permitted(p,"owner",true,route,"test-proof",{}));
            assert(!permitted(p,"owner",false,route,"test-proof","reg-proof"));
            assert(!permitted(p,"owner",false,route,"test\r\nproof",{}));
            assert(!permitted(p,"owner",false,route+"?redirect=true","test-proof",{}));
        }
        BenchTls client(raw,argv[3],argv[4],crypto,now,0);
        try{client.request("owner",false,"/forbidden","{}","proof",{},now,1);return 3;}catch(const std::invalid_argument&){}
        if(p.update){
            assert(p.ports.contains("update")&&!permitted(p,"update",true,"/development-test/owner-windows.offer.json","proof",{}));
            lfc::update::BenchOfferSource offer(client,[&]{return now;},[]{return 1;});
            bool denied=false;try{offer.fetch("other-windows.offer.json",4096);}catch(const std::exception&){denied=true;}assert(denied);
            denied=false;try{offer.fetch_artifact("lfc-owner-windows-0.1.0-dev.1.exe",256);}catch(const std::exception&){denied=true;}assert(denied);
        }
        std::cout<<p.host<<" "<<p.org<<" "<<p.event<<" "<<p.device<<" "<<p.spki_pin<<'\n';
        return 0;
    }catch(const std::exception&){return 2;}
}
