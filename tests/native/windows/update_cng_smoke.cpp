#include "update_cng.hpp"
#include "update_winhttp.hpp"
#include "update_win_store.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <vector>
using namespace lfc::update;
namespace {
std::vector<unsigned char> read(const char* path,std::size_t max){
    std::ifstream stream(path,std::ios::binary);
    if(!stream)throw std::runtime_error("Fixture missing");
    std::vector<unsigned char> raw;
    char c;while(stream.get(c)){if(raw.size()>=max)throw std::runtime_error("Fixture too large");raw.push_back(static_cast<unsigned char>(c));}
    return raw;
}
}
int main(int argc,char** argv){
    try{
        if(argc==13&&std::string_view(argv[1])=="stage"){
            auto port=std::stoul(argv[2]);if(port<1||port>65535)throw std::runtime_error("Invalid port");
            WinHttpOfferSource source(static_cast<unsigned short>(port),argv[6]);auto point=read(argv[4],65);
            auto store=native_test_stage_store(argv[5]);CngP256 crypto;
            auto result=stage_p256_offer(source,*store,point,argv[12],argv[5],argv[6],argv[7],argv[8],argv[9],std::stoll(argv[10]),
                []{return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();},crypto,crypto);
            std::cout<<result.status<<" "<<result.name<<"\n";return 0;
        }
        if(argc==13&&std::string_view(argv[1])=="https"){
            auto port=std::stoul(argv[2]);if(port<1||port>65535)throw std::runtime_error("Invalid port");
            WinHttpOfferSource source(static_cast<unsigned short>(port),argv[6]);auto point=read(argv[4],65);
            auto result=check_p256_metadata(source,point,argv[12],argv[5],argv[6],argv[7],argv[8],argv[9],std::stoll(argv[10]),std::stoll(argv[11]),CngP256{});
            if(result.install_allowed())throw std::runtime_error("Install gate");
            std::cout<<result.status<<" "<<result.version<<" "<<result.sha256<<" "<<result.sequence<<"\n";return 0;
        }
        if(argc!=12)throw std::runtime_error("Explicit fixture args required");
        auto raw=read(argv[1],4096),sig=read(argv[2],64),point=read(argv[3],65);
        auto result=verify_p256_receipt(std::string_view(reinterpret_cast<const char*>(raw.data()),raw.size()),sig,point,
            argv[11],argv[4],argv[5],argv[6],argv[7],argv[8],std::stoll(argv[9]),std::stoll(argv[10]),CngP256{});
        if(result.install_allowed())throw std::runtime_error("Install gate");
        std::cout<<result.status<<" "<<result.version<<" "<<result.sha256<<" "<<result.sequence<<"\n";return 0;
    }catch(...){return 2;}
}
