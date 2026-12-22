#include "update_curl.hpp"
#include "update_stage.hpp"
#include <curl/curl.h>
#include <memory>
#include <regex>
#include <stdexcept>
namespace lfc::update {
namespace {
[[noreturn]] void deny(){throw std::runtime_error("Native test metadata unavailable");}
struct Global{Global(){if(curl_global_init(CURL_GLOBAL_DEFAULT)!=CURLE_OK)deny();}~Global(){curl_global_cleanup();}};
struct Body{std::vector<unsigned char> bytes;std::size_t limit;};
std::size_t append(char* ptr,std::size_t size,std::size_t count,void* userdata){
    auto& body=*static_cast<Body*>(userdata);
    if(size&&count>body.limit/size)return 0;
    auto n=size*count;if(n>body.limit-body.bytes.size())return 0;
    try{body.bytes.insert(body.bytes.end(),ptr,ptr+n);return n;}catch(...){return 0;}
}
}
CurlOfferSource::CurlOfferSource(std::string origin,std::string ca,std::string channel):
    origin_(std::move(origin)),ca_(std::move(ca)),channel_(std::move(channel)){
    static const std::regex grammar(R"(https://127\.0\.0\.1:([0-9]{1,5}))");
    std::smatch match;
    if(!std::regex_match(origin_,match,grammar)||std::stoi(match[1])<1||std::stoi(match[1])>65535||ca_.empty()||
       (channel_!="development-test"&&channel_!="bench-fixture-test"))deny();
}
std::vector<unsigned char> CurlOfferSource::fetch(std::string_view name,std::size_t limit){return get(name,limit,false);}
std::vector<unsigned char> CurlOfferSource::fetch_artifact(std::string_view name,std::size_t limit){return get(name,limit,true);}
std::vector<unsigned char> CurlOfferSource::get(std::string_view name,std::size_t limit,bool artifact){
    static const std::regex grammar(R"((staff-windows|attendee-staff-android|owner-windows|owner-android)\.offer\.(json|p256))");
    if(limit<1||(artifact?(!valid_windows_artifact_name(name)||limit>67108864):
        (!std::regex_match(name.begin(),name.end(),grammar)||limit>4096)))deny();
    static Global global;
    std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> handle(curl_easy_init(),curl_easy_cleanup);
    if(!handle)deny();
    std::string url=origin_+"/"+channel_+"/"+std::string(name);Body body{{},limit};
    auto set=[&](CURLoption option,auto value){if(curl_easy_setopt(handle.get(),option,value)!=CURLE_OK)deny();};
    set(CURLOPT_URL,url.c_str());set(CURLOPT_HTTPGET,1L);set(CURLOPT_WRITEFUNCTION,append);set(CURLOPT_WRITEDATA,&body);
    set(CURLOPT_CAINFO,ca_.c_str());set(CURLOPT_SSL_VERIFYPEER,1L);set(CURLOPT_SSL_VERIFYHOST,2L);
    set(CURLOPT_SSLVERSION,CURL_SSLVERSION_TLSv1_2);set(CURLOPT_FOLLOWLOCATION,0L);set(CURLOPT_PROTOCOLS_STR,"https");
    set(CURLOPT_PROXY,"");set(CURLOPT_CONNECTTIMEOUT_MS,3000L);set(CURLOPT_TIMEOUT_MS,artifact?60000L:8000L);
    if(curl_easy_perform(handle.get())!=CURLE_OK)deny();
    long status=0;if(curl_easy_getinfo(handle.get(),CURLINFO_RESPONSE_CODE,&status)!=CURLE_OK||status!=200||body.bytes.empty()||(artifact&&body.bytes.size()!=limit))deny();
    return body.bytes;
}
}
