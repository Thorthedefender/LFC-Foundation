#include "update_winhttp.hpp"
#include "update_stage.hpp"
#include <windows.h>
#include <winhttp.h>
#include <algorithm>
#include <chrono>
#include <regex>
#include <stdexcept>
namespace lfc::update {
namespace {
struct Handle{HINTERNET value=nullptr;~Handle(){if(value)WinHttpCloseHandle(value);}};
[[noreturn]] void deny(){throw std::runtime_error("Native test metadata unavailable");}
}
WinHttpOfferSource::WinHttpOfferSource(unsigned short port,std::string channel):port_(port),channel_(std::move(channel)){
    if(!port_||(channel_!="development-test"&&channel_!="bench-fixture-test"))deny();
}
std::vector<unsigned char> WinHttpOfferSource::fetch(std::string_view name,std::size_t limit){return get(name,limit,false);}
std::vector<unsigned char> WinHttpOfferSource::fetch_artifact(std::string_view name,std::size_t limit){return get(name,limit,true);}
std::vector<unsigned char> WinHttpOfferSource::get(std::string_view fixed_name,std::size_t limit,bool artifact){
    static const std::regex grammar(R"((staff-windows|attendee-staff-android|owner-windows|owner-android)\.offer\.(json|p256))");
    if(limit<1||(artifact?(!valid_windows_artifact_name(fixed_name)||limit>67108864):
        (!std::regex_match(fixed_name.begin(),fixed_name.end(),grammar)||limit>4096)))deny();
    auto route="/"+channel_+"/"+std::string(fixed_name);std::wstring wide(route.begin(),route.end());
    Handle session{WinHttpOpen(L"LFC-Test-Update",WINHTTP_ACCESS_TYPE_NO_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0)};
    DWORD protocols=WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#ifdef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
    protocols|=WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
#endif
    if(!session.value||!WinHttpSetTimeouts(session.value,3000,3000,3000,3000)||
       !WinHttpSetOption(session.value,WINHTTP_OPTION_SECURE_PROTOCOLS,&protocols,sizeof(protocols)))deny();
    Handle connection{WinHttpConnect(session.value,L"127.0.0.1",port_,0)};
    if(!connection.value)deny();
    Handle request{WinHttpOpenRequest(connection.value,L"GET",wide.c_str(),nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,WINHTTP_FLAG_SECURE)};
    DWORD redirect=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    DWORD disable=WINHTTP_DISABLE_COOKIES|WINHTTP_DISABLE_AUTHENTICATION;
    if(!request.value||!WinHttpSetOption(request.value,WINHTTP_OPTION_REDIRECT_POLICY,&redirect,sizeof(redirect))||
       !WinHttpSetOption(request.value,WINHTTP_OPTION_DISABLE_FEATURE,&disable,sizeof(disable)))deny();
    auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(artifact?60:8);
    if(!WinHttpSendRequest(request.value,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0)||
       !WinHttpReceiveResponse(request.value,nullptr))deny();
    DWORD status=0,size=sizeof(status);
    if(!WinHttpQueryHeaders(request.value,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,nullptr,&status,&size,nullptr)||status!=200)deny();
    DWORD expected=0;size=sizeof(expected);
    bool has_length=WinHttpQueryHeaders(request.value,WINHTTP_QUERY_CONTENT_LENGTH|WINHTTP_QUERY_FLAG_NUMBER,nullptr,&expected,&size,nullptr)!=FALSE;
    if(has_length&&(expected==0||expected>limit||(artifact&&expected!=limit)))deny();
    std::vector<unsigned char> out;
    unsigned char buffer[65536];
    for(;;){
        DWORD got=0;auto bound=static_cast<DWORD>(std::min(sizeof(buffer),limit+1-out.size()));
        if(!WinHttpReadData(request.value,buffer,bound,&got))deny();
        if(!got)break;
        out.insert(out.end(),buffer,buffer+got);
        if(out.size()>limit||std::chrono::steady_clock::now()>deadline)deny();
    }
    if(out.empty()||(has_length&&out.size()!=expected)||(artifact&&out.size()!=limit))deny();
    return out;
}
}
