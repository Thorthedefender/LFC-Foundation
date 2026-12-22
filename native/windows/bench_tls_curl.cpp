#include "bench_tls_internal.hpp"
#include <curl/curl.h>
#include <algorithm>
#include <memory>
#include <stdexcept>
namespace lfc::bench::detail {
namespace {
[[noreturn]] void deny(){throw std::runtime_error("Private test TLS request denied or unavailable");}
struct Global{Global(){if(curl_global_init(CURL_GLOBAL_DEFAULT)!=CURLE_OK)deny();}~Global(){curl_global_cleanup();}};
std::size_t append(char* ptr,std::size_t size,std::size_t count,void* userdata){
    auto& out=*static_cast<std::string*>(userdata);
    if(size&&count>262144/size)return 0;
    auto n=size*count;if(n>262144-out.size())return 0;
    try{out.append(ptr,n);return n;}catch(...){return 0;}
}
std::string pem(std::span<const unsigned char> der){
    if(der.empty()||der.size()>4096)deny();
    static constexpr char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string encoded;
    for(std::size_t i=0;i<der.size();i+=3){
        const unsigned a=der[i],b=i+1<der.size()?der[i+1]:0,c=i+2<der.size()?der[i+2]:0;
        encoded+=alphabet[a>>2];encoded+=alphabet[((a&3)<<4)|(b>>4)];
        encoded+=i+1<der.size()?alphabet[((b&15)<<2)|(c>>6)]:'=';
        encoded+=i+2<der.size()?alphabet[c&63]:'=';
    }
    std::string out="-----BEGIN CERTIFICATE-----\n";
    for(std::size_t i=0;i<encoded.size();i+=64)out+=encoded.substr(i,64)+"\n";
    return out+"-----END CERTIFICATE-----\n";
}
bool valid_proof(std::string_view s){return !s.empty()&&s.size()<=4096&&std::all_of(s.begin(),s.end(),[](unsigned char c){return c>=33&&c<=126;});}
struct Headers{
    curl_slist* p=nullptr;
    ~Headers(){curl_slist_free_all(p);}
    void add(const std::string& h){auto* n=curl_slist_append(p,h.c_str());if(!n)deny();p=n;}
};
}
std::string pinned_request(std::string_view origin,std::span<const unsigned char> der,std::string_view pin,
                           bool get,std::string_view path,std::string_view body,std::string_view proof,std::string_view reg){
    if(!origin.starts_with("https://")||origin.find_first_of("/?#",8)!=std::string_view::npos||
       path.empty()||path.size()>512||path.front()!='/'||path.starts_with("//")||path.find_first_of("\r\n?#\\")!=std::string_view::npos||
       pin.size()!=52||!pin.starts_with("sha256//")||!valid_proof(proof)||(!reg.empty()&&!valid_proof(reg))||
       (get?!body.empty():body.empty()||body.size()>32768))deny();
    static Global global;
    std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> handle(curl_easy_init(),curl_easy_cleanup);
    if(!handle)deny();
    auto set=[&](CURLoption option,auto value){if(curl_easy_setopt(handle.get(),option,value)!=CURLE_OK)deny();};
    const std::string url=std::string(origin)+std::string(path),key(pin);
    std::string ca=pem(der),result;
    curl_blob blob{ca.data(),ca.size(),CURL_BLOB_COPY};
    Headers headers;
    headers.add("Accept: application/json");headers.add("Connection: close");
    headers.add("Authorization: Bearer "+std::string(proof));
    if(!reg.empty())headers.add("X-LFC-Reg-Proof: "+std::string(reg));
    if(!get)headers.add("Content-Type: application/json");
    headers.add("Expect:"); // The scoped fixture rejects Expect/upgrade.
    set(CURLOPT_URL,url.c_str());set(CURLOPT_HTTPHEADER,headers.p);
    set(CURLOPT_HTTP_VERSION,CURL_HTTP_VERSION_1_1);
    set(CURLOPT_CAINFO_BLOB,&blob);set(CURLOPT_CAINFO,static_cast<char*>(nullptr));
#ifndef _WIN32
    set(CURLOPT_CAPATH,static_cast<char*>(nullptr));
#endif
    set(CURLOPT_PINNEDPUBLICKEY,key.c_str());set(CURLOPT_SSL_VERIFYPEER,1L);set(CURLOPT_SSL_VERIFYHOST,2L);
    set(CURLOPT_SSLVERSION,static_cast<long>(CURL_SSLVERSION_TLSv1_3|CURL_SSLVERSION_MAX_TLSv1_3));
    set(CURLOPT_SSL_OPTIONS,static_cast<long>(CURLSSLOPT_NO_PARTIALCHAIN));
    set(CURLOPT_PROTOCOLS_STR,"https");set(CURLOPT_FOLLOWLOCATION,0L);set(CURLOPT_PROXY,"");set(CURLOPT_NOPROXY,"*");
    // The pinned Windows build excludes netrc at compile time; other builds explicitly disable it.
#ifndef _WIN32
    set(CURLOPT_NETRC,static_cast<long>(CURL_NETRC_IGNORED));
#endif
    set(CURLOPT_SSL_SESSIONID_CACHE,0L);set(CURLOPT_FRESH_CONNECT,1L);set(CURLOPT_FORBID_REUSE,1L);
    set(CURLOPT_CONNECTTIMEOUT_MS,3000L);set(CURLOPT_TIMEOUT_MS,8000L);set(CURLOPT_NOSIGNAL,1L);
    set(CURLOPT_WRITEFUNCTION,append);set(CURLOPT_WRITEDATA,&result);
    if(get)set(CURLOPT_HTTPGET,1L);
    else{set(CURLOPT_POST,1L);set(CURLOPT_POSTFIELDS,body.data());set(CURLOPT_POSTFIELDSIZE_LARGE,static_cast<curl_off_t>(body.size()));}
    if(curl_easy_perform(handle.get())!=CURLE_OK)deny();
    long status=0;char* type=nullptr;
    if(curl_easy_getinfo(handle.get(),CURLINFO_RESPONSE_CODE,&status)!=CURLE_OK||
       curl_easy_getinfo(handle.get(),CURLINFO_CONTENT_TYPE,&type)!=CURLE_OK||status!=200||
       !type||std::string_view(type)!="application/json"||result.empty())deny();
    return result;
}
std::vector<unsigned char> pinned_public_get(std::string_view origin,std::span<const unsigned char> der,
    std::string_view pin,std::string_view path,std::string_view content_type,std::size_t limit,bool artifact){
    if(!origin.starts_with("https://")||origin.find_first_of("/?#",8)!=std::string_view::npos||
       !path.starts_with("/development-test/")||path.size()>160||path.find_first_of("\r\n?#\\")!=std::string_view::npos||
       path.size()<=18||!std::all_of(path.begin()+18,path.end(),[](char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='_'||c=='-';})||pin.size()!=52||!pin.starts_with("sha256//")||
       limit<1||limit>(artifact?67108864:4096)||(content_type!="application/json"&&content_type!="application/octet-stream"))deny();
    struct Body{std::vector<unsigned char> bytes;std::size_t limit;};
    Body body{{},limit};
    auto append_public=[](char* ptr,std::size_t size,std::size_t count,void* data)->std::size_t{
        auto& out=*static_cast<Body*>(data);if(size&&count>out.limit/size)return 0;
        auto n=size*count;if(n>out.limit-out.bytes.size())return 0;
        try{out.bytes.insert(out.bytes.end(),ptr,ptr+n);return n;}catch(...){return 0;}
    };
    static Global global;
    std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> handle(curl_easy_init(),curl_easy_cleanup);if(!handle)deny();
    auto set=[&](CURLoption option,auto value){if(curl_easy_setopt(handle.get(),option,value)!=CURLE_OK)deny();};
    const std::string url=std::string(origin)+std::string(path),key(pin);
    std::string ca=pem(der);curl_blob blob{ca.data(),ca.size(),CURL_BLOB_COPY};Headers headers;
    headers.add("Accept: "+std::string(content_type));headers.add("Connection: close");headers.add("Expect:");
    set(CURLOPT_URL,url.c_str());set(CURLOPT_HTTPHEADER,headers.p);set(CURLOPT_HTTPGET,1L);set(CURLOPT_HTTP_VERSION,CURL_HTTP_VERSION_1_1);
    set(CURLOPT_CAINFO_BLOB,&blob);set(CURLOPT_CAINFO,static_cast<char*>(nullptr));
#ifndef _WIN32
    set(CURLOPT_CAPATH,static_cast<char*>(nullptr));set(CURLOPT_NETRC,static_cast<long>(CURL_NETRC_IGNORED));
#endif
    set(CURLOPT_PINNEDPUBLICKEY,key.c_str());set(CURLOPT_SSL_VERIFYPEER,1L);set(CURLOPT_SSL_VERIFYHOST,2L);
    set(CURLOPT_SSLVERSION,static_cast<long>(CURL_SSLVERSION_TLSv1_3|CURL_SSLVERSION_MAX_TLSv1_3));
    set(CURLOPT_SSL_OPTIONS,static_cast<long>(CURLSSLOPT_NO_PARTIALCHAIN));set(CURLOPT_PROTOCOLS_STR,"https");
    set(CURLOPT_FOLLOWLOCATION,0L);set(CURLOPT_PROXY,"");set(CURLOPT_NOPROXY,"*");set(CURLOPT_SSL_SESSIONID_CACHE,0L);
    set(CURLOPT_FRESH_CONNECT,1L);set(CURLOPT_FORBID_REUSE,1L);set(CURLOPT_CONNECTTIMEOUT_MS,3000L);
    set(CURLOPT_TIMEOUT_MS,artifact?60000L:8000L);set(CURLOPT_NOSIGNAL,1L);set(CURLOPT_WRITEFUNCTION,+append_public);set(CURLOPT_WRITEDATA,&body);
    if(curl_easy_perform(handle.get())!=CURLE_OK)deny();
    long status=0;char* type=nullptr;
    if(curl_easy_getinfo(handle.get(),CURLINFO_RESPONSE_CODE,&status)!=CURLE_OK||status!=200||
       curl_easy_getinfo(handle.get(),CURLINFO_CONTENT_TYPE,&type)!=CURLE_OK||!type||std::string_view(type)!=content_type||
       body.bytes.empty()||(artifact&&body.bytes.size()!=limit))deny();
    return body.bytes;
}

}
