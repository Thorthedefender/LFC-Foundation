#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shlobj.h>
#include <sddl.h>
#include <aclapi.h>
#include "update_win_store.hpp"
#include <regex>
#include <algorithm>
#include <stdexcept>
#include <vector>

namespace lfc::update {
namespace {
[[noreturn]] void deny(){throw std::runtime_error("Private Windows test staging unavailable");}
struct Handle{
    HANDLE h=INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE value=INVALID_HANDLE_VALUE):h(value){}
    Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
    Handle(Handle&& other)noexcept:h(other.h){other.h=INVALID_HANDLE_VALUE;}
    ~Handle(){if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);}
    void close(){if(h!=INVALID_HANDLE_VALUE){CloseHandle(h);h=INVALID_HANDLE_VALUE;}}
};
struct Local{HLOCAL p=nullptr;~Local(){if(p)LocalFree(p);}};
struct TaskMem {PWSTR p=nullptr;~TaskMem(){if(p)CoTaskMemFree(p);}};
std::wstring widen(std::string_view s){return {s.begin(),s.end()};}
std::vector<unsigned char> user_sid(){
    HANDLE raw=nullptr;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&raw))deny();Handle token(raw);
    DWORD size=0;if(GetTokenInformation(token.h,TokenUser,nullptr,0,&size)||GetLastError()!=ERROR_INSUFFICIENT_BUFFER||size<sizeof(TOKEN_USER)||size>65536)deny();
    std::vector<unsigned char> bytes(size);if(!GetTokenInformation(token.h,TokenUser,bytes.data(),size,&size))deny();
    auto sid=reinterpret_cast<TOKEN_USER*>(bytes.data())->User.Sid;
    if(!IsValidSid(sid))deny();
    std::vector<unsigned char> out(GetLengthSid(sid));if(!CopySid(static_cast<DWORD>(out.size()),out.data(),sid))deny();return out;
}
struct Security {
    std::vector<unsigned char> sid=user_sid();
    Local descriptor;
    SECURITY_ATTRIBUTES attrs{};
    Security(){
        LPWSTR text=nullptr;if(!ConvertSidToStringSidW(sid.data(),&text))deny();Local sid_text{reinterpret_cast<HLOCAL>(text)};
        auto s=L"O:"+std::wstring(text)+L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;"+text+L")";
        PSECURITY_DESCRIPTOR raw=nullptr;if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(s.c_str(),SDDL_REVISION_1,&raw,nullptr))deny();
        descriptor.p=raw;attrs={sizeof(attrs),raw,FALSE};
    }
    void verify(HANDLE handle)const{
        PSID owner=nullptr;PACL acl=nullptr;PSECURITY_DESCRIPTOR descriptor_raw=nullptr;
        auto status=GetSecurityInfo(handle,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&acl,nullptr,&descriptor_raw);
        Local result{descriptor_raw};
        if(status!=ERROR_SUCCESS||!owner||!EqualSid(owner,const_cast<unsigned char*>(sid.data()))||!acl||!IsValidAcl(acl))deny();
        SECURITY_DESCRIPTOR_CONTROL control=0;DWORD revision=0;if(!GetSecurityDescriptorControl(descriptor_raw,&control,&revision)||!(control&SE_DACL_PROTECTED))deny();
        BYTE system_sid[SECURITY_MAX_SID_SIZE];DWORD system_size=sizeof(system_sid);
        if(!CreateWellKnownSid(WinLocalSystemSid,nullptr,system_sid,&system_size)||acl->AceCount!=2)deny();
        bool user=false,system=false;
        for(WORD index=0;index<acl->AceCount;++index){
            void* ace_raw=nullptr;if(!GetAce(acl,index,&ace_raw))deny();auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(ace_raw);
            if(ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE||ace->Mask!=FILE_ALL_ACCESS||
                (ace->Header.AceFlags&(INHERITED_ACE|INHERIT_ONLY_ACE)))deny();
            if(EqualSid(&ace->SidStart,const_cast<unsigned char*>(sid.data())))user=true;
            else if(EqualSid(&ace->SidStart,system_sid))system=true;else deny();
        }
        if(!user||!system)deny();
    }
};
Handle open_directory(const std::wstring& path,const Security* security){
    Handle h(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES|READ_CONTROL,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(h.h==INVALID_HANDLE_VALUE)deny();
    FILE_ATTRIBUTE_TAG_INFO attrs{};if(!GetFileInformationByHandleEx(h.h,FileAttributeTagInfo,&attrs,sizeof(attrs))||
        !(attrs.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(attrs.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))deny();
    if(security)security->verify(h.h);
    return h;
}
void check_regular(HANDLE h,const Security& security,std::size_t size){
    BY_HANDLE_FILE_INFORMATION info{};
    if(!GetFileInformationByHandle(h,&info)||(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DEVICE))||
       info.nNumberOfLinks!=1||info.nFileSizeHigh||info.nFileSizeLow!=size)deny();
    security.verify(h);
}
bool missing(DWORD error){return error==ERROR_FILE_NOT_FOUND||error==ERROR_PATH_NOT_FOUND;}
void validate(std::string_view lane,std::string_view directory,std::string_view name,std::size_t size){
    static const std::regex grammar(R"(r-[1-9][0-9]{0,9}-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}-(staff-windows|owner-windows))");
    if(!std::regex_match(directory.begin(),directory.end(),grammar)||!directory.ends_with("-"+std::string(lane))||
       !valid_windows_artifact_name(name)||name.starts_with("lfc-owner-")!=(lane=="owner-windows")||size<1||size>67108864)deny();
}
class WinStore final:public StageStore{
    Security security_;
    std::string lane_;
    std::wstring root_;
    std::vector<Handle> held_;
public:
    explicit WinStore(std::string_view lane):lane_(lane){
        if(lane!="staff-windows"&&lane!="owner-windows")deny();
        TaskMem base;if(FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData,KF_FLAG_DEFAULT,nullptr,&base.p))||!base.p)deny();
        auto root=std::wstring(base.p);
        if(root.size()<4||root[1]!=L':'||root[2]!=L'\\'||GetDriveTypeW(root.substr(0,3).c_str())!=DRIVE_FIXED)deny();
        held_.push_back(open_directory(root,nullptr));
        // Use a dedicated name rather than assuming ACLs on an existing LFC folder.
        for(const auto& child:{std::wstring(L"LFC-Native-Test-Staging-v1"),widen(lane)}){
            root+=L"\\"+child;
            if(!CreateDirectoryW(root.c_str(),&security_.attrs)&&GetLastError()!=ERROR_ALREADY_EXISTS)deny();
            held_.push_back(open_directory(root,&security_));
        }
        root_=std::move(root);
    }
    std::optional<std::vector<unsigned char>> existing(std::string_view directory,std::string_view name,std::size_t size)override{
        validate(lane_,directory,name,size);auto path=root_+L"\\"+widen(directory);
        auto attrs=GetFileAttributesW(path.c_str());
        if(attrs==INVALID_FILE_ATTRIBUTES){if(missing(GetLastError()))return std::nullopt;deny();}
        auto folder=open_directory(path,&security_);
        auto file=path+L"\\"+widen(name);
        Handle h(CreateFileW(file.c_str(),GENERIC_READ|READ_CONTROL,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        if(h.h==INVALID_HANDLE_VALUE)deny(); // An incomplete stage is not overwritten.
        check_regular(h.h,security_,size);
        std::vector<unsigned char> bytes(size);std::size_t total=0;
        while(total<size){
            DWORD n=0;auto chunk=static_cast<DWORD>(std::min<std::size_t>(size-total,65536));
            if(!ReadFile(h.h,bytes.data()+total,chunk,&n,nullptr)||!n)deny();
            total+=n;
        }
        check_regular(h.h,security_,size);return bytes;
    }
    void publish(std::string_view directory,std::string_view name,std::span<const unsigned char> bytes)override{
        validate(lane_,directory,name,bytes.size());
        ULARGE_INTEGER free{};if(!GetDiskFreeSpaceExW(root_.c_str(),&free,nullptr,nullptr)||free.QuadPart<2ULL*bytes.size()+1048576)deny();
        auto path=root_+L"\\"+widen(directory);
        if(!CreateDirectoryW(path.c_str(),&security_.attrs))deny();
        auto folder=open_directory(path,&security_);
        auto temp=path+L"\\.incoming.part",final=path+L"\\"+widen(name);
        Handle h(CreateFileW(temp.c_str(),GENERIC_WRITE|GENERIC_READ|READ_CONTROL,0,&security_.attrs,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
        if(h.h==INVALID_HANDLE_VALUE)deny();
        try{
            std::size_t total=0;while(total<bytes.size()){
                DWORD n=0;auto chunk=static_cast<DWORD>(std::min<std::size_t>(bytes.size()-total,65536));
                if(!WriteFile(h.h,bytes.data()+total,chunk,&n,nullptr)||!n)deny();
                total+=n;
            }
            if(!FlushFileBuffers(h.h))deny();
            check_regular(h.h,security_,bytes.size());h.close();
            if(!MoveFileExW(temp.c_str(),final.c_str(),MOVEFILE_WRITE_THROUGH))deny();
        }catch(...){
            h.close();DeleteFileW(temp.c_str()); // only our freshly created staging data
            throw; // preserve incomplete directory; no replacement on retry
        }
    }
};
}
std::unique_ptr<StageStore> native_test_stage_store(std::string_view lane){return std::make_unique<WinStore>(lane);}
}
