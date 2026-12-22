#include "bench_routes.hpp"
#include <algorithm>
#include <array>
namespace lfc::bench {
namespace {
bool proof_ok(std::string_view s){return !s.empty()&&s.size()<=4096&&std::all_of(s.begin(),s.end(),[](unsigned char c){return c>=33&&c<=126;});}
bool command(std::string_view path,std::string_view prefix,std::string_view commands){
    if(!path.starts_with(prefix))return false;
    auto tail=path.substr(prefix.size());
    if(tail.empty()||tail.find(' ')!=std::string_view::npos)return false;
    while(!commands.empty()){
        auto end=commands.find(' ');
        if(commands.substr(0,end)==tail)return true;
        if(end==std::string_view::npos)break;
        commands.remove_prefix(end+1);
    }
    return false;
}
}
bool permitted(const Profile& p,std::string_view role,bool get,std::string_view path,std::string_view proof,std::string_view reg) noexcept{
    try{
        if(!p.ports.contains(role)||path.size()>512||!proof_ok(proof)||(!reg.empty()&&!proof_ok(reg)))return false;
        const auto scope="/v1/orgs/"+p.org+"/events/"+p.event;
        if(p.audience=="owner-windows"){
            return role=="owner"&&!get&&reg.empty()&&command(path,"/owner/v1/windows/orgs/"+p.org+"/events/"+p.event+"/devices/"+p.device+"/",
                "enroll session-open session-status step-up session-close revoke targets-list target-status server-preview server-approve server-execute server-diagnostics server-config-preview app-status app-preview app-approve app-execute db-status db-preview db-approve db-execute summary-status update-status");
        }
        if(p.audience!="staff-windows")return false;
        if(role=="logistics"){
            if(!reg.empty())return false;
            const auto prefix="/staff"+scope+"/logistics/";
            return get?path==prefix+"dashboard":command(path,prefix,"item-create equipment-checkout equipment-return task-create task-advance announcement-publish announcement-retract");
        }
        if(get)return false;
        if(role=="console")return command(path,"/staff"+scope+"/console/",
            "directory shifts shift-create shift-assign shift-apply shift-review room-create panel-apply panel-review panel-schedule panel-publish panel-cancel vendor-pool vendor-apply vendor-review vendor-publish vendor-cancel invite-request invite-approve invite-issue session-info event-publish offboard program-admin vendor-admin incident-report incident-read incident-queue incident-transition desk finance vendor-verify");
        if(role=="offline")return !reg.empty()&&command(path,"/staff"+scope+"/offline-console/"+p.device+"/","enroll lease sync revoke");
        return false;
    }catch(...){return false;}
}
}
