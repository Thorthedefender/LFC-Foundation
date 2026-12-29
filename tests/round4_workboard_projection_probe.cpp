// Actual portable read presentation using an in-memory fixture transport.
#include "api/workboard_workspace.hpp"
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
using namespace lfc::api;
static std::string file(const char* path){
    std::ifstream in(path);if(!in)throw std::runtime_error("Missing fixture");
    std::ostringstream out;out<<in.rdbuf();return out.str();
}
struct Fixture final : Transport {
    std::string body;
    int reads=0;
    std::string get(std::string_view path,std::string_view) override {
        if(!path.ends_with("/logistics/dashboard"))throw std::runtime_error("Unexpected fixture read");
        ++reads;return body;
    }
    std::string post(std::string_view,std::string_view,std::string_view,std::string_view) override {
        throw std::runtime_error("No fixture writes");
    }
};
int main(int argc,char** argv){
    if(argc!=5)return 2;
    Fixture fixture;fixture.body=file(argv[2]);
    ConsoleClient client(fixture,file(argv[1]));
    Scope scope{argv[3],argv[4]};
    Context context{scope,"fixture","volunteer","Fixture event",{"staff.shift.read"},200};
    WorkboardWorkspace workspace(client,fixture,context);
    std::cout<<workspace.load("logistics:dashboard","fixture",[]{return 100;});
    return fixture.reads==1?0:1;
}
