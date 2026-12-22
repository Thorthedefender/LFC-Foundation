#pragma once
// POSIX test-only adapter. The Windows product uses a separate platform store.
#include "update_stage.hpp"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <stdexcept>
#include <algorithm>
namespace lfc::update::test {
struct Fd{
    int fd=-1;explicit Fd(int value):fd(value){};Fd(const Fd&)=delete;Fd& operator=(const Fd&)=delete;
    ~Fd(){if(fd>=0)close(fd);}
};
[[noreturn]] inline void fail(){throw std::runtime_error("Private stage test storage denied");}
inline void private_dir(int fd){
    struct stat s{};if(fd<0||fstat(fd,&s)||!S_ISDIR(s.st_mode)||s.st_uid!=geteuid()||(s.st_mode&077))fail();
}
class Store final:public StageStore {
    Fd root_;
public:
    explicit Store(const char* path):root_(open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)){private_dir(root_.fd);}
    std::optional<std::vector<unsigned char>> existing(std::string_view directory,std::string_view name,std::size_t size)override{
        Fd dir(openat(root_.fd,std::string(directory).c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
        if(dir.fd<0&&errno==ENOENT)return std::nullopt;
        private_dir(dir.fd);
        Fd file(openat(dir.fd,std::string(name).c_str(),O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC));
        struct stat s{};if(file.fd<0||fstat(file.fd,&s)||!S_ISREG(s.st_mode)||s.st_nlink!=1||s.st_uid!=geteuid()||(s.st_mode&077)||s.st_size!=static_cast<off_t>(size))fail();
        std::vector<unsigned char> bytes(size);std::size_t total=0;
        while(total<size){auto n=read(file.fd,bytes.data()+total,std::min<std::size_t>(65536,size-total));if(n<=0)fail();total+=static_cast<std::size_t>(n);}
        unsigned char extra;if(read(file.fd,&extra,1)!=0)fail();return bytes;
    }
    void publish(std::string_view directory,std::string_view name,std::span<const unsigned char> bytes)override{
        auto folder=std::string(directory),file_name=std::string(name);
        if(mkdirat(root_.fd,folder.c_str(),0700))fail();
        Fd dir(openat(root_.fd,folder.c_str(),O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC));private_dir(dir.fd);
        Fd file(openat(dir.fd,".incoming.part",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600));if(file.fd<0)fail();
        std::size_t total=0;
        while(total<bytes.size()){
            auto n=write(file.fd,bytes.data()+total,std::min<std::size_t>(65536,bytes.size()-total));
            if(n<=0)fail();
            total+=static_cast<std::size_t>(n);
        }
        if(fsync(file.fd)||linkat(dir.fd,".incoming.part",dir.fd,file_name.c_str(),0)||unlinkat(dir.fd,".incoming.part",0)||fsync(dir.fd)||fsync(root_.fd))fail();
    }
};
}
