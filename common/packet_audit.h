// Optional WiVRn R2 packet-identity diagnostic. No wire-format changes.
#pragma once
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

namespace wivrn::packet_audit {
// Both target hosts are little-endian. The parser checks the magic and layout.
struct record { uint64_t time_ns, hash; uint32_t bytes, fd; };
struct header { char magic[8]; uint64_t count, capacity, overflow; };
static_assert(sizeof(record)==24 && sizeof(header)==32);
constexpr size_t capacity=16000000;
inline uint64_t now_ns() noexcept {
    timespec t{};
    if (clock_gettime(CLOCK_REALTIME,&t)) return 0;
    return uint64_t(t.tv_sec)*1000000000ull+t.tv_nsec;
}
inline uint64_t fingerprint(const iovec *v, size_t n, size_t bytes) noexcept {
    uint64_t h=14695981039346656037ull;
    size_t remaining=std::min<size_t>(48,bytes);
    for(size_t i=0;i<n && remaining;++i) {
        auto p=static_cast<const uint8_t*>(v[i].iov_base);
        size_t k=std::min(remaining,v[i].iov_len);
        for(size_t j=0;j<k;++j) { h^=p[j]; h*=1099511628211ull; }
        remaining-=k;
    }
    return h;
}
inline unsigned port_of(const sockaddr_storage &s) noexcept {
    if(s.ss_family==AF_INET) return ntohs(reinterpret_cast<const sockaddr_in*>(&s)->sin_port);
    if(s.ss_family==AF_INET6) return ntohs(reinterpret_cast<const sockaddr_in6*>(&s)->sin6_port);
    return 0;
}
struct writer {
    const char *dir=std::getenv("WIVRN_PACKET_AUDIT_DIR");
    unsigned port=9757;
    bool active=false, failed=false, matches=false;
    unsigned ticks=0;
    int cached_fd=-1;
    std::string gate;
    header *h=nullptr;
    writer() {
        if (auto s=std::getenv("WIVRN_PACKET_AUDIT_PORT")) port=std::strtoul(s,nullptr,10);
        if(dir && *dir) gate=std::string(dir)+"/enable";
    }
    ~writer() { if(h) munmap(h,sizeof(header)+capacity*sizeof(record)); }
    bool enabled(int fd) {
        if(gate.empty() || failed) return false;
        if(cached_fd!=fd || (ticks++ & 31u)==0) {
            active=access(gate.c_str(),F_OK)==0;
            if(cached_fd!=fd || active) {
                cached_fd=fd; sockaddr_storage s{}; socklen_t len=sizeof(s);
                matches=getsockname(fd,reinterpret_cast<sockaddr*>(&s),&len)==0 && port_of(s)==port;
                if(!matches) { len=sizeof(s); matches=getpeername(fd,reinterpret_cast<sockaddr*>(&s),&len)==0 && port_of(s)==port; }
            }
        }
        if(!active || !matches) return false;
        if(!h) {
            auto name=std::string(dir)+"/ledger-"+std::to_string(getpid())+"-"+std::to_string(syscall(SYS_gettid))+".bin";
            int f=open(name.c_str(),O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC,0600);
            constexpr size_t bytes=sizeof(header)+capacity*sizeof(record);
            if(f>=0) {
                if(!ftruncate(f,bytes)) {
                    auto p=mmap(nullptr,bytes,PROT_READ|PROT_WRITE,MAP_SHARED,f,0);
                    if(p!=MAP_FAILED) h=static_cast<header*>(p);
                }
                close(f);
            }
            if(!h) { failed=true; std::fprintf(stderr,"PACKET_AUDIT: cannot create ledger\n"); return false; }
            std::memcpy(h->magic,"WIVPKT1\0",8); h->capacity=capacity; h->count=0; h->overflow=0;
        }
        return true;
    }
    void put(int fd,const iovec *v,size_t n,uint32_t bytes,uint64_t ts) noexcept {
        if(h->count>=capacity) { h->overflow++; return; }
        auto *r=reinterpret_cast<record*>(h+1);
        r[h->count]={ts,fingerprint(v,n,bytes),bytes,static_cast<uint32_t>(fd)};
        // Publish complete records; files are read only after the process stops.
        __atomic_store_n(&h->count,h->count+1,__ATOMIC_RELEASE);
    }
};
inline writer &instance() { static thread_local writer w; return w; }
inline void single(int fd,const iovec *v,size_t n,uint32_t bytes) noexcept {
    try { auto &w=instance(); if(w.enabled(fd)) w.put(fd,v,n,bytes,now_ns()); }
    catch(...) { std::fprintf(stderr,"PACKET_AUDIT: exception\n"); }
}
inline void batch(int fd,const mmsghdr *m,size_t n) noexcept {
    try {
        auto &w=instance(); if(!w.enabled(fd)) return;
        auto ts=now_ns();
        for(size_t i=0;i<n;++i) w.put(fd,m[i].msg_hdr.msg_iov,m[i].msg_hdr.msg_iovlen,m[i].msg_len,ts);
    } catch(...) { std::fprintf(stderr,"PACKET_AUDIT: exception\n"); }
}
} // namespace wivrn::packet_audit
