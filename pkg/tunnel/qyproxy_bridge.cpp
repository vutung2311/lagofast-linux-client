#include "qyproxy_bridge.h"

#include <iostream>
#include <cstdio>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include <mutex>
#include <atomic>
#include <cstring>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <net/if.h>
#include <libgen.h>

struct ndk_string {
    void* p[3];
};

typedef void (*str_init_t)(ndk_string*, const char*, size_t);
typedef void (*str_free_t)(ndk_string*);
typedef void (*ctor_t)(void*);
typedef void (*initial_t)(void*, ndk_string*);
typedef bool (*start_t)(void*, void*, ndk_string*, ndk_string*);
typedef void (*set_config_processing_t)(void*, ndk_string*, ndk_string*);
typedef void (*stop_t)(void*, ndk_string*);

static std::recursive_mutex g_mutex;
static bool g_initialized = false;
static int g_running = 0;
static int g_tun_fd = -1;
static std::string g_last_error;

static void* g_h_log = NULL;
static void* g_h_proxy = NULL;
static void* g_h_qy = NULL;

static str_init_t g_str_init = NULL;
static str_free_t g_str_free = NULL;
static ctor_t g_ctor = NULL;
static initial_t g_fn_initial = NULL;
static start_t g_fn_start = NULL;
static set_config_processing_t g_fn_set_config_processing = NULL;
static stop_t g_fn_stop = NULL;

static void* g_client = NULL;
static void* g_vtable[64];

static void make_ndk_str(ndk_string* out, const char* s) {
    memset(out, 0, sizeof(*out));
    if (g_str_init && s) {
        g_str_init(out, s, strlen(s));
    }
}

static void free_ndk_str(ndk_string* s) {
    if (g_str_free && s) {
        g_str_free(s);
    }
}

static const char* ndk_c_str(ndk_string* s) {
    if (!s) return "";
    unsigned char* b = (unsigned char*)s;
    if ((b[0] & 1) == 0) {
        return (const char*)(b + 1);
    } else {
        return (const char*)(s->p[2]);
    }
}

static bool my_tun_true(void* self, void* a1, void* a2, void* a3, void* a4, void* a5) {
    return true;
}

static int my_tun_establish(void* self) {
    std::cout << "[QYPROXY] Native tun_builder_establish returning TUN fd: " << g_tun_fd << std::endl;
    return g_tun_fd;
}

// Event the engine passes to QyProxyClient::event_callback (vtable slot 29),
// laid out from the copy it builds on its stack before the call at
// libqyproxy-lib+0x3d8db.
struct qy_event {
    int32_t code;     // +0x00
    int32_t sub;      // +0x04
    ndk_string s1;    // +0x08
    int32_t value;    // +0x20
    int32_t pad24;
    ndk_string s2;    // +0x28
    uint64_t unk40;   // +0x40, not set by the copy above
    ndk_string s3;    // +0x48
};
static_assert(offsetof(qy_event, s1) == 0x08, "qy_event.s1");
static_assert(offsetof(qy_event, value) == 0x20, "qy_event.value");
static_assert(offsetof(qy_event, s2) == 0x28, "qy_event.s2");
static_assert(offsetof(qy_event, s3) == 0x48, "qy_event.s3");

static std::atomic<qyproxy_event_cb_t> g_event_cb{nullptr};
typedef void (*mark_relay_tcp_fd_t)(int);
static std::atomic<mark_relay_tcp_fd_t> g_fn_mark_relay_tcp_fd{nullptr};

void qyproxy_set_event_callback(qyproxy_event_cb_t cb) {
    g_event_cb.store(cb, std::memory_order_release);
}

static void my_event_cb(void* self, qy_event* ev) {
    if (!ev) return;
    const char* s1 = ndk_c_str(&ev->s1);
    const char* s2 = ndk_c_str(&ev->s2);
    const char* s3 = ndk_c_str(&ev->s3);
    char buf[1024];
    int n = snprintf(buf, sizeof(buf), "[QYPROXY] event code=%d sub=%d value=%d s1=%.200s s2=%.200s s3=%.200s\n",
                     ev->code, ev->sub, ev->value, s1, s2, s3);
    if (n > 0) {
        size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1;
        buf[len - 1] = '\n';
        ssize_t ignored = write(STDOUT_FILENO, buf, len);
        (void)ignored;
    }
    qyproxy_event_cb_t cb = g_event_cb.load(std::memory_order_acquire);
    if (cb) {
        cb(ev->code, ev->sub, ev->value, s1, s2, s3);
    }
}

static std::mutex g_bind_mu;
static std::string g_bind_interface = "wlan0";
static std::atomic<int> g_bypass_mark{0};

static constexpr int kLowLatencyDSCP = 0xb8;
static constexpr int kLowLatencyPriority = 6;
static constexpr int kLowLatencyNotSentLowat = 8192;
static constexpr int kLowLatencyUserTimeoutMs = 8000;
static constexpr int kRelayUDPRecvBuf = 2 * 1024 * 1024;
static constexpr int kRelayUDPSendBuf = 1 * 1024 * 1024;

void qyproxy_set_bind_interface(const char* iface) {
    std::lock_guard<std::mutex> lock(g_bind_mu);
    if (iface && iface[0]) {
        g_bind_interface = iface;
    }
}

void qyproxy_set_bypass_mark(int mark) {
    g_bypass_mark.store(mark, std::memory_order_relaxed);
}

void qyproxy_protect_fd(int fd, int is_ipv6) {
    if (fd < 0) {
        return;
    }
    std::string bind_iface;
    {
        std::lock_guard<std::mutex> lock(g_bind_mu);
        bind_iface = g_bind_interface;
    }
    if (!bind_iface.empty()) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        strncpy(ifr.ifr_name, bind_iface.c_str(), IFNAMSIZ - 1);
        if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, (void*)&ifr, sizeof(ifr)) < 0) {
            // Best-effort: /32 bypass routes still prevent routing loops.
        }
    }
#ifdef SO_MARK
    int mark = g_bypass_mark.load(std::memory_order_relaxed);
    if (mark != 0) {
        setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
    }
#endif
    // Prevent libproxy from running dctcp over public internet hops (which
    // collapses cwnd without end-to-end ECN). TCP_NODELAY doubles as a cheap
    // stream-socket check: on UDP sockets it returns ENOPROTOOPT and we skip.
    int one = 1;
    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) == 0) {
        setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &one, sizeof(one));
        setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, "bbr", 4);
        if (auto fn = g_fn_mark_relay_tcp_fd.load(std::memory_order_acquire)) {
            fn(fd);
        }
#ifdef TCP_NOTSENT_LOWAT
        int lowat = kLowLatencyNotSentLowat;
        setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, sizeof(lowat));
#endif
#ifdef TCP_THIN_LINEAR_TIMEOUTS
        setsockopt(fd, IPPROTO_TCP, TCP_THIN_LINEAR_TIMEOUTS, &one, sizeof(one));
#endif
#ifdef TCP_THIN_DUPACK
        setsockopt(fd, IPPROTO_TCP, TCP_THIN_DUPACK, &one, sizeof(one));
#endif
#ifdef TCP_USER_TIMEOUT
        int user_timeout = kLowLatencyUserTimeoutMs;
        setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &user_timeout, sizeof(user_timeout));
#endif
    } else {
        // UDP/KCP relay socket: raise kernel buffers to absorb multipath and
        // KCP dup bursts without shrinking larger system defaults or touching
        // TCP buffers (keeping TCP_NOTSENT_LOWAT effective).
        int cur = 0;
        socklen_t len = sizeof(cur);
        if (getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &cur, &len) == 0 && cur < kRelayUDPRecvBuf) {
            int rcvbuf = kRelayUDPRecvBuf;
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
        }
        len = sizeof(cur);
        if (getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &cur, &len) == 0 && cur < kRelayUDPSendBuf) {
            int sndbuf = kRelayUDPSendBuf;
            setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
        }
    }
#ifdef IPV6_TCLASS
    if (is_ipv6) {
        int tclass = kLowLatencyDSCP;
        setsockopt(fd, IPPROTO_IPV6, IPV6_TCLASS, &tclass, sizeof(tclass));
    } else
#endif
    {
#ifdef IP_TOS
        int tos = kLowLatencyDSCP;
        setsockopt(fd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
#endif
    }
#ifdef SO_PRIORITY
    // Apply after IP_TOS/IPV6_TCLASS because Linux resets sk_priority via rt_tos2priority on TOS changes.
    // Deliberately omit SO_BUSY_POLL to avoid the ath12k Wi-Fi 7 DP_EXT_IRQ RX-stall bug.
    int prio = kLowLatencyPriority;
    setsockopt(fd, SOL_SOCKET, SO_PRIORITY, &prio, sizeof(prio));
#endif
}

static bool my_socket_protect(void* self, int fd, bool is_ipv6) {
    qyproxy_protect_fd(fd, is_ipv6 ? 1 : 0);
    return true;
}

static bool my_log_hook(void* self, ndk_string* log_msg) {
    const char* msg = ndk_c_str(log_msg);
    if (msg && msg[0]) {
        char buf[1024];
        int n = snprintf(buf, sizeof(buf), "[QY_LOG] %s\n", msg);
        if (n > 0) {
            size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1;
            buf[len - 1] = '\n';
            ssize_t ignored = write(STDOUT_FILENO, buf, len);
            (void)ignored;
        }
    }
    return true;
}

static long dummy_virtual_fn(void* self, void* a1, void* a2, void* a3) {
    return 1;
}

static bool file_exists(const std::string& path) {
    struct stat st;
    return stat(path.c_str(), &st) == 0;
}

int qyproxy_init(const char* lib_dir) {
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    if (g_initialized) {
        return 0;
    }

    std::vector<std::string> search_dirs;
    if (lib_dir && strlen(lib_dir) > 0) {
        search_dirs.push_back(lib_dir);
    }
    const char* env_dir = getenv("LAGOFAST_LIB_DIR");
    if (env_dir && strlen(env_dir) > 0) {
        search_dirs.push_back(env_dir);
    }

    // Dedicated LagoFast library directories take top priority
    search_dirs.push_back("/usr/lib/lagofast");
    search_dirs.push_back("/usr/local/lib/lagofast");

    // Check executable directory if available
    char exe_buf[1024] = {0};
    ssize_t exe_len = readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1);
    if (exe_len > 0) {
        char* exe_dir = dirname(exe_buf);
        if (exe_dir) {
            search_dirs.push_back(std::string(exe_dir) + "/lagofast");
            search_dirs.push_back(std::string(exe_dir) + "/../lib/lagofast");
            search_dirs.push_back(std::string(exe_dir) + "/../bin");
            search_dirs.push_back(std::string(exe_dir) + "/../extracted_libs");
            search_dirs.push_back(std::string(exe_dir) + "/../compat_test");
        }
    }

    search_dirs.push_back("./bin");
    search_dirs.push_back("bin");
    search_dirs.push_back("/tmp/patch_test");
    search_dirs.push_back("./compat_test");
    search_dirs.push_back("./extracted_libs");

    std::string found_log, found_proxy, found_qy;

    // Both libproxy.so and libqyproxy-lib.so must come from the same directory
    for (const auto& dir : search_dirs) {
        std::string p_proxy = dir + "/libproxy.so";
        std::string p_qy = dir + "/libqyproxy-lib.so";

        if (file_exists(p_proxy) && file_exists(p_qy)) {
            found_proxy = p_proxy;
            found_qy = p_qy;
            break;
        }
    }

    for (const auto& dir : search_dirs) {
        std::string p_log = dir + "/liblog.so";
        if (file_exists(p_log)) {
            found_log = p_log;
            break;
        }
    }

    if (found_log.empty()) {
        g_last_error = "liblog.so not found in candidate paths";
        return -1;
    }
    if (found_proxy.empty()) {
        g_last_error = "libproxy.so not found in candidate paths";
        return -2;
    }
    if (found_qy.empty()) {
        g_last_error = "libqyproxy-lib.so not found in candidate paths";
        return -3;
    }

    g_h_log = dlopen(found_log.c_str(), RTLD_NOW | RTLD_GLOBAL);
    if (!g_h_log) {
        g_last_error = std::string("dlopen liblog failed: ") + dlerror();
        return -4;
    }
    g_fn_mark_relay_tcp_fd.store((mark_relay_tcp_fd_t)dlsym(g_h_log, "lagofast_mark_relay_tcp_fd"), std::memory_order_release);

    // libproxy.so statically bundles the NDK's libc++/libc++abi (__cxa_throw,
    // __gxx_personality_v0, operator new...). This binary links libstdc++, whose
    // same-named symbols come first in the global scope, so without DEEPBIND the
    // engine's exceptions are thrown and unwound by the wrong C++ runtime and any
    // throw inside libproxy (e.g. asio socket::cancel() during UDP session aging)
    // segfaults. DEEPBIND makes both libraries bind to libproxy's own runtime.
    const int engine_flags = RTLD_NOW | RTLD_GLOBAL | RTLD_DEEPBIND;

    g_h_proxy = dlopen(found_proxy.c_str(), engine_flags);
    if (!g_h_proxy) {
        g_last_error = std::string("dlopen libproxy failed: ") + dlerror();
        return -5;
    }

    g_h_qy = dlopen(found_qy.c_str(), engine_flags);
    if (!g_h_qy) {
        g_last_error = std::string("dlopen libqyproxy-lib failed: ") + dlerror();
        return -6;
    }

    g_str_init = (str_init_t)dlsym(g_h_proxy, "_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEPKcm");
    g_str_free = (str_free_t)dlsym(g_h_proxy, "_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev");

    if (!g_str_init || !g_str_free) {
        g_last_error = "Failed to resolve ndk_string functions in libproxy.so";
        return -7;
    }

    Dl_info info;
    void* sym_new = dlsym(g_h_qy, "Java_net_qyproxy_vpn_QyproxyCliJNI_new_1QyProxyClient");
    if (!sym_new || !dladdr(sym_new, &info)) {
        g_last_error = "Failed to locate libqyproxy-lib base address";
        return -8;
    }

    char* qy_base = (char*)info.dli_fbase;
    g_ctor = (ctor_t)(qy_base + 0x3dab0);
    g_fn_initial = (initial_t)(qy_base + 0x42070);
    g_fn_start = (start_t)(qy_base + 0x45370);
    g_fn_set_config_processing = (set_config_processing_t)(qy_base + 0x49230);

    g_initialized = true;
    return 0;
}

static bool create_client() {
    if (g_client) {
        free(g_client);
        g_client = NULL;
    }

    g_client = calloc(1, 168);
    if (!g_client) {
        g_last_error = "Failed to allocate memory for QyProxyClient";
        return false;
    }

    g_ctor(g_client);

    void** orig_vtable = *(void***)g_client;
    memcpy(g_vtable, orig_vtable, 64 * sizeof(void*));

    // Under DEEPBIND the engine's vtables point at libproxy's own copy, not libstdc++'s.
    void* pure_virt = dlsym(g_h_proxy, "__cxa_pure_virtual");
    for (int i = 0; i < 64; i++) {
        if (g_vtable[i] == pure_virt) {
            g_vtable[i] = (void*)&dummy_virtual_fn;
        }
    }

    for (int i = 0; i <= 18; i++) {
        g_vtable[i] = (void*)&my_tun_true;
    }
    g_vtable[19] = (void*)&my_tun_establish;
    // Slot map from the SWIG JNI wrappers in libqyproxy-lib (call *0xd8..*0xf8):
    // 27 get_client_type, 28 socket_protect, 29 event_callback, 30 tun_config,
    // 31 log_hook. Slots 27 and 30 keep dummy_virtual_fn; only the JNI wrappers
    // call them.
    g_fn_stop = (stop_t)orig_vtable[26];
    g_vtable[28] = (void*)&my_socket_protect;
    g_vtable[29] = (void*)&my_event_cb;
    g_vtable[31] = (void*)&my_log_hook;

    *(void***)g_client = g_vtable;

    ndk_string tag_str;
    make_ndk_str(&tag_str, "QyProxy");
    g_fn_initial(g_client, &tag_str);
    free_ndk_str(&tag_str);
    return true;
}

int qyproxy_start(const char* config_json, int tun_fd) {
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    if (!g_initialized) {
        int err = qyproxy_init(NULL);
        if (err != 0) return err;
    }

    if (!create_client()) {
        return -9;
    }

    if (!config_json || tun_fd < 0) {
        g_last_error = "Invalid arguments to qyproxy_start";
        return -10;
    }

    g_tun_fd = tun_fd;

    ndk_string cfg_str;
    make_ndk_str(&cfg_str, config_json);

    ndk_string tag_str;
    make_ndk_str(&tag_str, "QyProxy");

    bool ok = g_fn_start(g_client, NULL, &cfg_str, &tag_str);

    free_ndk_str(&cfg_str);
    free_ndk_str(&tag_str);

    if (!ok) {
        g_last_error = "QyProxyClient::start returned false";
        return -11;
    }

    g_running = 1;
    return 0;
}

int qyproxy_set_config_processing(const char* config_json) {
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    if (!g_initialized || !g_running || !g_client || !g_fn_set_config_processing || !config_json || !config_json[0]) {
        return -1;
    }

    ndk_string cfg_str;
    make_ndk_str(&cfg_str, config_json);

    ndk_string tag_str;
    make_ndk_str(&tag_str, "QyProxy");

    g_fn_set_config_processing(g_client, &cfg_str, &tag_str);

    free_ndk_str(&cfg_str);
    free_ndk_str(&tag_str);
    return 0;
}

void qyproxy_stop(void) {
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    if (!g_initialized || !g_running) {
        return;
    }

    if (g_client && g_fn_stop) {
        ndk_string stop_reason;
        make_ndk_str(&stop_reason, "user_stop");
        g_fn_stop(g_client, &stop_reason);
        free_ndk_str(&stop_reason);
    }

    g_running = 0;
}

int qyproxy_is_running(void) {
    return g_running;
}

const char* qyproxy_last_error(void) {
    return g_last_error.c_str();
}
