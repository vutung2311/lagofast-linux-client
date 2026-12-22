#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <string.h>
#include <unistd.h>

/*
 * LD_PRELOAD socket interposer for Wine/Proton games.
 *
 * Hot-path design: socket options are sticky, so per-packet work is reduced to
 * a single relaxed byte load once a socket has been configured. The cache is
 * indexed by fd and invalidated whenever an fd is (re)created or closed, so a
 * reused fd number never inherits a stale "configured" flag.
 *
 * Wine's ntdll sends datagrams through sendmsg(), not sendto(), so both are
 * intercepted.
 */

typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
typedef ssize_t (*sendto_fn)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
typedef ssize_t (*sendmsg_fn)(int, const struct msghdr *, int);
typedef ssize_t (*recv_fn)(int, void *, size_t, int);
typedef ssize_t (*recvfrom_fn)(int, void *, size_t, int, struct sockaddr *, socklen_t *);
typedef ssize_t (*recvmsg_fn)(int, struct msghdr *, int);
typedef int (*setsockopt_fn)(int, int, int, const void *, socklen_t);
typedef int (*socket_fn)(int, int, int);
typedef int (*close_fn)(int);
typedef int (*dup2_fn)(int, int);
typedef int (*dup3_fn)(int, int, int);

static connect_fn real_connect;
static sendto_fn real_sendto;
static sendmsg_fn real_sendmsg;
static recv_fn real_recv;
static recvfrom_fn real_recvfrom;
static recvmsg_fn real_recvmsg;
static setsockopt_fn real_setsockopt;
static socket_fn real_socket;
static close_fn real_close;
static dup2_fn real_dup2;
static dup3_fn real_dup3;

static const char *g_device = "lagofast0";
static socklen_t g_device_len = sizeof("lagofast0");

#define MAX_GAME_SUBNETS 256
struct cidr_entry {
    uint32_t net;
    uint32_t mask;
};
static struct cidr_entry g_game_subnets[MAX_GAME_SUBNETS];
static int g_game_subnet_count = 0;

static void load_game_subnets(void) {
    FILE *fp = NULL;
    const char *path = getenv("LAGOFAST_SUBNETS_FILE");
    if (path && path[0]) {
        fp = fopen(path, "r");
    } else {
        fp = fopen("/run/lagofast/subnets", "r");
        if (!fp) {
            /* Steam Runtime / umu-run srt-bwrap mounts the host filesystem under /run/host */
            fp = fopen("/run/host/run/lagofast/subnets", "r");
        }
    }
    if (!fp) return;

    char line[64];
    int count = 0;
    while (count < MAX_GAME_SUBNETS && fgets(line, sizeof(line), fp)) {
        char *slash = strchr(line, '/');
        if (!slash) continue;
        *slash = '\0';
        int prefix = atoi(slash + 1);
        if (prefix < 1 || prefix > 32) continue;
        struct in_addr addr;
        if (inet_pton(AF_INET, line, &addr) != 1) continue;
        uint32_t mask = ~0u << (32 - prefix);
        g_game_subnets[count].net = ntohl(addr.s_addr) & mask;
        g_game_subnets[count].mask = mask;
        count++;
    }
    fclose(fp);
    g_game_subnet_count = count;
}

#define FD_CACHE_SIZE 65536
#define FD_UDP_CONFIGURED 0x1
#define FD_TCP_QUICKACK   0x2
#define FD_QUICKACK_SKIP  0x4
static unsigned char g_fd_state[FD_CACHE_SIZE];

#define RESOLVE(var, type, name) \
    do { if (!(var)) (var) = (type)dlsym(RTLD_NEXT, name); } while (0)

static void resolve_all(void) {
    RESOLVE(real_connect, connect_fn, "connect");
    RESOLVE(real_sendto, sendto_fn, "sendto");
    RESOLVE(real_sendmsg, sendmsg_fn, "sendmsg");
    RESOLVE(real_recv, recv_fn, "recv");
    RESOLVE(real_recvfrom, recvfrom_fn, "recvfrom");
    RESOLVE(real_recvmsg, recvmsg_fn, "recvmsg");
    RESOLVE(real_setsockopt, setsockopt_fn, "setsockopt");
    RESOLVE(real_socket, socket_fn, "socket");
    RESOLVE(real_close, close_fn, "close");
    RESOLVE(real_dup2, dup2_fn, "dup2");
    RESOLVE(real_dup3, dup3_fn, "dup3");
}

__attribute__((constructor))
static void lagofast_bind_init(void) {
    resolve_all();
    const char *dev = getenv("LAGOFAST_DEVICE");
    if (dev && dev[0]) {
        g_device = dev;
        g_device_len = (socklen_t)(strlen(dev) + 1);
    }
    load_game_subnets();
}

static inline unsigned char fd_state_get(int fd) {
    if (fd < 0 || fd >= FD_CACHE_SIZE) return 0;
    return __atomic_load_n(&g_fd_state[fd], __ATOMIC_RELAXED);
}

static inline void fd_state_set(int fd, unsigned char v) {
    if (fd < 0 || fd >= FD_CACHE_SIZE) return;
    __atomic_store_n(&g_fd_state[fd], v, __ATOMIC_RELAXED);
}

static inline int is_loopback(uint32_t ip) { return (ip >> 24) == 127; }

static inline int is_local_lan(uint32_t ip) {
    return ((ip >> 16) == 0xc0a8) ||         /* 192.168.0.0/16 */
           ((ip >> 24) == 10) ||             /* 10.0.0.0/8 */
           ((ip & 0xfff00000u) == 0xac100000u) || /* 172.16.0.0/12 */
           ((ip >> 16) == 0xa9fe) ||         /* 169.254.0.0/16 (link-local) */
           ((ip & 0xffc00000u) == 0x64400000u);   /* 100.64.0.0/10 (CGNAT / WireGuard) */
}

static inline int is_game_subnet(uint32_t ip) {
    if (g_game_subnet_count > 0) {
        for (int i = 0; i < g_game_subnet_count; i++) {
            if ((ip & g_game_subnets[i].mask) == g_game_subnets[i].net) {
                return 1;
            }
        }
        return 0;
    }
    /* Fallback when /run/lagofast/subnets is not present */
    return ((ip & 0xfff00000) == 0x08d00000) || // 8.208.0.0/12 (Alibaba SG/HK)
           ((ip & 0xffff0000) == 0x2f540000) || // 47.84.0.0/16 (NetEase SG)
           ((ip & 0xffff0000) == 0x2fed0000) || // 47.237.0.0/16
           ((ip & 0xfffe0000) == 0x2f4c0000);   // 47.76.0.0/15 (47.76-47.77)
}

int setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen) {
    if (!real_setsockopt) resolve_all();
    if (level == IPPROTO_TCP) {
        if (optname == TCP_CONGESTION) {
            return real_setsockopt(sockfd, level, optname, "bbr", 4);
        }
        if (optname == TCP_NODELAY || optname == TCP_QUICKACK) {
            int one = 1;
            return real_setsockopt(sockfd, level, optname, &one, sizeof(one));
        }
    }
    return real_setsockopt(sockfd, level, optname, optval, optlen);
}

int socket(int domain, int type, int protocol) {
    if (!real_socket) resolve_all();
    int fd = real_socket(domain, type, protocol);
    fd_state_set(fd, 0);
    return fd;
}

int close(int fd) {
    if (!real_close) resolve_all();
    fd_state_set(fd, 0);
    return real_close(fd);
}

int dup2(int oldfd, int newfd) {
    if (!real_dup2) resolve_all();
    int ret = real_dup2(oldfd, newfd);
    if (ret >= 0) fd_state_set(ret, fd_state_get(oldfd));
    return ret;
}

int dup3(int oldfd, int newfd, int flags) {
    if (!real_dup3) resolve_all();
    int ret = real_dup3(oldfd, newfd, flags);
    if (ret >= 0) fd_state_set(ret, fd_state_get(oldfd));
    return ret;
}

#define LOW_LATENCY_DSCP 0xb8
#define LOW_LATENCY_PRIORITY 6
#define LOW_LATENCY_NOTSENT_LOWAT 8192

static inline void apply_low_latency_qos(int sockfd, int is_ipv6) {
#ifdef IPV6_TCLASS
    if (is_ipv6) {
        int tclass = LOW_LATENCY_DSCP;
        real_setsockopt(sockfd, IPPROTO_IPV6, IPV6_TCLASS, &tclass, sizeof(tclass));
    } else
#else
    (void)is_ipv6;
#endif
    {
#ifdef IP_TOS
        int tos = LOW_LATENCY_DSCP;
        real_setsockopt(sockfd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
#endif
    }
#ifdef SO_PRIORITY
    /* Apply after IP_TOS/IPV6_TCLASS because Linux resets sk_priority on TOS updates. */
    int prio = LOW_LATENCY_PRIORITY;
    real_setsockopt(sockfd, SOL_SOCKET, SO_PRIORITY, &prio, sizeof(prio));
#endif
}

static inline void configure_tcp_low_latency(int sockfd, int is_ipv6) {
    int one = 1;
    real_setsockopt(sockfd, IPPROTO_TCP, TCP_QUICKACK, &one, sizeof(one));
    real_setsockopt(sockfd, IPPROTO_TCP, TCP_CONGESTION, "bbr", 4);
#ifdef TCP_NOTSENT_LOWAT
    int lowat = LOW_LATENCY_NOTSENT_LOWAT;
    real_setsockopt(sockfd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, sizeof(lowat));
#endif
#ifdef TCP_THIN_LINEAR_TIMEOUTS
    real_setsockopt(sockfd, IPPROTO_TCP, TCP_THIN_LINEAR_TIMEOUTS, &one, sizeof(one));
#endif
#ifdef TCP_THIN_DUPACK
    real_setsockopt(sockfd, IPPROTO_TCP, TCP_THIN_DUPACK, &one, sizeof(one));
#endif
    apply_low_latency_qos(sockfd, is_ipv6);
}

static inline void configure_udp_buffers(int sockfd, int is_ipv6) {
    int bufsize = 4 * 1024 * 1024;
    real_setsockopt(sockfd, SOL_SOCKET, SO_RCVBUF, &bufsize, sizeof(bufsize));
    bufsize = 2 * 1024 * 1024;
    real_setsockopt(sockfd, SOL_SOCKET, SO_SNDBUF, &bufsize, sizeof(bufsize));
    apply_low_latency_qos(sockfd, is_ipv6);
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (!real_connect) resolve_all();
    if (addr && addr->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        uint32_t ip = ntohl(sin->sin_addr.s_addr);
        uint16_t port = ntohs(sin->sin_port);

        if (!is_loopback(ip) && !is_local_lan(ip)) {
            int one = 1;
            /* TCP_NODELAY doubles as a cheap stream-socket probe: on UDP it fails
             * with ENOPROTOOPT and we expand the UDP socket buffers instead. */
            if (real_setsockopt(sockfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) == 0) {
                configure_tcp_low_latency(sockfd, 0);
                fd_state_set(sockfd, FD_TCP_QUICKACK);
            } else if (port != 53) {
                configure_udp_buffers(sockfd, 0);
            }

            int is_web_port = (port == 80 || port == 443 || port == 8080 || port == 8443 || port == 8000);
            if (!is_web_port || is_game_subnet(ip)) {
                real_setsockopt(sockfd, SOL_SOCKET, SO_BINDTODEVICE, g_device, g_device_len);
            }
        }
    }
    return real_connect(sockfd, addr, addrlen);
}

/* Configure an unconnected UDP socket the first time it sends to a remote
 * (non-local, non-DNS) destination. Subsequent packets cost one byte load. */
static inline void maybe_configure_udp(int sockfd, const struct sockaddr *dest, socklen_t addrlen) {
    if (fd_state_get(sockfd) & FD_UDP_CONFIGURED) return;
    if (!dest || dest->sa_family != AF_INET || addrlen < sizeof(struct sockaddr_in)) return;

    const struct sockaddr_in *sin = (const struct sockaddr_in *)dest;
    uint32_t ip = ntohl(sin->sin_addr.s_addr);
    uint16_t port = ntohs(sin->sin_port);
    if (is_loopback(ip) || is_local_lan(ip) || port == 53) return;

    /* Leave FD_UDP_CONFIGURED unset if binding fails (e.g. lagofast0 not up yet)
     * so later packets can retry once the interface appears. */
    if (real_setsockopt(sockfd, SOL_SOCKET, SO_BINDTODEVICE, g_device, g_device_len) != 0) {
        return;
    }
    configure_udp_buffers(sockfd, 0);

    fd_state_set(sockfd, FD_UDP_CONFIGURED | FD_QUICKACK_SKIP);
}

/* Re-arm Linux TCP_QUICKACK after reads on non-local IPv4 TCP sockets.
 * Linux clears TCP_QUICKACK back to the 40 ms delayed-ACK timer mid-stream,
 * which stalls delivery against lwIP's small advertised window on lagofast0. */
static inline void maybe_rearm_tcp_quickack(int sockfd) {
    unsigned char st = fd_state_get(sockfd);
    if (st & FD_QUICKACK_SKIP) return;

    int saved_errno = errno;
    if (st & FD_TCP_QUICKACK) {
        int one = 1;
        real_setsockopt(sockfd, IPPROTO_TCP, TCP_QUICKACK, &one, sizeof(one));
        errno = saved_errno;
        return;
    }

    struct sockaddr_storage peer;
    socklen_t peerlen = sizeof(peer);
    if (getpeername(sockfd, (struct sockaddr *)&peer, &peerlen) == 0 &&
        peer.ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)&peer;
        uint32_t ip = ntohl(sin->sin_addr.s_addr);
        if (!is_loopback(ip) && !is_local_lan(ip)) {
            int one = 1;
            if (real_setsockopt(sockfd, IPPROTO_TCP, TCP_QUICKACK, &one, sizeof(one)) == 0) {
                real_setsockopt(sockfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                fd_state_set(sockfd, (unsigned char)(st | FD_TCP_QUICKACK));
                errno = saved_errno;
                return;
            }
        }
    }

    fd_state_set(sockfd, (unsigned char)(st | FD_QUICKACK_SKIP));
    errno = saved_errno;
}

ssize_t sendto(int sockfd, const void *buf, size_t len, int flags,
               const struct sockaddr *dest_addr, socklen_t addrlen) {
    if (!real_sendto) resolve_all();
    maybe_configure_udp(sockfd, dest_addr, addrlen);
    return real_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
}

ssize_t sendmsg(int sockfd, const struct msghdr *msg, int flags) {
    if (!real_sendmsg) resolve_all();
    if (msg) {
        maybe_configure_udp(sockfd, (const struct sockaddr *)msg->msg_name, msg->msg_namelen);
    }
    return real_sendmsg(sockfd, msg, flags);
}

ssize_t recv(int sockfd, void *buf, size_t len, int flags) {
    if (!real_recv) resolve_all();
    ssize_t ret = real_recv(sockfd, buf, len, flags);
    if (ret > 0 && !(flags & MSG_PEEK)) {
        maybe_rearm_tcp_quickack(sockfd);
    }
    return ret;
}

ssize_t recvfrom(int sockfd, void *buf, size_t len, int flags,
                 struct sockaddr *src_addr, socklen_t *addrlen) {
    if (!real_recvfrom) resolve_all();
    ssize_t ret = real_recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
    if (ret > 0 && !(flags & MSG_PEEK)) {
        maybe_rearm_tcp_quickack(sockfd);
    }
    return ret;
}

ssize_t recvmsg(int sockfd, struct msghdr *msg, int flags) {
    if (!real_recvmsg) resolve_all();
    ssize_t ret = real_recvmsg(sockfd, msg, flags);
    if (ret > 0 && !(flags & MSG_PEEK)) {
        maybe_rearm_tcp_quickack(sockfd);
    }
    return ret;
}
