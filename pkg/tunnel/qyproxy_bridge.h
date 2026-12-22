#ifndef QYPROXY_BRIDGE_H
#define QYPROXY_BRIDGE_H

#ifdef __cplusplus
extern "C" {
#endif

// Set the physical interface to bind protected tunnel sockets (e.g. "wlan0", "eth0").
void qyproxy_set_bind_interface(const char* iface);

// Set SO_MARK applied to protected tunnel sockets (0 disables marking).
void qyproxy_set_bypass_mark(int mark);

// Apply bind interface, bypass mark, low-latency TCP tuning, and DSCP/SO_PRIORITY QoS to fd.
void qyproxy_protect_fd(int fd, int is_ipv6);

// Initialize the QyProxy native bridge by loading liblog.so, libproxy.so, libqyproxy-lib.so.
// If lib_dir is NULL or empty, default locations will be searched.
// Returns 0 on success, or non-zero error code.
int qyproxy_init(const char* lib_dir);

// Optional callback receiving untruncated engine events from QyProxyClient::event_callback.
typedef void (*qyproxy_event_cb_t)(int code, int sub, int value, const char* s1, const char* s2, const char* s3);
void qyproxy_set_event_callback(qyproxy_event_cb_t cb);

// Start the QyProxy client tunnel with the specified JSON configuration and TUN file descriptor.
// Returns 0 on success, or non-zero error code.
int qyproxy_start(const char* config_json, int tun_fd);

// Push a runtime configuration operation JSON payload (e.g. live KCP dup metrics) to the running QyProxy engine.
// Returns 0 on success, or non-zero error code.
int qyproxy_set_config_processing(const char* config_json);

// Stop the QyProxy client tunnel and release resources.
void qyproxy_stop(void);

// Returns 1 if running and connected, 0 otherwise.
int qyproxy_is_running(void);

// Get last error message (if any)
const char* qyproxy_last_error(void);

#ifdef __cplusplus
}
#endif

#endif // QYPROXY_BRIDGE_H
