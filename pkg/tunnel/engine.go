package tunnel

/*
#cgo CXXFLAGS: -std=c++14 -O2 -Wall
#cgo LDFLAGS: -ldl -lstdc++
#include "qyproxy_bridge.h"
#include <stdlib.h>

extern void goQyProxyEventCallback(int code, int sub, int value, char* s1, char* s2, char* s3);

static void register_go_event_cb(int enable) {
    qyproxy_set_event_callback(enable ? (qyproxy_event_cb_t)goQyProxyEventCallback : NULL);
}
*/
import "C"
import (
	"errors"
	"fmt"
	"os"
	"sync"
	"unsafe"
)

// NativeLogLevel is the log_level passed to the QyProxy engine. DEBUG makes the
// engine write synchronously from its packet threads, so it is opt-in via
// LAGOFAST_NATIVE_DEBUG=1 (which also lifts the liblog.so priority filter).
func NativeLogLevel() string {
	if v := os.Getenv("LAGOFAST_NATIVE_DEBUG"); v != "" && v != "0" {
		return "DEBUG"
	}
	return "INFO"
}

type Engine struct {
	mu sync.Mutex
}

var DefaultEngine = &Engine{}

func (e *Engine) SetBindInterface(iface string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	cIface := C.CString(iface)
	defer C.free(unsafe.Pointer(cIface))
	C.qyproxy_set_bind_interface(cIface)
}

// SetBypassMark sets the SO_MARK applied to outbound sockets opened by QyProxy.
func (e *Engine) SetBypassMark(mark int) {
	C.qyproxy_set_bypass_mark(C.int(mark))
}

func protectSocketFD(fd int, isIPv6 bool) {
	v6 := 0
	if isIPv6 {
		v6 = 1
	}
	C.qyproxy_protect_fd(C.int(fd), C.int(v6))
}

func (e *Engine) Init(libDir string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	var cLibDir *C.char
	if libDir != "" {
		cLibDir = C.CString(libDir)
		defer C.free(unsafe.Pointer(cLibDir))
	}

	ret := C.qyproxy_init(cLibDir)
	if ret != 0 {
		errMsg := C.GoString(C.qyproxy_last_error())
		return fmt.Errorf("qyproxy_init failed (code %d): %s", int(ret), errMsg)
	}
	return nil
}

func (e *Engine) Start(configJSON string, tunFd int) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if configJSON == "" {
		return errors.New("empty configJSON")
	}
	if tunFd < 0 {
		return errors.New("invalid tunFd")
	}

	cConfig := C.CString(configJSON)
	defer C.free(unsafe.Pointer(cConfig))

	ret := C.qyproxy_start(cConfig, C.int(tunFd))
	if ret != 0 {
		errMsg := C.GoString(C.qyproxy_last_error())
		return fmt.Errorf("qyproxy_start failed (code %d): %s", int(ret), errMsg)
	}
	return nil
}

// SetConfigProcessing pushes a runtime operations JSON payload to the running QyProxy engine.
func (e *Engine) SetConfigProcessing(configJSON string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if configJSON == "" {
		return errors.New("empty configJSON")
	}

	cConfig := C.CString(configJSON)
	defer C.free(unsafe.Pointer(cConfig))

	if ret := C.qyproxy_set_config_processing(cConfig); ret != 0 {
		return fmt.Errorf("qyproxy_set_config_processing failed (code %d)", int(ret))
	}
	return nil
}

// UpdateKCPMetrics pushes live RTT delay variance (ms) and packet loss rate (%)
// into the running QyProxy engine to drive adaptive KCP duplication and stability tracking.
func (e *Engine) UpdateKCPMetrics(delayVarianceMs, lostRatePct float64) error {
	return e.SetConfigProcessing(FormatKCPMetricsJSON(delayVarianceMs, lostRatePct))
}

// SetEventHandler registers (or clears when nil) a callback receiving engine
// lifecycle and telemetry events from QyProxyClient::event_callback.
func (e *Engine) SetEventHandler(fn func(EngineEvent)) {
	eventMu.Lock()
	eventHandler = fn
	eventMu.Unlock()
	if fn != nil {
		C.register_go_event_cb(1)
	} else {
		C.register_go_event_cb(0)
	}
}

func (e *Engine) Stop() {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Clear event handler before stopping so teardown DISCONNECTED events do not fire.
	e.SetEventHandler(nil)
	C.qyproxy_stop()
}

func (e *Engine) IsRunning() bool {
	return C.qyproxy_is_running() != 0
}
