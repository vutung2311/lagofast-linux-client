package tunnel

import "C"
import "sync"

var (
	eventMu      sync.RWMutex
	eventHandler func(EngineEvent)
)

//export goQyProxyEventCallback
func goQyProxyEventCallback(code, sub, value C.int, s1, s2, s3 *C.char) {
	eventMu.RLock()
	fn := eventHandler
	eventMu.RUnlock()
	if fn == nil {
		return
	}
	ev := EngineEvent{
		Code:  int(code),
		Sub:   int(sub),
		Value: int(value),
	}
	if s1 != nil {
		ev.S1 = C.GoString(s1)
	}
	if s2 != nil {
		ev.S2 = C.GoString(s2)
	}
	if s3 != nil {
		ev.S3 = C.GoString(s3)
	}
	fn(ev)
}
