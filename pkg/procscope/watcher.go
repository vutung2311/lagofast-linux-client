package procscope

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Linux proc connector (include/uapi/linux/cn_proc.h, connector.h).
const (
	cnIdxProc         = 0x1
	cnValProc         = 0x1
	procCnMcastListen = 1
	procCnMcastIgnore = 2

	procEventExec = 0x00000002
	procEventComm = 0x00000200

	nlmsgHdrLen = 16
	cnMsgLen    = 20
)

// Event is a process exec or comm (rename) notification for a thread group.
type Event struct {
	TGID int
}

// ProcEvents subscribes to the kernel proc connector. It needs CAP_NET_ADMIN (root).
//
// Exec events alone are not enough for Wine games: the kernel sees "wine64-preloader" being
// exec'd, and Wine only renames the process to "wwm.exe" (prctl PR_SET_NAME, plus argv[0]) a
// moment later, so comm events are watched too. Both arrive before the game's own code runs,
// i.e. before it has opened any socket.
type ProcEvents struct {
	fd int
}

// OpenProcEvents opens and subscribes the netlink connector socket.
func OpenProcEvents() (*ProcEvents, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_CONNECTOR)
	if err != nil {
		return nil, fmt.Errorf("procscope: netlink connector socket: %w", err)
	}
	pe := &ProcEvents{fd: fd}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: cnIdxProc}); err != nil {
		pe.Close()
		return nil, fmt.Errorf("procscope: bind proc connector: %w", err)
	}
	// Exec bursts (shell scripts) can be large; a bigger buffer avoids ENOBUFS.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20)
	tv := unix.NsecToTimeval((500 * time.Millisecond).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		pe.Close()
		return nil, fmt.Errorf("procscope: set receive timeout: %w", err)
	}
	if err := pe.send(procCnMcastListen); err != nil {
		pe.Close()
		return nil, fmt.Errorf("procscope: subscribe proc events: %w", err)
	}
	return pe, nil
}

func (pe *ProcEvents) send(op uint32) error {
	msg := make([]byte, nlmsgHdrLen+cnMsgLen+4)
	ne := binary.NativeEndian
	ne.PutUint32(msg[0:], uint32(len(msg)))
	ne.PutUint16(msg[4:], unix.NLMSG_DONE)
	ne.PutUint32(msg[12:], uint32(unix.Getpid()))
	cn := msg[nlmsgHdrLen:]
	ne.PutUint32(cn[0:], cnIdxProc)
	ne.PutUint32(cn[4:], cnValProc)
	ne.PutUint16(cn[16:], 4)
	ne.PutUint32(cn[cnMsgLen:], op)
	return unix.Sendto(pe.fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}

// ErrOverrun reports that the kernel dropped events; callers should rescan /proc.
var ErrOverrun = errors.New("procscope: proc event buffer overrun")

// Read blocks up to the receive timeout and appends exec/comm events to dst. A timeout returns
// no events and no error.
func (pe *ProcEvents) Read(buf []byte, dst []Event) ([]Event, error) {
	n, _, err := unix.Recvfrom(pe.fd, buf, 0)
	if err != nil {
		switch {
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EINTR):
			return dst, nil
		case errors.Is(err, unix.ENOBUFS):
			return dst, ErrOverrun
		}
		return dst, err
	}
	return parseProcEvents(buf[:n], dst), nil
}

// Close unsubscribes and closes the socket.
func (pe *ProcEvents) Close() error {
	if pe.fd < 0 {
		return nil
	}
	_ = pe.send(procCnMcastIgnore)
	err := unix.Close(pe.fd)
	pe.fd = -1
	return err
}

// parseProcEvents decodes a datagram that may carry several netlink messages.
func parseProcEvents(b []byte, dst []Event) []Event {
	ne := binary.NativeEndian
	for len(b) >= nlmsgHdrLen {
		msgLen := int(ne.Uint32(b[0:]))
		if msgLen < nlmsgHdrLen || msgLen > len(b) {
			break
		}
		body := b[nlmsgHdrLen:msgLen]
		if len(body) >= cnMsgLen+16+8 && ne.Uint32(body[0:]) == cnIdxProc {
			ev := body[cnMsgLen:]
			// event_data starts at 16: {process_pid, process_tgid, ...}
			pid, tgid := ne.Uint32(ev[16:]), ne.Uint32(ev[20:])
			switch ne.Uint32(ev[0:]) {
			case procEventExec:
				dst = append(dst, Event{TGID: int(tgid)})
			case procEventComm:
				// Browsers and games rename worker threads constantly; only a main-thread
				// rename changes /proc/<tgid>/comm, which is what Wine does for the exe name.
				if pid == tgid {
					dst = append(dst, Event{TGID: int(tgid)})
				}
			}
		}
		// NLMSG_ALIGN to 4 bytes.
		adv := (msgLen + 3) &^ 3
		if adv > len(b) {
			break
		}
		b = b[adv:]
	}
	return dst
}

// Scoper keeps every process the Matcher recognises inside the Mover's cgroup.
type Scoper struct {
	Matcher *Matcher
	Cgroup  Mover
	FS      ProcFS
	Logf    func(format string, args ...any)
	// RescanInterval is the fallback /proc sweep period (default 30s with ProcEvents, 2s without).
	// It catches anything the event stream missed and is the only mechanism when the connector is unavailable.
	RescanInterval time.Duration

	mu     sync.Mutex
	logged map[int]struct{}
	// pending holds PIDs handed to the Mover recently. systemd moves them asynchronously, so a
	// sweep right after could otherwise see them outside and try again.
	pending map[int]time.Time
	// gameOrigins are the cgroups captured games came from; a wineserver there serves them.
	gameOrigins map[string]struct{}
	// originKnown holds game PIDs whose origin has been recorded (or cannot be found).
	originKnown map[int]struct{}
}

func (s *Scoper) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Matches returns the currently running processes the matcher selects (no side effects).
func (s *Scoper) Matches() ([]Process, error) {
	pids, err := s.FS.PIDs()
	if err != nil {
		return nil, err
	}
	var out []Process
	for _, pid := range pids {
		if p, err := s.FS.Read(pid); err == nil && s.Matcher.Match(p) {
			out = append(out, p)
		}
	}
	return out, nil
}

const (
	defaultEventRescanInterval = 30 * time.Second
	defaultPollRescanInterval  = 2 * time.Second
)

// Run captures matching processes until ctx ends. The cgroup must already exist.
func (s *Scoper) Run(ctx context.Context) error {
	if s.Matcher.Empty() {
		return errors.New("procscope: nothing to match")
	}
	s.mu.Lock()
	s.logged = make(map[int]struct{})
	s.mu.Unlock()

	if n := s.sweep(); n > 0 {
		s.logf("[LagoFast] %d game process(es) were already running: connections they opened before now stay on the normal network; restart the game for full acceleration\n", n)
	}

	events := make(chan Event, 256)
	overrun := make(chan struct{}, 1)
	haveEvents := false
	if pe, err := OpenProcEvents(); err != nil {
		s.logf("[LagoFast] Warning: process events unavailable (%v); falling back to /proc polling, early game connections may be missed\n", err)
	} else {
		haveEvents = true
		go s.readEvents(ctx, pe, events, overrun)
	}

	interval := s.RescanInterval
	if interval <= 0 {
		if haveEvents {
			interval = defaultEventRescanInterval
		} else {
			interval = defaultPollRescanInterval
		}
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev := <-events:
			s.consider(ev.TGID)
		case <-overrun:
			s.sweep()
		case <-ticker.C:
			s.sweep()
		}
	}
}

func (s *Scoper) readEvents(ctx context.Context, pe *ProcEvents, out chan<- Event, overrun chan<- struct{}) {
	defer pe.Close()
	buf := make([]byte, 64<<10)
	var batch []Event
	for ctx.Err() == nil {
		var err error
		batch, err = pe.Read(buf, batch[:0])
		if errors.Is(err, ErrOverrun) {
			select {
			case overrun <- struct{}{}:
			default:
			}
		} else if err != nil {
			s.logf("[LagoFast] Warning: process event stream stopped: %v\n", err)
			return
		}
		for _, ev := range batch {
			select {
			case out <- ev:
			case <-ctx.Done():
				return
			}
		}
	}
}

// sweep checks every process and returns how many newly matched game processes it moved.
func (s *Scoper) sweep() int {
	pids, err := s.FS.PIDs()
	if err != nil {
		return 0
	}
	moved := 0
	for _, pid := range pids {
		if s.consider(pid) {
			moved++
		}
	}
	return moved
}

// consider moves pid and its descendants into the cgroup when pid matches. It reports whether
// pid itself was moved.
func (s *Scoper) consider(pid int) bool {
	p, err := s.FS.Read(pid)
	if err != nil {
		return false
	}
	if !s.Matcher.Match(p) {
		if isWineserver(p) {
			s.considerWineserver(p)
		}
		return false
	}
	targets := s.outside(nil, pid)
	if len(targets) == 0 || targets[0].PID != pid {
		s.adoptCapturedGame(p)
		return false
	}
	gameOrigin := targets[0].From
	s.noteGameOrigin(pid, gameOrigin)
	// Anything the process started before we saw it (launcher children) comes along.
	if children, err := s.FS.Children(); err == nil {
		stack := append([]int(nil), children[pid]...)
		for len(stack) > 0 {
			c := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			targets = s.outside(targets, c)
			stack = append(stack, children[c]...)
		}
	}
	// Wine creates sockets inside wineserver and passes the fd to the game, so the socket is
	// tagged with wineserver's cgroup. wineserver is started by the launcher, before the game
	// exists, and is not its descendant: move the ones sharing the game's origin cgroup.
	nGame := len(targets)
	for _, ws := range s.wineservers(gameOrigin) {
		targets = s.outside(targets, ws.PID)
	}
	if err := s.Cgroup.Move(targets); err != nil {
		s.logf("[LagoFast] Warning: %v\n", err)
		return false
	}

	now := time.Now()
	s.mu.Lock()
	if s.logged == nil {
		s.logged = make(map[int]struct{})
	}
	if s.pending == nil {
		s.pending = make(map[int]time.Time)
	}
	for _, t := range targets {
		s.pending[t.PID] = now
	}
	_, seen := s.logged[pid]
	s.logged[pid] = struct{}{}
	s.mu.Unlock()
	if !seen {
		s.logf("[LagoFast] Capturing game process %d (%s) with %d child process(es)\n", pid, describe(p), nGame-1)
	}
	for _, t := range targets[nGame:] {
		s.logf("[LagoFast] Capturing wineserver %d too: Wine opens the game's sockets there\n", t.PID)
	}
	return true
}

func (s *Scoper) noteGameOrigin(pid int, origin string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gameOrigins == nil {
		s.gameOrigins = make(map[string]struct{})
	}
	if s.originKnown == nil {
		s.originKnown = make(map[int]struct{})
	}
	s.gameOrigins[origin] = struct{}{}
	s.originKnown[pid] = struct{}{}
}

// adoptCapturedGame handles a matching game that is already inside the slice but whose origin
// this Scoper never saw: it was captured by an earlier session, or LagoFast restarted. Its
// launcher ancestors stay in the origin cgroup, so the nearest ancestor outside the slice tells
// where its wineserver lives. Runs once per pid.
func (s *Scoper) adoptCapturedGame(p Process) {
	s.mu.Lock()
	_, done := s.originKnown[p.PID]
	_, pend := s.pending[p.PID]
	s.mu.Unlock()
	if done || pend {
		return
	}
	cg, err := s.FS.Cgroup(p.PID)
	if err != nil || !inCgroup(cg, s.Cgroup.RelPath()) {
		return
	}
	origin := ""
	for ppid, hops := p.PPID, 0; ppid > 1 && hops < 64; hops++ {
		anc, err := s.FS.Read(ppid)
		if err != nil {
			break
		}
		if acg, err := s.FS.Cgroup(ppid); err == nil && !inCgroup(acg, s.Cgroup.RelPath()) {
			origin = acg
			break
		}
		ppid = anc.PPID
	}
	if origin == "" {
		// Re-parented to init (launcher exited): nothing to go on. Do not retry every sweep.
		s.mu.Lock()
		if s.originKnown == nil {
			s.originKnown = make(map[int]struct{})
		}
		s.originKnown[p.PID] = struct{}{}
		s.mu.Unlock()
		return
	}
	s.noteGameOrigin(p.PID, origin)
	for _, ws := range s.wineservers(origin) {
		s.considerWineserver(ws)
	}
}

// considerWineserver moves a wineserver that appears in a cgroup a game was captured from (for
// example one restarted after the game was captured).
func (s *Scoper) considerWineserver(p Process) {
	cg, err := s.FS.Cgroup(p.PID)
	if err != nil {
		return
	}
	s.mu.Lock()
	_, ok := s.gameOrigins[cg]
	s.mu.Unlock()
	if !ok {
		return
	}
	targets := s.outside(nil, p.PID)
	if len(targets) == 0 {
		return
	}
	if err := s.Cgroup.Move(targets); err != nil {
		s.logf("[LagoFast] Warning: %v\n", err)
		return
	}
	s.mu.Lock()
	if s.pending == nil {
		s.pending = make(map[int]time.Time)
	}
	s.pending[p.PID] = time.Now()
	s.mu.Unlock()
	s.logf("[LagoFast] Capturing wineserver %d too: Wine opens the game's sockets there\n", p.PID)
}

// wineservers lists wineserver processes whose cgroup is origin.
func (s *Scoper) wineservers(origin string) []Process {
	if origin == "" {
		return nil
	}
	pids, err := s.FS.PIDs()
	if err != nil {
		return nil
	}
	var out []Process
	for _, pid := range pids {
		comm, err := s.FS.Comm(pid)
		if err != nil || !strings.HasPrefix(comm, "wineserver") {
			continue
		}
		if cg, err := s.FS.Cgroup(pid); err == nil && cg == origin {
			out = append(out, Process{PID: pid, Comm: comm})
		}
	}
	return out
}

func isWineserver(p Process) bool {
	if strings.HasPrefix(p.Comm, "wineserver") {
		return true
	}
	base := p.Exe[strings.LastIndexByte(p.Exe, '/')+1:]
	return base == "wineserver" || base == "wineserver64"
}

// outside appends pid to dst when it is neither in the capture cgroup nor recently moved.
func (s *Scoper) outside(dst []MoveTarget, pid int) []MoveTarget {
	for _, t := range dst {
		if t.PID == pid {
			return dst // e.g. a wineserver that is also the game's child
		}
	}
	cg, err := s.FS.Cgroup(pid)
	if err != nil || inCgroup(cg, s.Cgroup.RelPath()) {
		return dst
	}
	s.mu.Lock()
	t, recent := s.pending[pid]
	if recent && time.Since(t) > 5*time.Second {
		delete(s.pending, pid)
		recent = false
	}
	s.mu.Unlock()
	if recent {
		return dst
	}
	return append(dst, MoveTarget{PID: pid, From: cg})
}

// inCgroup reports whether cgroup path cg is rel or below it.
func inCgroup(cg, rel string) bool {
	cg = strings.Trim(cg, "/")
	return cg == rel || strings.HasPrefix(cg, rel+"/")
}

func describe(p Process) string {
	if len(p.Argv) > 0 && p.Argv[0] != "" {
		return p.Argv[0]
	}
	return p.Comm
}
