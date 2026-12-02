package procscope

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	// DefaultSliceName is the systemd slice game processes are placed under. Every game
	// process lands in its own scope inside it, so nftables matches the slice at level 1.
	DefaultSliceName = "lagofast.slice"

	systemdDest   = "org.freedesktop.systemd1"
	systemdPath   = dbus.ObjectPath("/org/freedesktop/systemd1")
	systemdIface  = "org.freedesktop.systemd1.Manager"
	errUnitExists = "org.freedesktop.systemd1.UnitExists"
)

// MoveTarget is a process to move and the cgroup it currently lives in.
type MoveTarget struct {
	PID  int
	From string
}

// Mover places processes into the capture cgroup.
type Mover interface {
	// RelPath is the cgroup below the cgroup2 mount that nftables should match (level 1).
	RelPath() string
	// Ensure creates the cgroup; it must exist before nftables rules naming it are loaded.
	Ensure() error
	// Move places targets (a matched process and its descendants) into the cgroup.
	Move(targets []MoveTarget) error
	// Release undoes Ensure where that is safe; a running game keeps running either way.
	Release() error
}

// SystemdSlice asks systemd (PID 1) over D-Bus to create a slice and to put each matched game
// process into a transient scope under it, like `systemd-run --scope --slice=lagofast.slice`.
//
// This works where writing to /sys/fs/cgroup does not: NetworkManager starts VPN plugins under
// ProtectControlGroups=yes without CAP_SYS_ADMIN, so the cgroup tree is read-only for the
// plugin, but systemd does the moving and is not sandboxed.
type SystemdSlice struct {
	Name  string
	Mount string

	conn *dbus.Conn
	seq  atomic.Uint64
}

// NewSystemdSlice connects to the system bus. An empty name uses DefaultSliceName.
func NewSystemdSlice(name string) (*SystemdSlice, error) {
	if name == "" {
		name = DefaultSliceName
	}
	if !strings.HasSuffix(name, ".slice") || strings.Contains(name, "/") {
		return nil, fmt.Errorf("procscope: invalid slice name %q", name)
	}
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, fmt.Errorf("procscope: connect system bus: %w", err)
	}
	return &SystemdSlice{Name: name, Mount: DefaultCgroupMount, conn: conn}, nil
}

// RelPath implements Mover. A top-level slice's cgroup is named after the unit.
func (s *SystemdSlice) RelPath() string { return s.Name }

func (s *SystemdSlice) dir() string { return filepath.Join(s.Mount, s.Name) }

func (s *SystemdSlice) call(method string, args ...any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.conn.Object(systemdDest, systemdPath).CallWithContext(ctx, systemdIface+"."+method, 0, args...).Err
}

type unitProp struct {
	Name  string
	Value dbus.Variant
}

type auxUnit struct {
	Name  string
	Props []unitProp
}

// Ensure implements Mover: start the transient slice and wait for its cgroup directory.
func (s *SystemdSlice) Ensure() error {
	props := []unitProp{{"Description", dbus.MakeVariant("LagoFast game traffic capture")}}
	err := s.call("StartTransientUnit", s.Name, "fail", props, []auxUnit{})
	var dErr dbus.Error
	if errors.As(err, &dErr) && dErr.Name == errUnitExists {
		// Left over from an earlier session: make sure it is running.
		err = s.call("StartUnit", s.Name, "replace")
	}
	if err != nil {
		return fmt.Errorf("procscope: start %s: %w", s.Name, err)
	}
	// The start job runs asynchronously; nft needs the directory to resolve the cgroup.
	deadline := time.Now().Add(3 * time.Second)
	for {
		if fi, err := os.Stat(s.dir()); err == nil && fi.IsDir() {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("procscope: cgroup %s did not appear after starting %s", s.dir(), s.Name)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Move implements Mover with one transient scope per matched process tree.
func (s *SystemdSlice) Move(targets []MoveTarget) error {
	if len(targets) == 0 {
		return nil
	}
	pids := make([]uint32, len(targets))
	for i, t := range targets {
		pids[i] = uint32(t.PID)
	}
	unit := fmt.Sprintf("lagofast-game-%d-%d.scope", targets[0].PID, s.seq.Add(1))
	props := []unitProp{
		{"Description", dbus.MakeVariant("LagoFast captured game process")},
		{"Slice", dbus.MakeVariant(s.Name)},
		{"PIDs", dbus.MakeVariant(pids)},
		{"CollectMode", dbus.MakeVariant("inactive-or-failed")},
	}
	if err := s.call("StartTransientUnit", unit, "fail", props, []auxUnit{}); err != nil {
		return fmt.Errorf("procscope: create %s for pid %d: %w", unit, targets[0].PID, err)
	}
	return nil
}

// Release implements Mover. The slice is stopped only when no game scope is left in it:
// stopping a slice stops (kills) everything inside, and the game must keep running. Scopes
// vanish by themselves when their processes exit; an empty idle slice costs nothing.
func (s *SystemdSlice) Release() error {
	defer s.conn.Close()
	entries, err := os.ReadDir(s.dir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			return nil
		}
	}
	if err := s.call("StopUnit", s.Name, "replace"); err != nil {
		return fmt.Errorf("procscope: stop %s: %w", s.Name, err)
	}
	return nil
}
