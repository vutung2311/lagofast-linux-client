package procscope

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

const (
	// DefaultCgroupMount is where systemd mounts the unified cgroup v2 hierarchy.
	DefaultCgroupMount = "/sys/fs/cgroup"
	// DefaultCgroupName is the top-level cgroup game processes are moved into. It is not a
	// systemd unit name ("*.slice"), so systemd leaves it alone.
	DefaultCgroupName = "lagofast"
)

// Cgroup is a cgroup v2 directory that game processes are moved into. Sockets are tagged with
// the cgroup of the process that creates them, which nftables `socket cgroupv2` matches.
type Cgroup struct {
	Mount string
	Name  string

	mu      sync.Mutex
	origins map[int]string // moved tgid -> cgroup path it came from
}

// NewCgroup returns a handle for <mount>/<name>; empty values use the defaults.
func NewCgroup(mount, name string) *Cgroup {
	if mount == "" {
		mount = DefaultCgroupMount
	}
	if name == "" {
		name = DefaultCgroupName
	}
	return &Cgroup{Mount: mount, Name: strings.Trim(name, "/"), origins: make(map[int]string)}
}

// Dir is the cgroup's absolute directory.
func (c *Cgroup) Dir() string { return filepath.Join(c.Mount, c.Name) }

// RelPath is the path below the mount, as `/proc/<pid>/cgroup` and nftables spell it.
func (c *Cgroup) RelPath() string { return c.Name }

// Ensure creates the cgroup. It must exist before nftables rules naming it are loaded,
// because nft resolves the path to a cgroup ID at load time.
func (c *Cgroup) Ensure() error {
	if _, err := os.Stat(filepath.Join(c.Mount, "cgroup.controllers")); err != nil {
		return fmt.Errorf("procscope: cgroup v2 not mounted at %s: %w", c.Mount, err)
	}
	if err := os.Mkdir(c.Dir(), 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("procscope: create cgroup %s: %w", c.Dir(), err)
	}
	return nil
}

// Add moves the whole thread group of pid into the cgroup, remembering where it came from.
func (c *Cgroup) Add(pid int, from string) error {
	if err := writePID(filepath.Join(c.Dir(), "cgroup.procs"), pid); err != nil {
		return fmt.Errorf("procscope: move pid %d into %s: %w", pid, c.Dir(), err)
	}
	c.mu.Lock()
	if _, seen := c.origins[pid]; !seen && from != "" {
		c.origins[pid] = from
	}
	c.mu.Unlock()
	return nil
}

// Members lists the PIDs currently in the cgroup.
func (c *Cgroup) Members() ([]int, error) {
	raw, err := os.ReadFile(filepath.Join(c.Dir(), "cgroup.procs"))
	if err != nil {
		return nil, err
	}
	var out []int
	for _, f := range strings.Fields(string(raw)) {
		if pid, err := strconv.Atoi(f); err == nil {
			out = append(out, pid)
		}
	}
	return out, nil
}

// Move implements Mover by writing each PID into cgroup.procs directly. This needs a writable
// cgroup tree (real root outside a sandbox); SystemdSlice is preferred.
func (c *Cgroup) Move(targets []MoveTarget) error {
	var errs []error
	for _, t := range targets {
		if err := c.Add(t.PID, t.From); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Release moves every remaining process back to the cgroup it was taken from (children the
// game spawned go back with the first moved process's origin) and removes the cgroup. A game
// still running keeps running, just without capture.
func (c *Cgroup) Release() error {
	members, err := c.Members()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	c.mu.Lock()
	fallback := ""
	for _, o := range c.origins {
		fallback = o
		break
	}
	origins := c.origins
	c.origins = make(map[int]string)
	c.mu.Unlock()

	var errs []error
	for _, pid := range members {
		dest := origins[pid]
		if dest == "" {
			dest = fallback
		}
		if !c.moveBack(pid, dest) {
			errs = append(errs, fmt.Errorf("procscope: could not move pid %d out of %s", pid, c.Dir()))
		}
	}
	if err := os.Remove(c.Dir()); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("procscope: remove cgroup %s: %w", c.Dir(), err))
	}
	return errors.Join(errs...)
}

func (c *Cgroup) moveBack(pid int, dest string) bool {
	if dest != "" && strings.Trim(dest, "/") != c.Name {
		if writePID(filepath.Join(c.Mount, dest, "cgroup.procs"), pid) == nil {
			return true
		}
	}
	// The original cgroup may be gone (its unit stopped); the root always accepts processes.
	err := writePID(filepath.Join(c.Mount, "cgroup.procs"), pid)
	return err == nil || errors.Is(err, syscall.ESRCH)
}

func writePID(path string, pid int) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(strconv.Itoa(pid))
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}
