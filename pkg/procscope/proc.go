package procscope

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ProcFS reads process metadata from a procfs mount (normally "/proc").
type ProcFS struct {
	Root string
}

func (fs ProcFS) root() string {
	if fs.Root == "" {
		return "/proc"
	}
	return fs.Root
}

// Read loads comm, cmdline, exe and the parent PID of pid. Exe may be empty when the link is
// unreadable (kernel threads, or exited processes).
func (fs ProcFS) Read(pid int) (Process, error) {
	dir := filepath.Join(fs.root(), strconv.Itoa(pid))
	p := Process{PID: pid}

	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return p, err
	}
	ppid, err := parseStatPPID(stat)
	if err != nil {
		return p, err
	}
	p.PPID = ppid

	if comm, err := os.ReadFile(filepath.Join(dir, "comm")); err == nil {
		p.Comm = strings.TrimRight(string(comm), "\n")
	}
	if cmdline, err := os.ReadFile(filepath.Join(dir, "cmdline")); err == nil {
		p.Argv = splitCmdline(cmdline)
	}
	if exe, err := os.Readlink(filepath.Join(dir, "exe")); err == nil {
		p.Exe = strings.TrimSuffix(exe, " (deleted)")
	}
	return p, nil
}

// Comm reads /proc/<pid>/comm without the trailing newline.
func (fs ProcFS) Comm(pid int) (string, error) {
	raw, err := os.ReadFile(filepath.Join(fs.root(), strconv.Itoa(pid), "comm"))
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(raw), "\n"), nil
}

// PIDs lists the numeric entries of the procfs root.
func (fs ProcFS) PIDs() ([]int, error) {
	entries, err := os.ReadDir(fs.root())
	if err != nil {
		return nil, err
	}
	out := make([]int, 0, len(entries))
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 0 {
			out = append(out, pid)
		}
	}
	return out, nil
}

// Cgroup returns pid's cgroup v2 path ("/user.slice/...") from /proc/<pid>/cgroup.
func (fs ProcFS) Cgroup(pid int) (string, error) {
	raw, err := os.ReadFile(filepath.Join(fs.root(), strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "0::"); ok {
			return rest, nil
		}
	}
	return "", errors.New("procscope: no cgroup v2 entry")
}

// Children maps each PID to its direct children.
func (fs ProcFS) Children() (map[int][]int, error) {
	pids, err := fs.PIDs()
	if err != nil {
		return nil, err
	}
	out := make(map[int][]int, len(pids))
	for _, pid := range pids {
		stat, err := os.ReadFile(filepath.Join(fs.root(), strconv.Itoa(pid), "stat"))
		if err != nil {
			continue
		}
		if ppid, err := parseStatPPID(stat); err == nil {
			out[ppid] = append(out[ppid], pid)
		}
	}
	return out, nil
}

// parseStatPPID reads field 4 of /proc/<pid>/stat. comm (field 2) is parenthesised and may hold
// spaces or ')' itself, so parsing starts after the last ')'.
func parseStatPPID(stat []byte) (int, error) {
	end := bytes.LastIndexByte(stat, ')')
	if end < 0 {
		return 0, errors.New("procscope: malformed stat")
	}
	fields := strings.Fields(string(stat[end+1:]))
	if len(fields) < 2 {
		return 0, errors.New("procscope: short stat")
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, fmt.Errorf("procscope: bad ppid %q", fields[1])
	}
	return ppid, nil
}

func splitCmdline(raw []byte) []string {
	raw = bytes.TrimRight(raw, "\x00")
	if len(raw) == 0 {
		return nil
	}
	parts := bytes.Split(raw, []byte{0})
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = string(p)
	}
	return out
}
