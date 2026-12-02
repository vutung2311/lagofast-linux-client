// Package procscope finds a game's processes and moves them into a dedicated cgroup so
// netfilter can capture only that game's traffic.
package procscope

import (
	"path/filepath"
	"strings"
)

// Linux truncates /proc/<pid>/comm to TASK_COMM_LEN-1 bytes.
const commLen = 15

// Process is the subset of /proc/<pid> the matcher looks at.
type Process struct {
	PID  int
	PPID int
	// Comm is /proc/<pid>/comm. Wine sets it to the Windows executable name (e.g. "wwm.exe").
	Comm string
	// Argv is /proc/<pid>/cmdline. Wine rewrites argv[0] to the Windows path
	// ("D:\Games\...\wwm.exe"); interpreters keep the script as a later argument.
	Argv []string
	// Exe is the /proc/<pid>/exe link target (wine64-preloader for Wine games).
	Exe string
}

// Matcher decides whether a process belongs to the game.
//
// Names match any process whose executable has that file name, in any directory.
// Paths match a process whose executable path ends with the same components, so a
// Linux path into a Wine prefix (".../drive_d/Games/wwm/wwm.exe") matches Wine's
// "D:\Games\wwm\wwm.exe".
type Matcher struct {
	names map[string]struct{} // normalized file names
	paths [][]string          // normalized path components
}

// NewMatcher builds a Matcher. Empty entries are ignored; names may also be ';', ',' or '|'
// separated lists.
func NewMatcher(names, paths []string) *Matcher {
	m := &Matcher{names: make(map[string]struct{})}
	for _, raw := range names {
		for _, n := range SplitNameList(raw) {
			if key := normalizeName(baseName(n)); key != "" {
				m.names[key] = struct{}{}
			}
		}
	}
	for _, raw := range paths {
		comps := pathComponents(strings.TrimSpace(raw))
		if len(comps) == 0 {
			continue
		}
		if len(comps) == 1 {
			// A bare file name is really a name.
			m.names[normalizeName(comps[0])] = struct{}{}
			continue
		}
		m.paths = append(m.paths, comps)
	}
	return m
}

// SplitNameList splits a list ("a.exe;b.exe") into trimmed entries.
func SplitNameList(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ';' || r == ',' || r == '|' || r == '\n' })
	out := fields[:0]
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// Empty reports whether the matcher has nothing to match on.
func (m *Matcher) Empty() bool { return m == nil || (len(m.names) == 0 && len(m.paths) == 0) }

// Names returns the normalized names, for logging.
func (m *Matcher) Names() []string {
	out := make([]string, 0, len(m.names))
	for n := range m.names {
		out = append(out, n)
	}
	return out
}

// Match reports whether p is one of the game's processes.
func (m *Matcher) Match(p Process) bool {
	if m.Empty() {
		return false
	}
	for _, cand := range candidates(p) {
		if m.matchCandidate(cand) {
			return true
		}
	}
	if p.Comm != "" && len(m.names) > 0 {
		comm := strings.ToLower(p.Comm)
		for n := range m.names {
			if comm == truncComm(n) || comm == truncComm(n+".exe") {
				return true
			}
		}
	}
	return false
}

func (m *Matcher) matchCandidate(cand string) bool {
	comps := pathComponents(cand)
	if len(comps) == 0 {
		return false
	}
	if _, ok := m.names[normalizeName(comps[len(comps)-1])]; ok {
		return true
	}
	for _, spec := range m.paths {
		if pathSuffixMatch(spec, comps) {
			return true
		}
	}
	return false
}

// candidates lists the executable paths a process is "running": its exe link, argv[0], and,
// for interpreters (bash wrapper scripts, python launchers), the script argument.
func candidates(p Process) []string {
	out := make([]string, 0, 3)
	if p.Exe != "" {
		out = append(out, p.Exe)
	}
	if len(p.Argv) == 0 {
		return out
	}
	out = append(out, p.Argv[0])
	interp := isInterpreter(p.Argv[0]) || (p.Exe != "" && isInterpreter(p.Exe))
	if !interp {
		return out
	}
	for _, a := range p.Argv[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		out = append(out, a)
		break
	}
	return out
}

func isInterpreter(path string) bool {
	b := strings.ToLower(baseName(path))
	switch b {
	case "sh", "bash", "dash", "zsh", "ksh", "fish", "env", "perl":
		return true
	}
	return strings.HasPrefix(b, "python")
}

// pathSuffixMatch reports whether cand's components are a suffix of spec's, needing at least
// the file name plus one directory so a same-named executable elsewhere is not captured.
func pathSuffixMatch(spec, cand []string) bool {
	if len(cand) < 2 || len(cand) > len(spec) {
		return false
	}
	off := len(spec) - len(cand)
	for i := range cand {
		if spec[off+i] != cand[i] {
			return false
		}
	}
	return true
}

// pathComponents splits a Linux or Windows path into lower-cased components, dropping drive
// letters ("d:"), "." and empty parts.
func pathComponents(p string) []string {
	if p == "" {
		return nil
	}
	parts := strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' })
	out := make([]string, 0, len(parts))
	for i, part := range parts {
		if part == "." {
			continue
		}
		if i == 0 && len(part) == 2 && part[1] == ':' {
			continue
		}
		out = append(out, strings.ToLower(part))
	}
	return out
}

func baseName(p string) string {
	comps := strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' })
	if len(comps) == 0 {
		return ""
	}
	return filepath.Clean(comps[len(comps)-1])
}

// normalizeName lower-cases and strips ".exe", so "cs2.exe" also matches the native "cs2".
func normalizeName(n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	return strings.TrimSuffix(n, ".exe")
}

func truncComm(n string) string {
	if len(n) > commLen {
		return n[:commLen]
	}
	return n
}
