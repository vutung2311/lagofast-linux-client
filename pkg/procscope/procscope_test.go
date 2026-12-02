package procscope

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// wwmTree mirrors a real Lutris + umu + Proton launch of Where Winds Meet.
var wwmTree = []Process{
	{PID: 100, Comm: "python3", Exe: "/usr/bin/python3.13", Argv: []string{"python3", "/usr/share/lutris/bin/lutris-wrapper", "Where Winds Meet", "0", "0", "/home/u/wwm/wwm_launch_wrapper.sh", "--", "mangohud", "/usr/bin/umu-run", "/home/u/.wine/drive_d/Games/wwm/wwm_standard/Engine/Binaries/Win64r/wwm.exe"}},
	{PID: 101, Comm: "bash", Exe: "/usr/bin/bash", Argv: []string{"bash", "/home/u/wwm/wwm_launch_wrapper.sh", "--", "mangohud", "/usr/bin/umu-run", "D:\\Games\\wwm\\wwm.exe"}},
	{PID: 102, Comm: "alacritty", Exe: "/usr/bin/alacritty", Argv: []string{"alacritty", "-e", "latency_monitor", "--monitor-name", "wwm.exe"}},
	{PID: 103, Comm: "umu-run", Exe: "/usr/bin/python3.13", Argv: []string{"/usr/bin/python3", "/usr/bin/umu-run", "D:\\Games\\wwm\\wwm_standard\\Engine\\Binaries\\Win64r\\wwm.exe", "--launch-type=launcher"}},
	{PID: 104, Comm: "python3", Exe: "/usr/bin/python3.13", Argv: []string{"python3", "/home/u/.local/share/lutris/runners/wine/GE-Proton11/proton", "waitforexitandrun", "D:\\Games\\wwm\\wwm_standard\\Engine\\Binaries\\Win64r\\wwm.exe"}},
	{PID: 105, Comm: "start.exe", Exe: "/home/u/proton/files/lib/wine/i386-unix/wine64-preloader", Argv: []string{"start.exe", "/exec", "D:\\Games\\wwm\\wwm_standard\\Engine\\Binaries\\Win64r\\wwm.exe"}},
	{PID: 106, Comm: "wwm.exe", Exe: "/home/u/proton/files/lib/wine/i386-unix/wine64-preloader", Argv: []string{"D:\\Games\\wwm\\wwm_standard\\Engine\\Binaries\\Win64r\\wwm.exe", "--launch-type=launcher"}},
	{PID: 107, Comm: "Discord", Exe: "/opt/discord/Discord", Argv: []string{"/opt/discord/Discord"}},
}

func matchedPIDs(m *Matcher) []int {
	var out []int
	for _, p := range wwmTree {
		if m.Match(p) {
			out = append(out, p.PID)
		}
	}
	return out
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestMatcherProcNameMatchesOnlyTheWineGameProcess(t *testing.T) {
	got := matchedPIDs(NewMatcher([]string{"wwm.exe"}, nil))
	if !equalInts(got, []int{106}) {
		t.Fatalf("proc_name wwm.exe matched %v, want [106]", got)
	}
}

func TestMatcherLinuxPathIntoWinePrefixMatchesWindowsArgv(t *testing.T) {
	m := NewMatcher(nil, []string{"/home/u/.wine/drive_d/Games/wwm/wwm_standard/Engine/Binaries/Win64r/wwm.exe"})
	if got := matchedPIDs(m); !equalInts(got, []int{106}) {
		t.Fatalf("game path matched %v, want [106]", got)
	}
	// Same file name somewhere else must not match a path spec.
	other := Process{PID: 9, Argv: []string{"C:\\Other\\wwm.exe"}}
	if m.Match(other) {
		t.Fatal("path spec matched an unrelated wwm.exe")
	}
}

func TestMatcherLaunchScriptMatchesInterpreterArgument(t *testing.T) {
	m := NewMatcher(nil, []string{"/home/u/wwm/wwm_launch_wrapper.sh"})
	if got := matchedPIDs(m); !equalInts(got, []int{101}) {
		t.Fatalf("launch script matched %v, want [101]", got)
	}
}

func TestMatcherNativeNameAndCommTruncation(t *testing.T) {
	m := NewMatcher([]string{"cs2.exe; VALORANT-Win64-Shipping.exe"}, nil)
	if !m.Match(Process{Exe: "/games/cs2/linuxsteamrt64/cs2", Argv: []string{"/games/cs2/linuxsteamrt64/cs2"}}) {
		t.Fatal("native cs2 build not matched by cs2.exe")
	}
	if !m.Match(Process{Comm: "VALORANT-Win64-", Exe: "/x/wine64-preloader"}) {
		t.Fatal("15-char truncated comm not matched")
	}
	if m.Match(Process{Comm: "cs2-helper", Argv: []string{"cs2-helper"}}) {
		t.Fatal("unrelated process matched")
	}
}

func TestMatcherEmpty(t *testing.T) {
	if !NewMatcher([]string{" ", ";"}, []string{""}).Empty() {
		t.Fatal("expected empty matcher")
	}
}

func TestParseStatPPID(t *testing.T) {
	ppid, err := parseStatPPID([]byte("4242 (we ird) name)) S 77 4242 4242 0 -1"))
	if err != nil || ppid != 77 {
		t.Fatalf("ppid=%d err=%v, want 77", ppid, err)
	}
}

func writeFakeProc(t *testing.T, root string, p Process, cgroup string) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(p.PID))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"stat":    strconv.Itoa(p.PID) + " (" + p.Comm + ") S " + strconv.Itoa(p.PPID) + " 1 1 0",
		"comm":    p.Comm + "\n",
		"cmdline": strings.Join(p.Argv, "\x00") + "\x00",
		"cgroup":  "0::" + cgroup + "\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if p.Exe != "" {
		if err := os.Symlink(p.Exe, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestScoperMovesMatchAndDescendantsAndReleaseRestores(t *testing.T) {
	procRoot := t.TempDir()
	cgRoot := t.TempDir()
	origin := "/user.slice/app-lutris.service"
	for _, d := range []string{"", "user.slice/app-lutris.service"} {
		if err := os.MkdirAll(filepath.Join(cgRoot, d), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cgRoot, d, "cgroup.procs"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cgRoot, "cgroup.controllers"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	game := Process{PID: 50, PPID: 1, Comm: "wwm.exe", Exe: "/x/wine64-preloader", Argv: []string{"D:\\Games\\wwm.exe"}}
	child := Process{PID: 51, PPID: 50, Comm: "CrashReporter", Argv: []string{"C:\\cr.exe"}}
	discord := Process{PID: 60, PPID: 1, Comm: "Discord", Argv: []string{"/opt/discord/Discord"}}
	for _, p := range []Process{game, child, discord} {
		writeFakeProc(t, procRoot, p, origin)
	}

	cg := NewCgroup(cgRoot, "lagofast")
	if err := cg.Ensure(); err != nil {
		t.Fatal(err)
	}
	// A plain directory has no cgroup.procs; create it so writes land in a file.
	if err := os.WriteFile(filepath.Join(cg.Dir(), "cgroup.procs"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	s := &Scoper{Matcher: NewMatcher([]string{"wwm.exe"}, nil), Cgroup: cg, FS: ProcFS{Root: procRoot}}
	if moved := s.sweep(); moved != 1 {
		t.Fatalf("sweep moved %d matching processes, want 1", moved)
	}
	if again := s.sweep(); again != 0 {
		t.Fatalf("second sweep moved %d, want 0 while the move is pending", again)
	}
	raw, _ := os.ReadFile(filepath.Join(cg.Dir(), "cgroup.procs"))
	// The fake file is overwritten per write; the last write is the descendant.
	if string(raw) != "51" {
		t.Fatalf("last pid written to cgroup.procs = %q, want child 51", raw)
	}
	cg.mu.Lock()
	gotOrigin := cg.origins[50]
	cg.mu.Unlock()
	if gotOrigin != origin {
		t.Fatalf("origin of pid 50 = %q, want %q", gotOrigin, origin)
	}

	if err := os.WriteFile(filepath.Join(cg.Dir(), "cgroup.procs"), []byte("50\n51\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Release cannot rmdir a non-empty fake dir; only check that PIDs went back to the origin.
	_ = cg.Release()
	back, _ := os.ReadFile(filepath.Join(cgRoot, origin, "cgroup.procs"))
	if string(back) != "51" {
		t.Fatalf("origin cgroup.procs last write = %q, want 51", back)
	}
}

type fakeMover struct{ moves [][]MoveTarget }

func (f *fakeMover) RelPath() string                 { return "lagofast.slice" }
func (f *fakeMover) Ensure() error                   { return nil }
func (f *fakeMover) Release() error                  { return nil }
func (f *fakeMover) Move(targets []MoveTarget) error { f.moves = append(f.moves, targets); return nil }

func TestScoperSkipsProcessesAlreadyInSliceScopes(t *testing.T) {
	procRoot := t.TempDir()
	game := Process{PID: 70, PPID: 1, Comm: "wwm.exe", Argv: []string{"D:\\Games\\wwm.exe"}}
	writeFakeProc(t, procRoot, game, "/lagofast.slice/lagofast-game-70-1.scope")
	mover := &fakeMover{}
	s := &Scoper{Matcher: NewMatcher([]string{"wwm.exe"}, nil), Cgroup: mover, FS: ProcFS{Root: procRoot}}
	if s.sweep() != 0 || len(mover.moves) != 0 {
		t.Fatalf("process already inside the slice was moved again: %+v", mover.moves)
	}
	if !inCgroup("/lagofast.slice", "lagofast.slice") || inCgroup("/lagofast.slice.bak/x", "lagofast.slice") {
		t.Fatal("inCgroup prefix handling wrong")
	}
}

func TestParseProcEvents(t *testing.T) {
	ne := binary.NativeEndian
	msg := func(what, pid, tgid uint32) []byte {
		b := make([]byte, nlmsgHdrLen+cnMsgLen+16+24)
		ne.PutUint32(b[0:], uint32(len(b)))
		cn := b[nlmsgHdrLen:]
		ne.PutUint32(cn[0:], cnIdxProc)
		ne.PutUint32(cn[4:], cnValProc)
		ev := cn[cnMsgLen:]
		ne.PutUint32(ev[0:], what)
		ne.PutUint32(ev[16:], pid)
		ne.PutUint32(ev[20:], tgid)
		return b
	}
	var buf []byte
	buf = append(buf, msg(procEventExec, 10, 10)...)
	buf = append(buf, msg(procEventComm, 21, 20)...) // worker thread rename: ignored
	buf = append(buf, msg(procEventComm, 30, 30)...)
	buf = append(buf, msg(0x1, 40, 40)...) // fork: ignored
	got := parseProcEvents(buf, nil)
	if len(got) != 2 || got[0].TGID != 10 || got[1].TGID != 30 {
		t.Fatalf("events = %+v, want tgids [10 30]", got)
	}
}

func TestScoperMovesWineserverFromGameOrigin(t *testing.T) {
	procRoot := t.TempDir()
	lutris := "/user.slice/app-net.lutris.Lutris@1.service"
	ws := Process{PID: 80, PPID: 1, Comm: "wineserver", Exe: "/p/bin/wineserver", Argv: []string{"/p/bin/wineserver"}}
	otherWS := Process{PID: 81, PPID: 1, Comm: "wineserver", Exe: "/q/bin/wineserver", Argv: []string{"/q/bin/wineserver"}}
	game := Process{PID: 90, PPID: 1, Comm: "wwm.exe", Exe: "/p/wine64-preloader", Argv: []string{"D:\\Games\\wwm.exe"}}
	writeFakeProc(t, procRoot, ws, lutris)
	writeFakeProc(t, procRoot, otherWS, "/user.slice/app-steam.service")
	writeFakeProc(t, procRoot, game, lutris)

	mover := &fakeMover{}
	s := &Scoper{Matcher: NewMatcher([]string{"wwm.exe"}, nil), Cgroup: mover, FS: ProcFS{Root: procRoot}}
	if moved := s.sweep(); moved != 1 {
		t.Fatalf("sweep moved %d games, want 1", moved)
	}
	if len(mover.moves) != 1 {
		t.Fatalf("moves = %+v, want one batch", mover.moves)
	}
	var got []int
	for _, m := range mover.moves[0] {
		got = append(got, m.PID)
	}
	if !equalInts(got, []int{90, 80}) {
		t.Fatalf("moved %v, want game 90 then its wineserver 80 (not 81)", got)
	}

	// A wineserver restarted later in the game's origin cgroup follows the game.
	late := Process{PID: 82, PPID: 1, Comm: "wineserver", Exe: "/p/bin/wineserver", Argv: []string{"/p/bin/wineserver"}}
	writeFakeProc(t, procRoot, late, lutris)
	s.sweep()
	if len(mover.moves) != 2 || len(mover.moves[1]) != 1 || mover.moves[1][0].PID != 82 {
		t.Fatalf("late wineserver not moved alone: %+v", mover.moves)
	}
}

func TestScoperAdoptsGameCapturedEarlierAndMovesItsWineserver(t *testing.T) {
	procRoot := t.TempDir()
	lutris := "/user.slice/app-net.lutris.Lutris@2.service"
	launcher := Process{PID: 100, PPID: 1, Comm: "start.exe", Argv: []string{"start.exe", "/exec", "D:\\Games\\wwm.exe"}}
	ws := Process{PID: 101, PPID: 1, Comm: "wineserver", Argv: []string{"/p/bin/wineserver"}}
	game := Process{PID: 102, PPID: 100, Comm: "wwm.exe", Argv: []string{"D:\\Games\\wwm.exe"}}
	orphan := Process{PID: 103, PPID: 1, Comm: "wwm.exe", Argv: []string{"D:\\Games\\wwm.exe"}}
	writeFakeProc(t, procRoot, launcher, lutris)
	writeFakeProc(t, procRoot, ws, lutris)
	writeFakeProc(t, procRoot, game, "/lagofast.slice/lagofast-game-102-1.scope")
	writeFakeProc(t, procRoot, orphan, "/lagofast.slice/lagofast-game-103-1.scope")

	mover := &fakeMover{}
	s := &Scoper{Matcher: NewMatcher([]string{"wwm.exe"}, nil), Cgroup: mover, FS: ProcFS{Root: procRoot}}
	if moved := s.sweep(); moved != 0 {
		t.Fatalf("sweep reported %d new games, want 0 (both already captured)", moved)
	}
	if len(mover.moves) != 1 || len(mover.moves[0]) != 1 || mover.moves[0][0].PID != 101 {
		t.Fatalf("moves = %+v, want only wineserver 101", mover.moves)
	}
	s.sweep()
	if len(mover.moves) != 1 {
		t.Fatalf("second sweep moved again: %+v", mover.moves)
	}
}

func TestScoperDoesNotMoveWineserverChildTwice(t *testing.T) {
	procRoot := t.TempDir()
	origin := "/user.slice/app-x.scope"
	game := Process{PID: 120, PPID: 1, Comm: "wwm.exe", Argv: []string{"wwm.exe"}}
	ws := Process{PID: 121, PPID: 120, Comm: "wineserver", Argv: []string{"wineserver"}}
	writeFakeProc(t, procRoot, game, origin)
	writeFakeProc(t, procRoot, ws, origin)
	mover := &fakeMover{}
	s := &Scoper{Matcher: NewMatcher([]string{"wwm.exe"}, nil), Cgroup: mover, FS: ProcFS{Root: procRoot}}
	s.sweep()
	if len(mover.moves) != 1 || len(mover.moves[0]) != 2 {
		t.Fatalf("moves = %+v, want one batch of [120 121]", mover.moves)
	}
}
