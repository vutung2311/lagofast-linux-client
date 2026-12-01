package model

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveSessionReplacesLooseFileWith0600(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	path := filepath.Join(home, ConfigDirName, SessionFileName)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"token":"old"}`), 0644); err != nil {
		t.Fatal(err)
	}

	if err := SaveSession(&UserSession{Token: "new", UID: "u1"}); err != nil {
		t.Fatal(err)
	}

	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := st.Mode().Perm(); mode != 0600 {
		t.Fatalf("session mode = %o, want 600", mode)
	}
	got, err := readSessionFromFile(path)
	if err != nil || got.Token != "new" {
		t.Fatalf("read back %+v, %v; want token new", got, err)
	}
	if leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".session-*")); len(leftovers) != 0 {
		t.Fatalf("temp files left behind: %v", leftovers)
	}
}
