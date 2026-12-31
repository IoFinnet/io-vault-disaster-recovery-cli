package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAppDirs(t *testing.T) {
	root := t.TempDir()
	program := filepath.Join(root, "bin", "electron.exe")
	app := filepath.Join(root, "app")
	script := filepath.Join(root, "scripts", "check.mjs")
	for _, dir := range []string{filepath.Dir(program), app, filepath.Dir(script)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(script, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{"no arguments", nil, []string{filepath.Dir(program)}},
		{"app folder", []string{app}, []string{filepath.Dir(program), app}},
		{"after flags", []string{"--no-stdio-init", app}, []string{filepath.Dir(program), app}},
		{"script", []string{"--no-stdio-init", script, "x"}, []string{filepath.Dir(program), filepath.Dir(script)}},
		{"missing", []string{filepath.Join(root, "missing"), app}, []string{filepath.Dir(program)}},
	} {
		got := appDirs(program, tc.args)
		if len(got) != len(tc.want) {
			t.Errorf("%s: appDirs = %q, want %q", tc.name, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s: appDirs = %q, want %q", tc.name, got, tc.want)
				break
			}
		}
	}
}

func TestAncestors(t *testing.T) {
	got := ancestors(`C:\Users\u\Documents`)
	want := []string{`C:\Users\u`, `C:\Users`, `C:\`}
	if len(got) != len(want) {
		t.Fatalf("ancestors = %q, want %q", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("ancestors = %q, want %q", got, want)
		}
	}
	if got := ancestors(`C:\`); len(got) != 1 || got[0] != `C:\` {
		t.Fatalf("ancestors of a root = %q", got)
	}
}

type failingWriter struct{ calls int }

func (f *failingWriter) Write([]byte) (int, error) {
	f.calls++
	return 0, os.ErrClosed
}

func TestDrainingWriter(t *testing.T) {
	fw := &failingWriter{}
	d := &drainingWriter{w: fw}
	for i := 0; i < 3; i++ {
		if n, err := d.Write([]byte("abc")); n != 3 || err != nil {
			t.Fatalf("Write = %d, %v; want 3, nil", n, err)
		}
	}
	if fw.calls != 1 {
		t.Fatalf("the failed writer was written %d times, want 1", fw.calls)
	}
}
