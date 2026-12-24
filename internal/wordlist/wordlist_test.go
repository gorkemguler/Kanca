package wordlist

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestBuiltinsPresentAndReadable(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, e := range s.List() {
		if e.Name == "Common parameters" {
			found = true
			if !e.BuiltIn || e.Count == 0 {
				t.Errorf("Common parameters: builtIn=%v count=%d", e.BuiltIn, e.Count)
			}
		}
	}
	if !found {
		t.Fatal("Common parameters built-in missing")
	}
	if lines, ok := s.Get("Common parameters"); !ok || len(lines) == 0 {
		t.Fatalf("Get built-in: ok=%v len=%d", ok, len(lines))
	}
}

func TestSaveGetDeletePersists(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	if err := s.Save(" mine ", []string{"a", "", " b", "c"}); err != nil {
		t.Fatal(err)
	}
	// A fresh store reads the saved list back: name trimmed, empties dropped,
	// leading spaces on payloads kept.
	s2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	lines, ok := s2.Get("mine")
	if !ok || len(lines) != 3 || lines[1] != " b" {
		t.Fatalf("reloaded list = %q (ok=%v)", lines, ok)
	}
	info, err := os.Stat(filepath.Join(dir, "wordlists.json"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("store file mode = %v, want 0600", info.Mode().Perm())
	}
	if err := s2.Delete("mine"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.Get("mine"); ok {
		t.Fatal("deleted list still present")
	}
	s3, _ := New(dir)
	if _, ok := s3.Get("mine"); ok {
		t.Fatal("deleted list came back after reload")
	}
}

func TestSavedShadowsBuiltinAndRestores(t *testing.T) {
	s, _ := New(t.TempDir())
	if err := s.Save("Common parameters", []string{"only-this"}); err != nil {
		t.Fatal(err)
	}
	if lines, _ := s.Get("Common parameters"); len(lines) != 1 || lines[0] != "only-this" {
		t.Fatalf("saved list should shadow the built-in, got %v", lines)
	}
	for _, e := range s.List() {
		if e.Name == "Common parameters" && e.BuiltIn {
			t.Error("a shadowed entry should no longer be marked built-in")
		}
	}
	if err := s.Delete("Common parameters"); err != nil {
		t.Fatal(err)
	}
	if lines, ok := s.Get("Common parameters"); !ok || len(lines) <= 1 {
		t.Fatalf("the built-in should return after delete, got %v (ok=%v)", lines, ok)
	}
}

func TestDeleteBuiltinIsNoop(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	if err := s.Delete("Common usernames"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Get("Common usernames"); !ok {
		t.Fatal("a built-in can't be deleted")
	}
	if _, err := os.Stat(filepath.Join(dir, "wordlists.json")); err == nil {
		t.Error("a no-op delete shouldn't create the store file")
	}
}

func TestSaveRejectsEmpty(t *testing.T) {
	s, _ := New(t.TempDir())
	if err := s.Save("  ", []string{"a"}); err == nil {
		t.Error("a blank name should be rejected")
	}
	if err := s.Save("x", []string{"", ""}); err == nil {
		t.Error("a list with no non-empty lines should be rejected")
	}
}

func TestNewRejectsMalformedFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "wordlists.json"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(dir); err == nil {
		t.Error("a malformed store file should be an error")
	}
}
