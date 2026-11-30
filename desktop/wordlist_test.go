package main

import (
	"testing"

	"github.com/gorkemguler/kanca/internal/wordlist"
)

func TestWordlistBindings(t *testing.T) {
	wl, err := wordlist.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := &App{wordlists: wl}

	builtins := len(a.ListWordlists())
	if builtins == 0 {
		t.Fatal("expected the built-in wordlists")
	}
	entries, err := a.SaveWordlist("tokens", []string{"a", "b"})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != builtins+1 {
		t.Fatalf("after save: %d lists, want %d", len(entries), builtins+1)
	}
	lines, err := a.GetWordlist("tokens")
	if err != nil || len(lines) != 2 {
		t.Fatalf("GetWordlist = %v, %v", lines, err)
	}
	if _, err := a.GetWordlist("missing"); err == nil {
		t.Error("an unknown wordlist should be an error")
	}
	if _, err := a.SaveWordlist("", []string{"a"}); err == nil {
		t.Error("an empty name should be refused")
	}
	entries, err = a.DeleteWordlist("tokens")
	if err != nil || len(entries) != builtins {
		t.Fatalf("after delete: %d lists (err %v), want %d", len(entries), err, builtins)
	}
}
