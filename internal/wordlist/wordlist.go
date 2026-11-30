// Package wordlist stores named payload lists for Intruder. A handful of
// built-in lists ship with Kanca; the operator's own lists are saved to
// <dir>/wordlists.json. Built-ins are always present and read-only; a saved
// list with the same name as a built-in shadows it, and deleting that saved
// list brings the built-in back.
package wordlist

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Entry describes one list for the UI: its name, how many lines it holds, and
// whether it is a built-in (so the UI can mark it read-only).
type Entry struct {
	Name    string `json:"name"`
	Count   int    `json:"count"`
	BuiltIn bool   `json:"builtIn"`
}

// builtins are the lists that ship with Kanca. They are deliberately short and
// generic; the operator builds larger ones. Order within a list is preserved.
var builtins = []struct {
	name  string
	lines []string
}{
	{"Common parameters", []string{
		"id", "user", "username", "name", "q", "query", "search", "page", "p",
		"file", "path", "dir", "url", "uri", "redirect", "next", "return", "ref",
		"callback", "lang", "locale", "token", "key", "action", "cmd", "debug",
		"test", "admin", "role", "type", "sort", "order", "filter", "category",
	}},
	{"Common directories", []string{
		"admin", "login", "logout", "register", "api", "api/v1", "api/v2",
		"wp-admin", "wp-login.php", "administrator", "phpmyadmin", "dashboard",
		"config", "config.php", ".env", ".git/config", "backup", "backups",
		"uploads", "files", "static", "assets", "images", "js", "css", "test",
		"dev", "staging", "old", "tmp", "private", "internal", "server-status",
		"robots.txt", "sitemap.xml", ".well-known/security.txt",
	}},
	{"Fuzz: XSS probes", []string{
		`<script>alert(1)</script>`,
		`"><script>alert(1)</script>`,
		`'><img src=x onerror=alert(1)>`,
		`<img src=x onerror=alert(1)>`,
		`<svg onload=alert(1)>`,
		`javascript:alert(1)`,
		`"onmouseover="alert(1)`,
		`'"><svg/onload=alert(1)>`,
		`{{7*7}}`,
		`${7*7}`,
	}},
	{"Fuzz: SQLi probes", []string{
		`'`,
		`"`,
		`')`,
		`' OR '1'='1`,
		`' OR 1=1-- -`,
		`" OR "1"="1`,
		`1' ORDER BY 1-- -`,
		`1 AND 1=1`,
		`1 AND 1=2`,
	}},
	{"Fuzz: path traversal", []string{
		`../../../../etc/passwd`,
		`....//....//....//etc/passwd`,
		`..%2f..%2f..%2fetc%2fpasswd`,
		`../../../../windows/win.ini`,
		`..\..\..\..\windows\win.ini`,
		`/etc/passwd`,
	}},
	{"Common usernames", []string{
		"admin", "administrator", "root", "test", "guest", "user", "demo",
		"operator", "support", "info", "backup", "service",
	}},
}

// Store serves the built-in lists and the operator's saved lists, persisted to
// a JSON file. Its zero value is not usable; call New.
type Store struct {
	path string
	mu   sync.Mutex
	user map[string][]string
}

// New loads the store from <dir>/wordlists.json, starting empty when the file
// is absent. A malformed file is an error.
func New(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "wordlists.json"), user: map[string][]string{}}
	data, err := os.ReadFile(s.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(data, &s.user); err != nil {
			return nil, err
		}
		if s.user == nil {
			s.user = map[string][]string{}
		}
	}
	return s, nil
}

// List returns every list, built-ins and saved, sorted by name. A saved list
// shadows a built-in of the same name (and is no longer marked built-in).
func (s *Store) List() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()

	seen := map[string]Entry{}
	for _, b := range builtins {
		seen[b.name] = Entry{Name: b.name, Count: len(b.lines), BuiltIn: true}
	}
	for name, lines := range s.user {
		seen[name] = Entry{Name: name, Count: len(lines)}
	}
	out := make([]Entry, 0, len(seen))
	for _, e := range seen {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Get returns a list's lines. A saved list wins over a built-in of the same
// name. The second result is false when no list of that name exists.
func (s *Store) Get(name string) ([]string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if lines, ok := s.user[name]; ok {
		return append([]string(nil), lines...), true
	}
	for _, b := range builtins {
		if b.name == name {
			return append([]string(nil), b.lines...), true
		}
	}
	return nil, false
}

// Save stores a list under name, replacing any saved list of that name, and
// persists it. The name is trimmed. Lines are kept as given (a payload may
// carry leading spaces), but empty ones are dropped. An empty name, or a list
// with no non-empty lines, is rejected.
func (s *Store) Save(name string, lines []string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("wordlist: name is empty")
	}
	cleaned := make([]string, 0, len(lines))
	for _, l := range lines {
		if l != "" {
			cleaned = append(cleaned, l)
		}
	}
	if len(cleaned) == 0 {
		return errors.New("wordlist: no non-empty lines")
	}
	s.mu.Lock()
	s.user[name] = cleaned
	s.mu.Unlock()
	return s.persist()
}

// Delete removes a saved list and persists. A name that is only a built-in, or
// doesn't exist, is a no-op. Deleting a saved list that shadowed a built-in
// serves the built-in again.
func (s *Store) Delete(name string) error {
	s.mu.Lock()
	_, had := s.user[name]
	delete(s.user, name)
	s.mu.Unlock()
	if !had {
		return nil
	}
	return s.persist()
}

// persist writes the saved lists atomically, readable by the current user only.
func (s *Store) persist() error {
	s.mu.Lock()
	data, err := json.MarshalIndent(s.user, "", "  ")
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
