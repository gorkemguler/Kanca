package mcp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/gorkemguler/kanca/internal/safefile"
)

// DefaultAddr is where the endpoint listens; loopback only.
const DefaultAddr = "127.0.0.1:8765"

// Config is persisted in <dir>/mcp.json (mode 0600) so clients keep working
// across restarts and the stdio bridge can find the endpoint.
type Config struct {
	Enabled bool   `json:"enabled"`
	Level   string `json:"level"`
	Mask    bool   `json:"mask"`
	Addr    string `json:"addr"`
	Token   string `json:"token"`
	// AllowDelete lets assistants send DELETE requests (and active-scan a
	// captured DELETE). It is off by default because each probe repeats the
	// deletion.
	AllowDelete bool `json:"allowDelete"`
}

func configPath(dir string) string { return filepath.Join(dir, "mcp.json") }

// LoadConfig reads the config, filling defaults (off, read-write, masking on,
// a fresh token) for anything missing.
func LoadConfig(dir string) (Config, error) {
	c := Config{Level: LevelReadWrite, Mask: true, Addr: DefaultAddr}
	data, err := os.ReadFile(configPath(dir))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return c, err
	default:
		if err := json.Unmarshal(data, &c); err != nil {
			return c, err
		}
	}
	if c.Level != LevelRead && c.Level != LevelReadWrite {
		c.Level = LevelReadWrite
	}
	if c.Addr == "" {
		c.Addr = DefaultAddr
	}
	if c.Token == "" {
		tok, err := NewToken()
		if err != nil {
			return c, err
		}
		c.Token = tok
	}
	return c, nil
}

// SaveConfig writes the config readable by the current user only.
func SaveConfig(dir string, c Config) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return safefile.Write(configPath(dir), data)
}

// NewToken returns a random 256-bit bearer token. crypto/rand failures are
// returned instead of panicking so callers decide how to handle them.
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("mcp: random token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// URL is the endpoint clients connect to.
func (c Config) URL() string { return "http://" + c.Addr + "/mcp" }
