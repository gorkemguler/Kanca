// Package safefile writes files whole or not at all: a crash or a full disk
// leaves what was there before, never half of the new contents.
package safefile

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
)

// Write puts data in the file at path, readable by the current user only.
func Write(path string, data []byte) error {
	return WriteWith(path, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// WriteWith is Write for contents that write produces bit by bit. An error it
// returns leaves the file as it was.
func WriteWith(path string, write func(io.Writer) error) error {
	// Where path is a link, as in a folder of synchronised settings, it is the
	// file it points to that changes.
	if file, err := filepath.EvalSymlinks(path); err == nil {
		path = file
	}
	// A temporary file is created readable by the current user only.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".kanca-*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name()) // gone already after the rename
	}()
	w := bufio.NewWriterSize(tmp, 1<<20)
	if err := write(w); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
