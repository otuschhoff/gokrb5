package fileio

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReadRegularFileAndLimited(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "cred.bin")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := ReadRegularFile(path, 16)
	if err != nil || string(got) != "hello" {
		t.Fatalf("ReadRegularFile = %q, %v; want hello, nil", got, err)
	}

	if _, err := ReadRegularFile(path, 4); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("ReadRegularFile(oversized) = %v; want ErrFileTooLarge", err)
	}

	if _, err := ReadRegularFile(dir, 16); !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("ReadRegularFile(dir) = %v; want ErrNotRegularFile", err)
	}

	if _, err := ReadLimited(bytes.NewReader([]byte("12345")), 4); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("ReadLimited(oversized) = %v; want ErrFileTooLarge", err)
	}
}
