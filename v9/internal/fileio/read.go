package fileio

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// DefaultMaxFileSize is the default upper bound (16 MiB) for credential files.
const DefaultMaxFileSize int64 = 16 << 20

// ErrFileTooLarge is returned when a credential file exceeds its configured size cap.
var ErrFileTooLarge = errors.New("file exceeds maximum allowed size")

// ErrNotRegularFile is returned when a credential path does not refer to a regular file.
var ErrNotRegularFile = errors.New("path is not a regular file")

// ReadRegularFile opens path, verifies that it refers to a regular file, and
// reads at most maxBytes bytes.
func ReadRegularFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- path is an explicit caller/config credential file path.
	if err != nil {
		return nil, fmt.Errorf("open file: %w", err)
	}
	info, statErr := f.Stat()
	if statErr != nil {
		return nil, errors.Join(fmt.Errorf("stat file: %w", statErr), f.Close())
	}
	if !info.Mode().IsRegular() {
		return nil, errors.Join(fmt.Errorf("%w: %s", ErrNotRegularFile, path), f.Close())
	}
	data, readErr := ReadLimited(f, maxBytes)
	closeErr := f.Close()
	if readErr != nil {
		return nil, errors.Join(readErr, closeErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close file: %w", closeErr)
	}
	return data, nil
}

// ReadLimited reads at most maxBytes from r, returning ErrFileTooLarge if r
// contains more than maxBytes bytes.
func ReadLimited(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read bounded data: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w (%d bytes)", ErrFileTooLarge, maxBytes)
	}
	return data, nil
}
