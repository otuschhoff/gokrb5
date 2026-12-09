//go:build windows

package keytab

import (
	"fmt"
	"math"
	"os"
	"os/user"

	"golang.org/x/sys/windows"
)

func lockFile(f *os.File) error {
	var overlapped windows.Overlapped
	if err := windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK,
		0,
		math.MaxUint32,
		math.MaxUint32,
		&overlapped,
	); err != nil {
		return fmt.Errorf("lock keytab for append: %w", err)
	}
	return nil
}

func unlockFile(f *os.File) error {
	var overlapped windows.Overlapped
	if err := windows.UnlockFileEx(
		windows.Handle(f.Fd()),
		0,
		math.MaxUint32,
		math.MaxUint32,
		&overlapped,
	); err != nil {
		return fmt.Errorf("unlock keytab: %w", err)
	}
	return nil
}

func currentUIDs() (string, string) {
	if current, err := user.Current(); err == nil {
		return current.Uid, current.Gid
	}
	return "0", "0"
}
