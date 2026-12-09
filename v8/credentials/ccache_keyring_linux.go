//go:build linux

package credentials

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"golang.org/x/sys/unix"
)

type linuxKeyringOps struct{}

func (linuxKeyringOps) anchorID(anchor keyringAnchor, uid int) (int, error) {
	switch anchor {
	case keyringAnchorThread:
		return unix.KEY_SPEC_THREAD_KEYRING, nil
	case keyringAnchorProcess:
		return unix.KEY_SPEC_PROCESS_KEYRING, nil
	case keyringAnchorSession, keyringAnchorLegacy:
		return unix.KEY_SPEC_SESSION_KEYRING, nil
	case keyringAnchorUser:
		return unix.KEY_SPEC_USER_KEYRING, nil
	case keyringAnchorPersistent:
		id, err := unix.KeyctlInt(unix.KEYCTL_GET_PERSISTENT, uid, unix.KEY_SPEC_PROCESS_KEYRING, 0, 0)
		if err != nil {
			return 0, mapKeyctlError("get persistent keyring", err)
		}
		return id, nil
	default:
		return 0, &InvalidCCachePathError{Reason: "unknown KEYRING anchor"}
	}
}

func (linuxKeyringOps) search(ringID int, keyType, description string) (int, error) {
	id, err := unix.KeyctlSearch(ringID, keyType, description, 0)
	if err != nil {
		return 0, mapKeyctlError("search keyring", err)
	}
	return id, nil
}

func (linuxKeyringOps) addKey(keyType, description string, payload []byte, ringID int) (int, error) {
	id, err := unix.AddKey(keyType, description, payload, ringID)
	if err != nil {
		return 0, mapKeyctlError("add key", err)
	}
	return id, nil
}

func (linuxKeyringOps) readKey(id int) ([]byte, error) {
	size, err := unix.KeyctlBuffer(unix.KEYCTL_READ, id, nil, 0)
	if err != nil {
		return nil, mapKeyctlError("size key payload", err)
	}
	if size == 0 {
		return nil, nil
	}
	buf := make([]byte, size)
	n, err := unix.KeyctlBuffer(unix.KEYCTL_READ, id, buf, 0)
	if err != nil {
		return nil, mapKeyctlError("read key payload", err)
	}
	if n > len(buf) {
		buf = make([]byte, n)
		n, err = unix.KeyctlBuffer(unix.KEYCTL_READ, id, buf, 0)
		if err != nil {
			return nil, mapKeyctlError("read key payload", err)
		}
	}
	return buf[:n], nil
}

func (o linuxKeyringOps) readKeyringChildren(ringID int) ([]int, error) {
	raw, err := o.readKey(ringID)
	if err != nil {
		return nil, err
	}
	if len(raw)%4 != 0 {
		return nil, errors.New("invalid Linux keyring child ID list length")
	}
	ids := make([]int, 0, len(raw)/4)
	for off := 0; off < len(raw); off += 4 {
		ids = append(ids, int(int32(binary.NativeEndian.Uint32(raw[off:off+4])))) // #nosec G115 -- Linux key_serial_t is int32.
	}
	return ids, nil
}

func (linuxKeyringOps) describe(id int) (string, string, error) {
	desc, err := unix.KeyctlString(unix.KEYCTL_DESCRIBE, id)
	if err != nil {
		return "", "", mapKeyctlError("describe key", err)
	}
	parts := strings.SplitN(desc, ";", 5)
	if len(parts) < 5 {
		return "", "", errors.New("malformed Linux key description")
	}
	return parts[0], parts[4], nil
}

func (linuxKeyringOps) unlink(id, ringID int) error {
	if _, err := unix.KeyctlInt(unix.KEYCTL_UNLINK, id, ringID, 0, 0); err != nil {
		return mapKeyctlError("unlink key", err)
	}
	return nil
}

func (linuxKeyringOps) clear(ringID int) error {
	if _, err := unix.KeyctlInt(unix.KEYCTL_CLEAR, ringID, 0, 0, 0); err != nil {
		return mapKeyctlError("clear keyring", err)
	}
	return nil
}

func mapKeyctlError(op string, err error) error {
	if errors.Is(err, unix.ENOKEY) || errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("%s: %w: %w", op, fs.ErrNotExist, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

func defaultKeyringStore() *keyringStore {
	ops := linuxKeyringOps{}
	return &keyringStore{reader: ops, writer: ops}
}

func loadKeyringCCache(residual string) (*CCache, error) {
	return defaultKeyringStore().load(residual)
}

func writeKeyringCCache(residual string, c *CCache) error {
	return defaultKeyringStore().write(residual, c)
}

func destroyKeyringCCache(residual string) error {
	return defaultKeyringStore().destroy(residual)
}

func listKeyringCCaches(residual string) ([]string, error) {
	return defaultKeyringStore().list(residual)
}
