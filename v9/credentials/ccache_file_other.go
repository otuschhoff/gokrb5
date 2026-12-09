//go:build !aix && !darwin && !dragonfly && !freebsd && !illumos && !linux && !netbsd && !openbsd && !solaris
// +build !aix,!darwin,!dragonfly,!freebsd,!illumos,!linux,!netbsd,!openbsd,!solaris

package credentials

import (
	"os/user"
	"strings"
)

func currentCacheUIDs() (string, string) {
	current, err := user.Current()
	if err != nil {
		return "", ""
	}
	if isNonNegativeNumericID(current.Uid) {
		return current.Uid, current.Uid
	}
	// On Windows, user.Current().Uid is a SID (e.g. "S-1-5-21-...-1001");
	// use the trailing numeric RID component when present.
	if strings.HasPrefix(current.Uid, "S-") {
		if idx := strings.LastIndexByte(current.Uid, '-'); idx >= 0 {
			if rid := current.Uid[idx+1:]; isNonNegativeNumericID(rid) {
				return rid, rid
			}
		}
	}
	return "", ""
}
