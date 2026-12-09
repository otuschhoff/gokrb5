//go:build aix || darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd || solaris

package config

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadRejectsFIFOWithoutBlocking(t *testing.T) {
	t.Parallel()

	fifoPath := filepath.Join(t.TempDir(), "krb5.fifo")
	require.NoError(t, syscall.Mkfifo(fifoPath, 0o600))

	cfg, err := Load(fifoPath)
	assert.Nil(t, cfg)
	require.ErrorIs(t, err, ErrNotRegularFile)
}
