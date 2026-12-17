package credentials

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/otuschhoff/gokrb5/v9/internal/fileio"
)

const (
	dirPrimaryFilename = "primary"
	dirMode            = 0o700
	maxDirPrimarySize  = 4096
)

func loadDirCCache(residual string) (*CCache, error) {
	if subPath, isSub := strings.CutPrefix(residual, ":"); isSub {
		c, err := loadFileCCache(subPath)
		if err != nil {
			return c, err
		}
		c.Path = CCacheSchemeDir + "::" + subPath
		return c, nil
	}
	primaryName, err := readDirPrimary(residual)
	if err != nil {
		return new(CCache), err
	}
	subPath := filepath.Join(residual, primaryName)
	c, err := loadFileCCache(subPath)
	if err != nil {
		return c, err
	}
	c.Path = CCacheSchemeDir + "::" + subPath
	return c, nil
}

func writeDirCCache(residual string, c *CCache) error {
	if subPath, isSub := strings.CutPrefix(residual, ":"); isSub {
		return writeDirSubsidiary(subPath, c)
	}
	if err := os.MkdirAll(residual, dirMode); err != nil {
		return fmt.Errorf("create DIR credential cache directory: %w", err)
	}
	primaryName, err := readDirPrimary(residual)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		primaryName, err = generateRandomCacheName()
		if err != nil {
			return err
		}
	}
	subPath := filepath.Join(residual, primaryName)
	if err := writeFileCCache(subPath, c); err != nil {
		return err
	}
	if err := writeDirPrimary(residual, primaryName); err != nil {
		return err
	}
	c.Path = CCacheSchemeDir + "::" + subPath
	return nil
}

func writeDirSubsidiary(subPath string, c *CCache) error {
	dir := filepath.Dir(subPath)
	base := filepath.Base(subPath)
	if !isSafeSingleFilename(base) {
		return &InvalidCCachePathError{Reason: "invalid DIR subsidiary cache filename"}
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return fmt.Errorf("create DIR credential cache directory: %w", err)
	}
	if err := writeFileCCache(subPath, c); err != nil {
		return err
	}
	if _, err := readDirPrimary(dir); errors.Is(err, fs.ErrNotExist) {
		if err := writeDirPrimary(dir, base); err != nil {
			return err
		}
	}
	c.Path = CCacheSchemeDir + "::" + subPath
	return nil
}

func destroyDirCCache(residual string) error {
	if subPath, isSub := strings.CutPrefix(residual, ":"); isSub {
		if err := os.Remove(subPath); err != nil {
			return fmt.Errorf("destroy DIR subsidiary credential cache: %w", err)
		}
		return nil
	}
	primaryName, err := readDirPrimary(residual)
	if err != nil {
		return err
	}
	subPath := filepath.Join(residual, primaryName)
	if err := os.Remove(subPath); err != nil {
		return fmt.Errorf("destroy DIR primary credential cache: %w", err)
	}
	return nil
}

func listDirCCachesContext(ctx context.Context, residual string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("list DIR credential caches cancelled: %w", err)
	}
	if subPath, isSub := strings.CutPrefix(residual, ":"); isSub {
		return listDirSubsidiary(subPath)
	}
	entries, err := os.ReadDir(residual)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read DIR credential cache directory: %w", err)
	}
	primaryName, _ := readDirPrimary(residual)
	return collectDirCacheNames(ctx, residual, entries, primaryName)
}

func listDirSubsidiary(subPath string) ([]string, error) {
	if _, err := os.Stat(subPath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat DIR subsidiary cache: %w", err)
	}
	return []string{CCacheSchemeDir + "::" + subPath}, nil
}

func collectDirCacheNames(
	ctx context.Context, dir string, entries []os.DirEntry, primaryName string,
) ([]string, error) {
	names := make([]string, 0, len(entries))
	var primaryFull string
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("list DIR credential caches cancelled: %w", err)
		}
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, randomCachePrefix) || !isSafeSingleFilename(name) {
			continue
		}
		full := CCacheSchemeDir + "::" + filepath.Join(dir, name)
		if name == primaryName {
			primaryFull = full
			continue
		}
		names = append(names, full)
	}
	slices.Sort(names)
	if primaryFull != "" {
		names = append(names, "")
		copy(names[1:], names)
		names[0] = primaryFull
	}
	return names, nil
}

// SwitchDirPrimary updates the primary subsidiary cache in a DIR collection
// (for example, dirName "DIR:/path/to/dir" and subsidiaryName "DIR::/path/to/dir/tkt123"
// or bare filename "tkt123").
func SwitchDirPrimary(dirName, subsidiaryName string) error {
	dirRef, err := ParseCCacheName(dirName)
	if err != nil {
		return err
	}
	if dirRef.Scheme != CCacheSchemeDir || strings.HasPrefix(dirRef.Residual, ":") {
		return &InvalidCCachePathError{Reason: "target must be a DIR collection path"}
	}
	base := subsidiaryName
	if strings.HasPrefix(strings.ToUpper(subsidiaryName), CCacheSchemeDir+"::") {
		subRef, parseErr := ParseCCacheName(subsidiaryName)
		if parseErr != nil {
			return parseErr
		}
		if filepath.Dir(subRef.Path) != dirRef.Path {
			return &InvalidCCachePathError{Reason: "subsidiary cache is outside target DIR collection"}
		}
		base = filepath.Base(subRef.Path)
	}
	if !isSafeSingleFilename(base) {
		return &InvalidCCachePathError{Reason: "invalid DIR primary filename"}
	}
	return writeDirPrimary(dirRef.Path, base)
}

func readDirPrimary(dir string) (string, error) {
	primaryPath := filepath.Join(dir, dirPrimaryFilename)
	fh, err := os.Open(primaryPath) // #nosec G304 -- path is derived from validated DIR collection path.
	if err != nil {
		return "", fmt.Errorf("read DIR primary file: %w", err)
	}
	data, readErr := io.ReadAll(io.LimitReader(fh, maxDirPrimarySize+1))
	closeErr := fh.Close()
	if readErr != nil {
		return "", fmt.Errorf("read DIR primary file: %w", readErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close DIR primary file: %w", closeErr)
	}
	if len(data) > maxDirPrimarySize {
		return "", &InvalidCCachePathError{Reason: "DIR primary file exceeds size limit"}
	}
	line, _, _ := strings.Cut(string(data), "\n")
	name := strings.TrimSpace(strings.TrimRight(line, "\r"))
	if !isSafeSingleFilename(name) {
		return "", &InvalidCCachePathError{Reason: "invalid DIR primary filename"}
	}
	return name, nil
}

func writeDirPrimary(dir, filename string) error {
	if !isSafeSingleFilename(filename) {
		return &InvalidCCachePathError{Reason: "invalid DIR primary filename"}
	}
	primaryPath := filepath.Join(dir, dirPrimaryFilename)
	if err := fileio.AtomicWrite(primaryPath, []byte(filename+"\n")); err != nil {
		return fmt.Errorf("write DIR primary file: %w", err)
	}
	return nil
}
