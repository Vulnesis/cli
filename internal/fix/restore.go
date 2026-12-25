package fix

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
)

// writeFile puts data at path so that the file holds either the old or the new text, never a
// part: it writes a file beside the target and renames it. A link stays a link.
func writeFile(path string, data []byte, mode os.FileMode) (err error) {
	path, err = target(path)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".vulnesis-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(f.Name())
		}
	}()
	_, werr := f.Write(data)
	if err = errors.Join(werr, f.Chmod(mode), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// rewrite replaces the text of a file and keeps its permission bits.
func rewrite(path string, data []byte) error {
	mode := os.FileMode(0o644)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	return writeFile(path, data, mode)
}

// target is the file that path names, through links, also when that file does not exist.
func target(path string) (string, error) {
	for range 40 {
		to, err := os.Readlink(path)
		if err != nil {
			return path, nil // not a link
		}
		if !filepath.IsAbs(to) {
			to = filepath.Join(filepath.Dir(path), to)
		}
		path = to
	}
	return "", &fs.PathError{Op: "open", Path: path, Err: errors.New("too many links")}
}

// userCacheDir is replaced in tests.
var userCacheDir = os.UserCacheDir

// keeper holds copies of files outside the project, for the user to look at.
type keeper struct {
	dir string
	n   int // each copy has its own folder, so that two names cannot meet
}

// keep stores data under name and says where. It tries the user's cache folder first and then
// the temporary folder, which is often another disk.
func (k *keeper) keep(name string, data []byte) (string, error) {
	if !filepath.IsLocal(name) {
		name = filepath.Base(name)
	}
	var errs []error
	cache, _ := userCacheDir()
	for _, base := range []string{cache, os.TempDir()} {
		if base == "" {
			continue
		}
		if k.dir == "" {
			if err := os.MkdirAll(base, 0o700); err != nil {
				errs = append(errs, err)
				continue
			}
			dir, err := os.MkdirTemp(base, "vulnesis-kept-*")
			if err != nil {
				errs = append(errs, err)
				continue
			}
			k.dir = dir
		}
		k.n++
		path := filepath.Join(k.dir, strconv.Itoa(k.n), name)
		err := os.MkdirAll(filepath.Dir(path), 0o700)
		if err == nil {
			err = os.WriteFile(path, data, 0o600)
		}
		if err == nil {
			return path, nil
		}
		errs = append(errs, err)
		k.dir = "" // try the next place
	}
	return "", errors.Join(errs...)
}
