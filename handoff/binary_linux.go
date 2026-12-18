package handoff

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ResolveBinary turns the path the process was started with into an absolute path, it must be called at
// startup before anything can chdir. /proc/self/exe is no good here, after a package upgrade it names the
// old, deleted, inode and the point of a handoff is to run the new one.
func ResolveBinary(arg0 string) (string, error) {
	if arg0 == "" {
		return "", errors.New("no binary path")
	}
	if filepath.Base(arg0) == arg0 {
		// Found on PATH
		p, err := lookPath(arg0)
		if err != nil {
			return "", err
		}
		arg0 = p
	}
	return filepath.Abs(arg0)
}

func lookPath(name string) (string, error) {
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found in PATH", name)
}

// CheckBinary refuses to exec a binary that someone other than us or root could have replaced: the file
// and every directory above it must be owned by root or our euid and must not be group or world writable.
// The new process is handed every session key we hold, so this is the trust boundary.
func CheckBinary(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("handoff binary %q is not an absolute path", path)
	}

	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("failed to resolve handoff binary: %w", err)
	}

	euid := uint32(os.Geteuid())
	check := func(p string, wantFile bool) error {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("%s: unable to read ownership", p)
		}
		if st.Uid != 0 && st.Uid != euid {
			return fmt.Errorf("%s is owned by uid %d, not root or %d", p, st.Uid, euid)
		}
		if wantFile {
			if !fi.Mode().IsRegular() {
				return fmt.Errorf("%s is not a regular file", p)
			}
			if fi.Mode().Perm()&0022 != 0 {
				return fmt.Errorf("%s is group or world writable", p)
			}
			if fi.Mode().Perm()&0100 == 0 {
				return fmt.Errorf("%s is not executable", p)
			}
			return nil
		}
		// A sticky directory (like /tmp) still lets anyone create files in it, but not replace ours, the file
		// itself was checked above. Anything else writable by others could have our binary swapped out.
		if fi.Mode().Perm()&0022 != 0 && fi.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("%s is group or world writable", p)
		}
		return nil
	}

	if err := check(real, true); err != nil {
		return fmt.Errorf("refusing handoff binary: %w", err)
	}
	for dir := filepath.Dir(real); ; dir = filepath.Dir(dir) {
		if err := check(dir, false); err != nil {
			return fmt.Errorf("refusing handoff binary: %w", err)
		}
		if dir == "/" {
			break
		}
	}
	return nil
}
