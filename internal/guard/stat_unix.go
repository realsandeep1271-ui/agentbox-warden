//go:build !windows

package guard

import (
	"os"
	"syscall"
)

// linkCount returns the hard-link count for p.
func linkCount(p string) (uint32, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 1, nil
	}
	return uint32(st.Nlink), nil
}
