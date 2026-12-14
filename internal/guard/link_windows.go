//go:build windows

package guard

import (
	"io/fs"
	"os"
)

// isLinkPath reports whether p is a symlink or a directory junction. Go does
// not set ModeSymlink for NTFS junctions, but os.Readlink resolves them.
func isLinkPath(p string, info fs.FileInfo) bool {
	if info.Mode()&fs.ModeSymlink != 0 {
		return true
	}
	_, err := os.Readlink(p)
	return err == nil
}
