//go:build !windows

package guard

import "io/fs"

// isLinkPath reports whether p is a symbolic link. WalkDir does not descend
// into symlinked directories on Unix, so mode inspection is sufficient.
func isLinkPath(p string, info fs.FileInfo) bool {
	return info.Mode()&fs.ModeSymlink != 0
}
