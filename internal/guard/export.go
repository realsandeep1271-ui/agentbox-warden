package guard

import "io/fs"

// IsLinkPath reports whether p is a symlink or (on Windows) a junction.
func IsLinkPath(p string, info fs.FileInfo) bool { return isLinkPath(p, info) }

// LinkCount returns the hard-link count for p.
func LinkCount(p string) (uint32, error) { return linkCount(p) }
