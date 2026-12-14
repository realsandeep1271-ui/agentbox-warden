//go:build windows

package guard

import "syscall"

// linkCount returns the hard-link count for p using the Windows file index.
func linkCount(p string) (uint32, error) {
	pathp, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return 0, err
	}
	h, err := syscall.CreateFile(
		pathp,
		0,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(h)
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		return 0, err
	}
	return info.NumberOfLinks, nil
}
