// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package windows

import (
	"syscall"
	"unsafe"
)

// IsNonblock returns whether the file descriptor fd is opened
// in non-blocking mode, that is, the [windows.O_FILE_FLAG_OVERLAPPED] flag
// was set when the file was opened.
func IsNonblock(fd syscall.Handle) (nonblocking bool, err error) {
	// win98se-fork: ntdll!NtQueryInformationFile does not exist on Win98,
	// and the generated LazyProc wrapper panics on a missing export
	// (measured 2026-12-05: os.NewFile -> IsNonblock panic killed T21
	// before it could write results). Probe with Find() (no panic) and
	// report "blocking" when unavailable — correct for this fork, where
	// every file handle is opened synchronously (no overlapped I/O).
	if err := procNtQueryInformationFile.Find(); err != nil {
		return false, nil
	}
	var info FILE_MODE_INFORMATION
	if err := NtQueryInformationFile(syscall.Handle(fd), &IO_STATUS_BLOCK{}, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), FileModeInformation); err != nil {
		return false, err
	}
	return info.Mode&(FILE_SYNCHRONOUS_IO_ALERT|FILE_SYNCHRONOUS_IO_NONALERT) == 0, nil
}
