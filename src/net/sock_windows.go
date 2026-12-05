// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package net

import (
	"os"
	"syscall"
)

func maxListenerBacklog() int {
	// When the socket backlog is SOMAXCONN, Windows will set the backlog to
	// "a reasonable maximum value".
	// See: https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-listen
	return syscall.SOMAXCONN
}

func sysSocket(family, sotype, proto int) (syscall.Handle, error) {
	// win98se-fork: WSASocketW with WSA_FLAG_NO_HANDLE_INHERIT is
	// Windows 7+ (returns WSAEINVAL=10022 on Win98; the W variant is an
	// ERROR_CALL_NOT_IMPLEMENTED stub there anyway). fork#20 sockets are
	// blocking + runtime-poller (no overlapped), so a plain socket()
	// with inheritance cleared manually is the equivalent.
	s, err := syscall.Socket(family, sotype, proto)
	if err != nil {
		return syscall.InvalidHandle, os.NewSyscallError("socket", err)
	}
	// Best-effort: keep sockets out of child processes (Win98 has no
	// atomic no-inherit flag; ignore failure).
	const handleFlagInherit = 0x00000001
	_ = syscall.SetHandleInformation(s, handleFlagInherit, 0)
	return s, nil
}
