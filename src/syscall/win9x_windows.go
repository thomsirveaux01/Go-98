// Copyright 2025 The win98se-fork authors.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package syscall

// win98-fork: Win9x kernel32 exports many *W entry points as stubs that
// fail (measured on Win98 SE guest 2026-12-05: CreateFileW -> errno 6,
// GetModuleFileNameW -> errno 120, GetEnvironmentStringsW -> empty
// block). The A (ANSI) versions are the native ones on 9x. These helpers
// detect 9x and convert UTF-16 <-> ANSI (CP_ACP) so the wrappers in
// syscall_windows.go can fall back to the A APIs.
//
// Detection mirrors the x509 gate: GetVersionExA with the PLAIN
// OSVERSIONINFOA struct (the EX variant fails on 9x, measured),
// dwPlatformId == 1 (VER_PLATFORM_WIN32_WINDOWS).

import (
	"sync"
	"unsafe"
)

var (
	win9xOnce sync.Once
	win9xFlag bool
)

type win9xOSVersionInfoA struct {
	dwOSVersionInfoSize uint32
	dwMajorVersion      uint32
	dwMinorVersion      uint32
	dwBuildNumber       uint32
	dwPlatformId        uint32
	szCSDVersion        [128]byte
}

// isWin9x reports whether we are running on Windows 95/98/ME.
func isWin9x() bool {
	win9xOnce.Do(func() {
		kernel32 := NewLazyDLL("kernel32.dll")
		gve := kernel32.NewProc("GetVersionExA")
		var vi win9xOSVersionInfoA
		vi.dwOSVersionInfoSize = uint32(unsafe.Sizeof(vi))
		r, _, _ := gve.Call(uintptr(unsafe.Pointer(&vi)))
		win9xFlag = r != 0 && vi.dwPlatformId == 1
	})
	return win9xFlag
}

var (
	win9xKernel32    = NewLazyDLL("kernel32.dll")
	procWCtoMBWin9x  = win9xKernel32.NewProc("WideCharToMultiByte")
	procMBtoWCWin9x  = win9xKernel32.NewProc("MultiByteToWideChar")
)

// IsWin9x reports whether we are running on Windows 95/98/ME
// (exported for internal/syscall/windows win98-fork shims).
func IsWin9x() bool { return isWin9x() }

// win9xUTF16ToANSI converts a NUL-terminated UTF-16 string to a fresh
// NUL-terminated ANSI (CP_ACP) byte string.
func win9xUTF16ToANSI(s *uint16) (*byte, error) {
	// WideCharToMultiByte(CP_ACP, dwFlags, lpWideCharStr, cchWideChar,
	//                     lpMultiByteStr, cbMultiByte, lpDefaultChar, lpUsedDefaultChar)
	n, _, e1 := procWCtoMBWin9x.Call(0, 0,
		uintptr(unsafe.Pointer(s)), ^uintptr(0), 0, 0, 0, 0)
	if n == 0 {
		return nil, e1
	}
	buf := make([]byte, n+1)
	n, _, e1 = procWCtoMBWin9x.Call(0, 0,
		uintptr(unsafe.Pointer(s)), ^uintptr(0),
		uintptr(unsafe.Pointer(&buf[0])), n, 0, 0)
	if n == 0 {
		return nil, e1
	}
	buf[n] = 0
	return &buf[0], nil
}

// win9xANSIToUTF16 converts a NUL-terminated ANSI (CP_ACP) string into
// dst (UTF-16 buffer of dstChars uint16s). Writes at most dstChars-1
// wide chars plus a NUL. Returns the number of wide chars written
// (excluding NUL), or 0 on failure/truncation-needed.
func win9xANSIToUTF16(ansi *byte, dst *uint16, dstChars uint32) uint32 {
	if dstChars == 0 || dst == nil {
		return 0
	}
	n, _, _ := procMBtoWCWin9x.Call(0, 0,
		uintptr(unsafe.Pointer(ansi)), ^uintptr(0),
		uintptr(unsafe.Pointer(dst)), uintptr(dstChars))
	if n == 0 || n >= uintptr(dstChars) {
		return 0
	}
	*(*uint16)(unsafe.Add(unsafe.Pointer(dst), n*2)) = 0
	return uint32(n)
}
