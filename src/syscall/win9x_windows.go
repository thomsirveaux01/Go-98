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
	win9xKernel32   = NewLazyDLL("kernel32.dll")
	procWCtoMBWin9x = win9xKernel32.NewProc("WideCharToMultiByte")
	procMBtoWCWin9x = win9xKernel32.NewProc("MultiByteToWideChar")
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

// win9xUTF16ToANSIOpt is win9xUTF16ToANSI with NULL accepted, returning (nil, nil).
//
// Several Win32 APIs give NULL a MEANING instead of treating it as an error, and a
// shim that turns NULL into a conversion failure changes what the call means:
// CreateProcess's lpApplicationName, lpCommandLine and lpCurrentDirectory may all
// be NULL ("work the program out from the command line", "start in the caller's
// directory"), and RegSetValueEx's lpValueName NULL means the key's default value.
// Every name conversion in these shims goes through this one so NULL keeps meaning
// what the caller intended.
func win9xUTF16ToANSIOpt(s *uint16) (*byte, error) {
	if s == nil {
		return nil, nil
	}
	return win9xUTF16ToANSI(s)
}

// win9xUTF16ToANSISlice is win9xUTF16ToANSI returned as a slice WITH its
// terminating NUL, for callers that concatenate several of them -- an environment
// block is exactly a run of NUL-terminated strings. The length is found by scanning
// for the NUL because the conversion returns a pointer, whose length Go cannot see.
func win9xUTF16ToANSISlice(s *uint16) ([]byte, error) {
	p, err := win9xUTF16ToANSI(s)
	if err != nil {
		return nil, err
	}
	n := 0
	for *(*byte)(unsafe.Add(unsafe.Pointer(p), n)) != 0 {
		n++
	}
	return unsafe.Slice(p, n+1), nil // +1 keeps the NUL itself
}

// win9xANSIToUTF16 converts a NUL-terminated ANSI (CP_ACP) string into dst, a
// UTF-16 buffer of dstChars uint16s. Returns the number of wide characters
// written EXCLUDING the terminating NUL, or 0 if the buffer is too small or the
// input is empty.
//
// The EXCLUDING-NUL half is the part not to "simplify". Every caller of this
// helper stands in for a W API that reports characters excluding the NUL
// (GetCurrentDirectoryW, GetTempPathW, GetEnvironmentVariableW, and the
// FindFirstFileA name fields). Passing cchMultiByte = -1 -- which an earlier
// version of this function did -- makes MultiByteToWideChar include the NUL in
// its return value: Microsoft says so outright, "if this parameter is -1, the
// function processes the entire input string, including the terminating null
// character ... and the length returned by the function includes this
// character." The inflated count was invisible only because each caller feeds
// the result to UTF16ToString, which truncates at the first NUL, and it is
// precisely what hid the win9xGetEnvironmentVariable buffer bug.
func win9xANSIToUTF16(ansi *byte, dst *uint16, dstChars uint32) uint32 {
	if dstChars < 2 || dst == nil || ansi == nil {
		return 0
	}
	// Measure, then pass an EXPLICIT length so the return value is in the unit
	// the callers expect and the NUL is ours to place. The indexing is through
	// unsafe because `ansi` is a *byte, not a slice: this is strlen over a
	// NUL-terminated C string, which is the contract of every caller.
	n := 0
	for *(*byte)(unsafe.Add(unsafe.Pointer(ansi), n)) != 0 {
		n++
	}
	if n == 0 || uint32(n)+1 > dstChars {
		return 0
	}
	w, _, _ := procMBtoWCWin9x.Call(0, 0,
		uintptr(unsafe.Pointer(ansi)), uintptr(n),
		uintptr(unsafe.Pointer(dst)), uintptr(dstChars))
	if w == 0 {
		return 0
	}
	*(*uint16)(unsafe.Add(unsafe.Pointer(dst), w*2)) = 0
	return uint32(w)
}
