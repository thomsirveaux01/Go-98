// Copyright 2025 The win98se-fork authors.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package windows

// win98-fork: ANSI fallbacks for *W stubs that fail on Win9x
// (GetModuleFileNameW -> errno 120 measured on Win98 SE guest
// 2026-12-05; os.Executable dead as a result).

import (
	"syscall"
	"unsafe"
)

var (
	win9xK32   = syscall.NewLazyDLL("kernel32.dll")
	procGMFNA  = win9xK32.NewProc("GetModuleFileNameA")
	procMBtoWC = win9xK32.NewProc("MultiByteToWideChar")
	procMFEA   = win9xK32.NewProc("MoveFileExA")
	procMFA    = win9xK32.NewProc("MoveFileA")
	procWCtoMB = win9xK32.NewProc("WideCharToMultiByte")
)

func win9xUTF16ToANSI(s *uint16) (*byte, error) {
	n, _, e1 := procWCtoMB.Call(0, 0, uintptr(unsafe.Pointer(s)), ^uintptr(0), 0, 0, 0, 0)
	if n == 0 {
		return nil, e1
	}
	buf := make([]byte, n+1)
	n, _, e1 = procWCtoMB.Call(0, 0, uintptr(unsafe.Pointer(s)), ^uintptr(0),
		uintptr(unsafe.Pointer(&buf[0])), n, 0, 0)
	if n == 0 {
		return nil, e1
	}
	buf[n] = 0
	return &buf[0], nil
}

// win9xMoveFileEx: ANSI fallback for MoveFileExW (errno 120 on 9x,
// measured 2026-12-05; os.Rename dead as a result).
func win9xMoveFileEx(from *uint16, to *uint16, flags uint32) (err error) {
	aFrom, cerr := win9xUTF16ToANSI(from)
	if cerr != nil {
		return cerr
	}
	aTo, cerr := win9xUTF16ToANSI(to)
	if cerr != nil {
		return cerr
	}
	// MoveFileExA is itself an ERROR_CALL_NOT_IMPLEMENTED stub on 98 SE
	// (measured 2026-12-05). Use MoveFileA; emulate REPLACE_EXISTING (1)
	// by deleting an existing target first.
	if flags&1 != 0 { // MOVEFILE_REPLACE_EXISTING
		pDel := win9xK32.NewProc("DeleteFileA")
		pDel.Call(uintptr(unsafe.Pointer(aTo)))
	}
	r, _, e1 := procMFA.Call(uintptr(unsafe.Pointer(aFrom)), uintptr(unsafe.Pointer(aTo)))
	if r == 0 {
		return e1
	}
	return nil
}

func win9xGetModuleFileName(module syscall.Handle, fn *uint16, length uint32) (n uint32, err error) {
	ansi := make([]byte, length+1)
	r, _, e1 := procGMFNA.Call(uintptr(module), uintptr(unsafe.Pointer(&ansi[0])), uintptr(length))
	if r == 0 {
		return 0, e1
	}
	w, _, e1 := procMBtoWC.Call(0, 0, uintptr(unsafe.Pointer(&ansi[0])), ^uintptr(0),
		uintptr(unsafe.Pointer(fn)), uintptr(length))
	if w == 0 || w >= uintptr(length) {
		return 0, e1
	}
	*(*uint16)(unsafe.Add(unsafe.Pointer(fn), w*2)) = 0
	return uint32(w), nil
}
