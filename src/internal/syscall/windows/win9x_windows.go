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
	procGCA    = win9xK32.NewProc("GetComputerNameA") // fork#23, see win9xGetComputerName
	procGFS    = win9xK32.NewProc("GetFileSize")      // fork#24, see win9xGetFileSize
)

// win9xGetFileSize: ANSI-era fallback for GetFileSizeEx (fork#24).
// GetFileSizeEx measured MISS on our Win98 SE guest; GetFileSize measured HIT.
// The generated wrapper resolves it via LazyProc.Addr(), which panics on a
// missing export, so any non-blocking FD.Seek(io.SeekEnd, ...) in internal/poll
// would have killed the process once fork#24 cleared the SeekStart path.
//
//	DWORD GetFileSize(HANDLE, LPDWORD lpFileSizeHigh)
//
// returns the low dword and the high dword by pointer, using 0xFFFFFFFF as the
// failure marker (GetLastError disambiguates, exactly as with SetFilePointer).
// Edge case accepted deliberately: a file whose size is exactly 0xFFFFFFFF with
// high==0 is indistinguishable from failure by the API itself; on Win9x's FAT32
// (4 GiB file limit) that value is unreachable in practice.
func win9xGetFileSize(handle syscall.Handle, size *int64) (err error) {
	var high uint32
	// SyscallN (returns a comparable Errno) rather than proc.Call, whose error
	// is always non-nil and so cannot be used for this failure test -- see the
	// note in syscall's win9xSetFilePointerEx.
	r, _, e1 := syscall.SyscallN(procGFS.Addr(),
		uintptr(handle), uintptr(unsafe.Pointer(&high)))
	if uint32(r) == 0xFFFFFFFF && e1 != 0 {
		return errnoErr(e1)
	}
	*size = int64(high)<<32 | int64(uint32(r))
	return nil
}

// win9xGetComputerName: ANSI fallback for GetComputerNameExW (fork#23).
//
// GetComputerNameExW does not exist on Win9x at all -- GetComputerNameExA and
// GetComputerNameExW both measured MISS on our Win98 SE guest (T26 matrix,
// docs/11), while GetComputerNameA measured HIT. The generated wrapper resolves
// the proc with LazyProc.Addr(), which *panics* on a missing export, so
// os.Hostname() killed the process outright (observed 2026-12-06: "panic:
// Failed to find GetComputerNameExW procedure in kernel32.dll: winapi error
// #127"). That blocks tsnet: tailscale.com/hostinfo calls os.Hostname().
//
// Semantic note: 9x has no per-interface DNS name, so every ComputerName*
// format the caller can ask for maps to the single NetBIOS machine name.
// On a workgroup machine that is the same string the TCP/IP stack advertises,
// which is the right answer for us; it is an approximation, not a translation.
//
// Contract preserved from the real GetComputerNameEx: on success *n is the
// number of characters written *excluding* the NUL (os.hostname does
// UTF16ToString(b[:n])), and a too-small buffer yields ERROR_MORE_DATA with
// *n set to the required size including the NUL.
func win9xGetComputerName(nameformat uint32, buf *uint16, n *uint32) (err error) {
	ansi := make([]byte, 256) // >> MAX_COMPUTERNAME_LENGTH on any 9x
	cb := uint32(len(ansi) - 1)
	r, _, e1 := procGCA.Call(uintptr(unsafe.Pointer(&ansi[0])), uintptr(unsafe.Pointer(&cb)))
	if r == 0 {
		return e1
	}
	// cb = characters stored, excluding the terminating NUL.
	w, _, _ := procMBtoWC.Call(0, 0,
		uintptr(unsafe.Pointer(&ansi[0])), uintptr(cb),
		uintptr(unsafe.Pointer(buf)), uintptr(*n))
	if w == 0 {
		// Buffer too small: report the needed size, matching the W contract.
		need, _, _ := procMBtoWC.Call(0, 0,
			uintptr(unsafe.Pointer(&ansi[0])), uintptr(cb), 0, 0)
		*n = uint32(need) + 1
		return syscall.ERROR_MORE_DATA
	}
	*n = uint32(w)
	return nil
}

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
