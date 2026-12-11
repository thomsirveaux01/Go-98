// Copyright 2025 The win98se-fork authors.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package syscall

// win98-fork: ANSI fallbacks for the *W stubs that fail on Win9x
// (see win9x_windows.go for measurements). Dispatch happens inside the
// zsyscall_windows.go wrappers (fork edit; do not regenerate that file
// without re-applying the win98-fork dispatch blocks).

import "unsafe"

var (
	procCreateFileAWin9x             = win9xKernel32.NewProc("CreateFileA")
	procGetCurrentDirectoryAWin9x    = win9xKernel32.NewProc("GetCurrentDirectoryA")
	procSetCurrentDirectoryAWin9x    = win9xKernel32.NewProc("SetCurrentDirectoryA")
	procCreateDirectoryAWin9x        = win9xKernel32.NewProc("CreateDirectoryA")
	procRemoveDirectoryAWin9x        = win9xKernel32.NewProc("RemoveDirectoryA")
	procDeleteFileAWin9x             = win9xKernel32.NewProc("DeleteFileA")
	procMoveFileAWin9x               = win9xKernel32.NewProc("MoveFileA")
	procGetFileAttributesAWin9x      = win9xKernel32.NewProc("GetFileAttributesA")
	procGetFileAttributesExAWin9x    = win9xKernel32.NewProc("GetFileAttributesExA")
	procGetTempPathAWin9x            = win9xKernel32.NewProc("GetTempPathA")
	procGetEnvironmentVariableAWin9x = win9xKernel32.NewProc("GetEnvironmentVariableA")
	procSetEnvironmentVariableAWin9x = win9xKernel32.NewProc("SetEnvironmentVariableA") // fork#30
	procGetEnvironmentStringsAWin9x  = win9xKernel32.NewProc("GetEnvironmentStringsA")
	procSetFilePointerWin9x          = win9xKernel32.NewProc("SetFilePointer") // fork#24
	procSetEndOfFileWin9x            = win9xKernel32.NewProc("SetEndOfFile")   // fork#26
)

// win9xSetFilePointerEx: SetFilePointerEx is NT-only -- measured MISS on our
// Win98 SE guest, while SetFilePointer measured HIT (T26 matrix, docs/11).
// procSetFilePointerEx is resolved with LazyProc.Addr() in syscall_windows.go,
// which panics on a missing export, so os.File.Seek killed the process: seen
// 2026-12-06 inside tsnet.Start() (filch/logpolicy seeking a log file) as
// "panic: Failed to find SetFilePointerEx procedure in kernel32.dll: winapi
// error #127".
//
// Emulating the Ex contract with the legacy call:
//
//	DWORD SetFilePointer(HANDLE, LONG low, PLONG high, DWORD moveMethod)
//
// returns the low 32 bits of the new position, stores the high 32 bits through
// lpDistanceToMoveHigh, and returns 0xFFFFFFFF on failure (GetLastError then
// disambiguates -- a legitimate position can also have all-ones low bits, which
// is why e1 must be non-zero before we call it an error).
func win9xSetFilePointerEx(handle Handle, distToMove int64, newFilePointer *int64, whence uint32) error {
	low := int32(uint32(uint64(distToMove) & 0xFFFFFFFF))
	// lpDistanceToMoveHigh is ONE in/out parameter: high bits of the seek
	// distance going in, high bits of the resulting position coming out. Using
	// separate in and out variables (as a first draft here did) would silently
	// seek to the wrong place for any offset >= 4 GiB.
	high := int32(uint64(distToMove) >> 32)
	// SyscallN rather than proc.Call on purpose: Proc.Call's error is *always*
	// non-nil (it boxes GetLastError -- its own doc says "Callers must inspect
	// the primary return value ... before consulting the error"), so an
	// `err != nil` test would report failure on every successful seek. SyscallN
	// returns a comparable Errno, which the 0xFFFFFFFF/GetLastError
	// disambiguation below needs.
	r, _, e1 := SyscallN(procSetFilePointerWin9x.Addr(),
		uintptr(handle), uintptr(low),
		uintptr(unsafe.Pointer(&high)), uintptr(whence))
	if uint32(r) == 0xFFFFFFFF && e1 != 0 {
		return errnoErr(e1)
	}
	if newFilePointer != nil {
		// File positions are never negative, so reading the high dword back as
		// unsigned is correct (sign-extension would only matter above 2^63).
		*newFilePointer = int64(*(*uint32)(unsafe.Pointer(&high)))<<32 | int64(uint32(r))
	}
	return nil
}

// win9xSetEndOfFile: SetEndOfFile is the classic Win9x truncate primitive and
// measured HIT on our guest, while SetFileInformationByHandle -- what the NT
// Ftruncate path uses -- measured MISS. Observed in-guest 2026-12-06 as
// "panic: Failed to find SetFileInformationByHandle procedure in kernel32.dll"
// from os.File.Truncate during logtail/filch log rotation (fork#26).
func win9xSetEndOfFile(fd Handle) error {
	r, _, e1 := SyscallN(procSetEndOfFileWin9x.Addr(), uintptr(fd))
	if r == 0 {
		return errnoErr(e1)
	}
	return nil
}

// win9xFtruncate emulates truncate on Win9x.
//
// SetEndOfFile takes no size: it sets the file size to the CURRENT file
// pointer. So the position must be moved to `length`, truncated, and then
// RESTORED. Without the restore the handle is left sitting at the old size, and
// the caller that surfaced this (logtail/filch.rotateLocked) writes straight
// after truncating -- it would land in the wrong place.
func win9xFtruncate(fd Handle, length int64) error {
	if length < 0 {
		return EINVAL // package syscall has no Win32 ERROR_* names; EINVAL is the analogue
	}
	var cur, newPos int64
	if err := win9xSetFilePointerEx(fd, 0, &cur, FILE_CURRENT); err != nil {
		return err
	}
	if err := win9xSetFilePointerEx(fd, length, &newPos, FILE_BEGIN); err != nil {
		return err
	}
	if newPos != length {
		win9xSetFilePointerEx(fd, cur, nil, FILE_BEGIN) // best-effort restore
		return ENOSPC
	}
	err := win9xSetEndOfFile(fd)
	if rerr := win9xSetFilePointerEx(fd, cur, nil, FILE_BEGIN); rerr != nil && err == nil {
		return rerr
	}
	return err
}

func win9xCreateFile(name *uint16, access, mode uint32, sa *SecurityAttributes, createmode, attrs uint32, templatefile int32) (handle Handle, err error) {
	aName, cerr := win9xUTF16ToANSI(name)
	if cerr != nil {
		return InvalidHandle, cerr
	}
	r, _, e1 := procCreateFileAWin9x.Call(
		uintptr(unsafe.Pointer(aName)), uintptr(access), uintptr(mode),
		uintptr(unsafe.Pointer(sa)), uintptr(createmode), uintptr(attrs),
		uintptr(templatefile))
	if r == ^uintptr(0) {
		return InvalidHandle, e1
	}
	return Handle(r), nil
}

func win9xGetCurrentDirectory(buflen uint32, buf *uint16) (n uint32, err error) {
	ansiBuf := make([]byte, buflen+1)
	r, _, e1 := procGetCurrentDirectoryAWin9x.Call(uintptr(buflen), uintptr(unsafe.Pointer(&ansiBuf[0])))
	if r == 0 {
		return 0, e1
	}
	// r = chars copied (ANSI, no NUL). Convert into wide buf.
	n = win9xANSIToUTF16(&ansiBuf[0], buf, buflen)
	if n == 0 {
		return uint32(r), Errno(123) // ERROR_INVALID_NAME
	}
	return n, nil
}

func win9xSetCurrentDirectory(path *uint16) (err error) {
	aPath, cerr := win9xUTF16ToANSI(path)
	if cerr != nil {
		return cerr
	}
	r, _, e1 := procSetCurrentDirectoryAWin9x.Call(uintptr(unsafe.Pointer(aPath)))
	if r == 0 {
		return e1
	}
	return nil
}

func win9xCreateDirectory(path *uint16, sa *SecurityAttributes) (err error) {
	aPath, cerr := win9xUTF16ToANSI(path)
	if cerr != nil {
		return cerr
	}
	r, _, e1 := procCreateDirectoryAWin9x.Call(uintptr(unsafe.Pointer(aPath)), uintptr(unsafe.Pointer(sa)))
	if r == 0 {
		return e1
	}
	return nil
}

func win9xRemoveDirectory(path *uint16) (err error) {
	aPath, cerr := win9xUTF16ToANSI(path)
	if cerr != nil {
		return cerr
	}
	r, _, e1 := procRemoveDirectoryAWin9x.Call(uintptr(unsafe.Pointer(aPath)))
	if r == 0 {
		return e1
	}
	return nil
}

func win9xDeleteFile(path *uint16) (err error) {
	aPath, cerr := win9xUTF16ToANSI(path)
	if cerr != nil {
		return cerr
	}
	r, _, e1 := procDeleteFileAWin9x.Call(uintptr(unsafe.Pointer(aPath)))
	if r == 0 {
		return e1
	}
	return nil
}

func win9xMoveFile(from *uint16, to *uint16) (err error) {
	aFrom, cerr := win9xUTF16ToANSI(from)
	if cerr != nil {
		return cerr
	}
	aTo, cerr := win9xUTF16ToANSI(to)
	if cerr != nil {
		return cerr
	}
	r, _, e1 := procMoveFileAWin9x.Call(uintptr(unsafe.Pointer(aFrom)), uintptr(unsafe.Pointer(aTo)))
	if r == 0 {
		return e1
	}
	return nil
}

func win9xGetFileAttributes(name *uint16) (attrs uint32, err error) {
	aName, cerr := win9xUTF16ToANSI(name)
	if cerr != nil {
		return INVALID_FILE_ATTRIBUTES, cerr
	}
	r, _, e1 := procGetFileAttributesAWin9x.Call(uintptr(unsafe.Pointer(aName)))
	if r == ^uintptr(0) {
		return INVALID_FILE_ATTRIBUTES, e1
	}
	return uint32(r), nil
}

func win9xGetFileAttributesEx(name *uint16, info *byte) (err error) {
	aName, cerr := win9xUTF16ToANSI(name)
	if cerr != nil {
		return cerr
	}
	// WIN32_FILE_ATTRIBUTE_DATA has identical A/W layout (DWORDs+FILETIME).
	r, _, e1 := procGetFileAttributesExAWin9x.Call(uintptr(unsafe.Pointer(aName)), 0, uintptr(unsafe.Pointer(info)))
	if r == 0 {
		return e1
	}
	return nil
}

func win9xGetTempPath(buflen uint32, buf *uint16) (n uint32, err error) {
	ansiBuf := make([]byte, buflen+1)
	r, _, e1 := procGetTempPathAWin9x.Call(uintptr(buflen), uintptr(unsafe.Pointer(&ansiBuf[0])))
	if r == 0 {
		return 0, e1
	}
	n = win9xANSIToUTF16(&ansiBuf[0], buf, buflen)
	if n == 0 {
		return 0, Errno(123) // ERROR_INVALID_NAME
	}
	return n, nil
}

// win9xGetEnvironmentStrings builds a UTF-16 environment block
// ("A=B\x00C=D\x00\x00") from the ANSI block, LocalAlloc'd so the
// caller's FreeEnvironmentStrings (a no-op stub on 9x) cannot corrupt
// the Go heap. syscall.Environ() in this Go version calls
// GetEnvironmentStrings directly (NOT runtime.envs) — measured 2026-12-05.
func win9xGetEnvironmentStrings() (envs *uint16, err error) {
	blk, _, e1 := procGetEnvironmentStringsAWin9x.Call()
	if blk == 0 {
		return nil, e1
	}
	defer procFreeEnvironmentStringsAWin9x.Call(blk)
	ba := (*[1 << 20]byte)(unsafe.Pointer(blk))
	// Pass 1: total wide chars (incl. NULs) and end double-NUL.
	total := 0
	i := 0
	for {
		if ba[i] == 0 {
			break
		}
		j := i
		for ba[j] != 0 {
			j++
		}
		total += (j - i) + 1
		i = j + 1
	}
	total++ // final NUL
	if total >= 1<<20 {
		return nil, Errno(8)
	}
	// LocalAlloc so FreeEnvironmentStrings(W stub) cannot corrupt the heap.
	pLA := win9xKernel32.NewProc("LocalAlloc")
	pMem, _, e1 := pLA.Call(0x0040 /*LMEM_FIXED*/, uintptr(total*2), 0)
	if pMem == 0 {
		return nil, e1
	}
	wide := unsafe.Slice((*uint16)(unsafe.Pointer(pMem)), total)
	w := 0
	i = 0
	for {
		if ba[i] == 0 {
			break
		}
		j := i
		for ba[j] != 0 {
			j++
		}
		nb := append([]byte{}, (*[1 << 20]byte)(unsafe.Pointer(blk))[i:j]...)
		nb = append(nb, 0)
		n, _, _ := procMBtoWCWin9x.Call(0, 0, uintptr(unsafe.Pointer(&nb[0])), uintptr(len(nb)-1),
			uintptr(unsafe.Pointer(&wide[w])), uintptr(total-w))
		w += int(n)
		wide[w] = 0
		w++
		i = j + 1
	}
	wide[w] = 0
	return (*uint16)(unsafe.Pointer(pMem)), nil
}

var procFreeEnvironmentStringsAWin9x = win9xKernel32.NewProc("FreeEnvironmentStringsA")

func win9xGetEnvironmentVariable(name *uint16, buffer *uint16, size uint32) (n uint32, err error) {
	aName, cerr := win9xUTF16ToANSI(name)
	if cerr != nil {
		return 0, cerr
	}
	ansiBuf := make([]byte, size+1)
	r, _, e1 := procGetEnvironmentVariableAWin9x.Call(uintptr(unsafe.Pointer(aName)),
		uintptr(unsafe.Pointer(&ansiBuf[0])), uintptr(size))
	if r == 0 {
		return 0, e1
	}
	n = win9xANSIToUTF16(&ansiBuf[0], buffer, size)
	if n == 0 {
		return 0, Errno(234) // ERROR_MORE_DATA
	}
	return n, nil
}

// win9xSetEnvironmentVariable is the write half of the env pair above, and
// fork#30. SetEnvironmentVariableW is a #120 stub on Win9x -- measured
// 2026-12-11 on a Win98 SE guest, where os.Setenv returned
// "setenv: winapi error #120" -- while this guest's kernel32.dll export table
// (parsed with pefile, 745 exports, not a string scan) shows
// SetEnvironmentVariableA PRESENT. Present-and-stubbed versus present-and-
// working is the whole reason the export table gets checked and the API still
// gets measured.
//
// Without it a Go program on 9x can read its environment (fork#22 shimmed the
// read side) but can never change it, which is precisely why crypto/x509 could
// not be pointed at a PEM bundle of trust anchors: os.Setenv("SSL_CERT_FILE")
// failed, x509 saw no override, and the caller silently kept using an empty
// pool.
//
// BOOL SetEnvironmentVariableA(LPCSTR lpName, LPCSTR lpValue): non-zero on
// success. lpValue == NULL DELETES the variable, which is the contract
// syscall.Unsetenv depends on, because that is what it passes here.
//
// SyscallN, not Proc.Call: Call's error is always non-nil (it boxes
// GetLastError), so testing it would call every successful set a failure -- the
// same reason win9xSetFilePointerEx above uses SyscallN.
func win9xSetEnvironmentVariable(name *uint16, value *uint16) error {
	aName, cerr := win9xUTF16ToANSI(name)
	if cerr != nil {
		return cerr
	}
	var aValue *byte
	if value != nil {
		aValue, cerr = win9xUTF16ToANSI(value)
		if cerr != nil {
			return cerr
		}
	}
	r, _, e1 := SyscallN(procSetEnvironmentVariableAWin9x.Addr(),
		uintptr(unsafe.Pointer(aName)), uintptr(unsafe.Pointer(aValue)))
	if r == 0 {
		if e1 == 0 {
			// Never return a zero Errno through an error interface: a boxed
			// Errno(0) is NON-NIL, so the caller would report a failure that
			// did not happen. The API said no and did not set an error code;
			// say so with something that is genuinely an error.
			return EAGAIN
		}
		return e1
	}
	return nil
}
