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
	procCreateFileAWin9x            = win9xKernel32.NewProc("CreateFileA")
	procGetCurrentDirectoryAWin9x   = win9xKernel32.NewProc("GetCurrentDirectoryA")
	procSetCurrentDirectoryAWin9x   = win9xKernel32.NewProc("SetCurrentDirectoryA")
	procCreateDirectoryAWin9x       = win9xKernel32.NewProc("CreateDirectoryA")
	procRemoveDirectoryAWin9x       = win9xKernel32.NewProc("RemoveDirectoryA")
	procDeleteFileAWin9x            = win9xKernel32.NewProc("DeleteFileA")
	procMoveFileAWin9x              = win9xKernel32.NewProc("MoveFileA")
	procGetFileAttributesAWin9x     = win9xKernel32.NewProc("GetFileAttributesA")
	procGetFileAttributesExAWin9x   = win9xKernel32.NewProc("GetFileAttributesExA")
	procGetTempPathAWin9x           = win9xKernel32.NewProc("GetTempPathA")
	procGetEnvironmentVariableAWin9x = win9xKernel32.NewProc("GetEnvironmentVariableA")
	procGetEnvironmentStringsAWin9x  = win9xKernel32.NewProc("GetEnvironmentStringsA")
)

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
