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
	procFindFirstFileAWin9x          = win9xKernel32.NewProc("FindFirstFileA") // fork#31
	procFindNextFileAWin9x           = win9xKernel32.NewProc("FindNextFileA")  // fork#31
	procCancelIoWin9x                = win9xKernel32.NewProc("CancelIo")       // fork#32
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
	// A too-small buffer is NOT an error here: "If the buffer that is pointed to by
	// lpBuffer is not large enough, the return value specifies the required size of
	// the buffer, in characters, including the null-terminating character"
	// (MS Learn, GetCurrentDirectory). Returning an error -- which this shim used to
	// do -- breaks the size-probe idiom the documentation recommends (call with
	// (0, NULL), allocate, call again), and converting whatever the API left
	// untouched in the buffer would hand the caller garbage as if it were a path.
	//
	// Go's generated W wrapper for this call has no failretval, so the real path
	// never returns an error at all; the r == 0 branch below is this function's one
	// deliberate deviation, kept because a boxed errno tells a caller more than a
	// bare 0 does.
	var p *byte
	if buflen > 0 {
		ansiBuf := make([]byte, buflen+1)
		p = &ansiBuf[0]
	}
	r, _, e1 := procGetCurrentDirectoryAWin9x.Call(uintptr(buflen), uintptr(unsafe.Pointer(p)))
	if r == 0 {
		return 0, e1
	}
	if r > uintptr(buflen) {
		return uint32(r), nil // the required size; nothing was written
	}
	// r = chars copied (ANSI, no NUL). Convert into wide buf; the count carries over
	// unchanged because CP_ACP maps one byte to one character.
	n = win9xANSIToUTF16(p, buf, buflen)
	if n == 0 {
		return 0, Errno(123) // ERROR_INVALID_NAME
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
	// Same shape and the same mistake as win9xGetCurrentDirectory above, and
	// documented just as plainly: "If the return value is greater than
	// nBufferLength, the return value is the length, in TCHARs, of the buffer
	// required to hold the path" (MS Learn, GetTempPathW). Not an error, and nothing
	// was copied. The maximum possible return value is MAX_PATH+1 (261).
	var p *byte
	if buflen > 0 {
		ansiBuf := make([]byte, buflen+1)
		p = &ansiBuf[0]
	}
	r, _, e1 := procGetTempPathAWin9x.Call(uintptr(buflen), uintptr(unsafe.Pointer(p)))
	if r == 0 {
		return 0, e1
	}
	if r > uintptr(buflen) {
		return uint32(r), nil // the required size; nothing was written
	}
	n = win9xANSIToUTF16(p, buf, buflen)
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
	// Read into a buffer we own, sized in WIDE characters, not into the caller's
	// buffer at the caller's size. GetEnvironmentVariableA does not truncate: if
	// lpBuffer is too small it writes nothing and returns the required size, so
	// converting the caller's buffer after such a call yields an empty string and
	// no error. syscall.Getenv opens with 100 characters, so this silently read
	// every long variable (PATH among them) as empty. The ANSI form of a value
	// never needs more bytes than the wide form needs characters, so size*2 is
	// always enough for what will fit, and anything beyond it is reported.
	want := int(size)*2 + 2
	if want < 512 {
		want = 512
	}
	ansiBuf := make([]byte, want)
	// SyscallN, not proc.Call: LazyProc.Call's third return is an `error` that
	// boxes GetLastError, so `e1 == 0` below cannot compile and `e1 != nil` would
	// be wrong (a boxed Errno(0) in an interface is NON-NIL). SyscallN returns a
	// comparable Errno -- the same reason fork#30 next door uses it.
	r, _, e1 := SyscallN(procGetEnvironmentVariableAWin9x.Addr(),
		uintptr(unsafe.Pointer(aName)),
		uintptr(unsafe.Pointer(&ansiBuf[0])), uintptr(want))
	if r == 0 {
		// r == 0 means two different things and GetLastError tells them apart:
		// the variable does not exist (code set), or it exists and is empty
		// (code clear). Returning a boxed Errno(0) as an error would report the
		// second case as a failure, which is the trap rules.md warns about.
		if e1 == 0 {
			return 0, nil
		}
		return 0, e1
	}
	if int(r) >= want {
		// Larger than anything we can hold: hand back the required size with
		// ERROR_MORE_DATA, which is what GetEnvironmentVariableW does and what
		// makes syscall.Getenv allocate a bigger buffer and retry.
		return uint32(r), Errno(234)
	}
	n = win9xANSIToUTF16(&ansiBuf[0], buffer, size)
	if n == 0 {
		// Fits in ANSI but not in the caller's wide buffer. Report the size it
		// NEEDS, in wide characters INCLUDING the terminating NUL -- that is the
		// GetEnvironmentVariableW contract ("the required buffer size, including
		// the terminating null character"), and one ANSI byte is exactly one
		// UTF-16 unit in CP_ACP. Returning 0 here was fork#32's second defect:
		// syscall.Getenv's grow loop is
		//     if n <= uint32(len(b)) { return UTF16ToString(b[:n]), true }
		// so a 0 with ERROR_MORE_DATA satisfied the condition and os.Getenv came
		// back "" and found=true instead of growing the buffer. Measured on
		// ts98-dev 2026-12-11: a 300-character value read back len=0 while a
		// short value round-tripped fine, because the short path never leaves
		// this branch. r is the ANSI character count EXCLUDING the NUL, so the
		// wide requirement is r+1.
		return uint32(r) + 1, Errno(234) // ERROR_MORE_DATA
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

// ---- fork#32: CancelIoEx ---------------------------------------------------
//
// CancelIoEx is Vista+ and is NOT in Win98's kernel32. The generated wrapper
// resolves it with LazyProc.Addr(), which does not return an error, it PANICS:
//
//	panic: Failed to find CancelIoEx procedure in kernel32.dll: winapi error #127
//
// measured on `ts98-dev` 2026-12-11 in C:\THROW.TXT, from
// internal/poll.(*FD).Close -> syscall.CancelIoEx -> (*LazyProc).mustFind.
// The same shape as the SetFilePointerEx panic fixed by fork#24.
//
// What that means in practice: `internal/poll.(*FD).Close` calls CancelIoEx for
// every kindPipe handle, and os.Pipe is how os/exec builds stdout/stderr, so
// ANY os/exec call that captures a child's output died on the way out -- the
// panic fires in (*Cmd).Start's deferred cleanup, after the child already ran.
//
// Win9x has no per-operation cancellation, but it does have the 95-era
// CancelIo, which cancels the CALLING THREAD's pending operations on a handle.
// That is the closest real thing to what both callers want, so call it and
// translate its failure to ERROR_NOT_FOUND:
//
//   - internal/poll/fd_windows.go:241 panics on any error from CancelIoEx
//     EXCEPT ERROR_NOT_FOUND, which it treats as "the request completed before
//     we could cancel it". Returning the true CancelIo failure code would
//     trade one panic for another.
//   - internal/poll.(*FD).Close ignores the return value entirely.
//
// Find() rather than Addr(): Find returns the error instead of panicking, so a
// build of 9x without CancelIo degrades to "nothing was cancelled" instead of
// taking the process down.
func win9xCancelIoEx(s Handle) error {
	if err := procCancelIoWin9x.Find(); err != nil {
		return ERROR_NOT_FOUND
	}
	r, _, _ := SyscallN(procCancelIoWin9x.Addr(), uintptr(s))
	if r != 0 {
		return nil
	}
	return ERROR_NOT_FOUND
}

// ---- fork#31: FindFirstFileW / FindNextFileW -------------------------------
//
// Measured #120 on Win98 SE with the A twin returning a valid handle (docs/18,
// T31). Note what this does and does not fix: `os.ReadDir` does NOT go through
// FindFirstFile in this Go version -- it opens the directory with
// FILE_FLAG_BACKUP_SEMANTICS and then calls GetFileInformationByHandleEx, both
// of which are separate problems (rules.md, "os.ReadDir fails ... #5"). This
// shim serves the callers that really do use it, chiefly os.Stat's reparse-point
// branch and filepath.Glob.

// win9xFindDataA is WIN32_FIND_DATAA. The only difference from the W form is the
// two fixed character arrays, so every offset before cFileName is identical and
// the size after it differs. The trailing padding is Go's, computed the same way
// the C compiler computes it (struct alignment 4, so 318 rounds to 320); the
// size pin below is what catches a mistake, because a short struct here is a
// write past the end of what the OS fills.
type win9xFindDataA struct {
	FileAttributes    uint32
	CreationTime      Filetime
	LastAccessTime    Filetime
	LastWriteTime     Filetime
	FileSizeHigh      uint32
	FileSizeLow       uint32
	Reserved0         uint32
	Reserved1         uint32
	FileName          [MAX_PATH]byte
	AlternateFileName [14]byte
}

// Compile-time size pins, TWO-SIDED on purpose. A one-sided pin (size minus the
// expected value, as an array length) only fails when the struct is too small;
// a struct that is too big compiles, and the OS then writes less than we modelled
// rather than less than we hand it -- which reads back as garbage, not as a build
// failure. Both directions must be checked.
const (
	findDataASize = int(unsafe.Sizeof(win9xFindDataA{}))
	findDataWSize = int(unsafe.Sizeof(win32finddata1{}))
)

var (
	_ [findDataASize - 320]int8
	_ [320 - findDataASize]int8
	_ [findDataWSize - 592]int8
	_ [592 - findDataWSize]int8
)

// win9xFillFromFindDataA copies an A result into the caller's W struct. Only the
// two name fields need converting; the timestamps and sizes are byte-identical.
func win9xFillFromFindDataA(a *win9xFindDataA, dst *win32finddata1) {
	dst.FileAttributes = a.FileAttributes
	dst.CreationTime = a.CreationTime
	dst.LastAccessTime = a.LastAccessTime
	dst.LastWriteTime = a.LastWriteTime
	dst.FileSizeHigh = a.FileSizeHigh
	dst.FileSizeLow = a.FileSizeLow
	dst.Reserved0 = a.Reserved0
	dst.Reserved1 = a.Reserved1
	// The A arrays are NUL-terminated and shorter in bytes than the W arrays are
	// in characters, so the conversion always fits. Pre-zero the first character
	// rather than trusting the caller to have zeroed its struct: win9xANSIToUTF16
	// writes nothing for an empty input, and cAlternate legitimately is empty for
	// a long filename that has no 8.3 form.
	dst.FileName[0] = 0
	win9xANSIToUTF16(&a.FileName[0], &dst.FileName[0], MAX_PATH)
	dst.AlternateFileName[0] = 0
	win9xANSIToUTF16(&a.AlternateFileName[0], &dst.AlternateFileName[0], 14)
}

func win9xFindFirstFile(name *uint16, data *win32finddata1) (handle Handle, err error) {
	aName, cerr := win9xUTF16ToANSI(name)
	if cerr != nil {
		return InvalidHandle, cerr
	}
	var a win9xFindDataA
	r, _, e1 := SyscallN(procFindFirstFileAWin9x.Addr(), uintptr(unsafe.Pointer(aName)),
		uintptr(unsafe.Pointer(&a)))
	if r == ^uintptr(0) {
		return InvalidHandle, e1
	}
	win9xFillFromFindDataA(&a, data)
	return Handle(r), nil
}

func win9xFindNextFile(handle Handle, data *win32finddata1) (err error) {
	var a win9xFindDataA
	r, _, e1 := SyscallN(procFindNextFileAWin9x.Addr(), uintptr(handle),
		uintptr(unsafe.Pointer(&a)))
	if r == 0 {
		return e1
	}
	win9xFillFromFindDataA(&a, data)
	return nil
}
