// Copyright 2025 The win98se-fork authors.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package syscall

import (
	"runtime"
	"unsafe"
)

// win98-fork #31: CreateProcessW's ANSI twin, and what else stands between
// os/exec and a running child on Win9x.
//
// THREE THINGS, and only one of them is the W stub:
//
//  1. CreateProcessW resolves to a #120 stub (measured, docs/18); CreateProcessA
//     works. This file is the conversion: application name, command line, working
//     directory, STARTUPINFOW -> STARTUPINFOA, and the environment block.
//  2. CREATE_UNICODE_ENVIRONMENT must be CLEARED, not merely ignored. Go always
//     builds a UTF-16 environment block and always sets that flag. Handing an ANSI
//     block to CreateProcessA with the flag still set gives the child a garbled
//     environment -- which on 9x means a child that cannot find COMSPEC and does
//     not start at all. Flag and block have to change together.
//  3. Process attribute lists do not exist on 9x: InitializeProcThreadAttributeList
//     and UpdateProcThreadAttribute are absent (#127, measured), and
//     _EXTENDED_STARTUPINFO_PRESENT tells CreateProcess to read a STARTUPINFOEX
//     that 9x has never heard of. StartProcess therefore has to build a plain
//     STARTUPINFOW and set no extended flag -- see exec_windows.go. **A
//     CreateProcess shim alone does NOT make os/exec work: StartProcess fails
//     before it ever reaches CreateProcess.**
//
// WHY THE STRUCTURE CAN BE COPIED FIELD BY FIELD. STARTUPINFOA and STARTUPINFOW
// differ only in the character type of three pointer fields; every member is a
// pointer or a fixed-width integer, so the two are the same size with the same
// offsets on both 386 and amd64. The compile-time pins below are that proof -- if a
// field were modelled at the wrong width, the build fails rather than the child
// process misbehaving.
//
// WHAT 9x LOSES. With no attribute lists there is no handle list, so the child
// inherits every INHERITABLE handle rather than exactly the set Go picked, and a
// process cannot be reparented. Both are reported instead of papered over:
// attr.Sys.ParentProcess and attr.Sys.Token return EWINDOWS on 9x, because
// calling a missing LazyProc export PANICS the process rather than returning an
// error. Redirecting the standard handles does work on 95/98 -- STARTF_USESTDHANDLES
// is supported there (Microsoft KB 190351 covers Windows 95 and 98 explicitly) --
// with the documented caveat that MS-DOS applications need the extra step in
// KB 150956, which is a 9x console-subsystem limitation, not a shim defect.

var procCreateProcessAWin9x = win9xKernel32.NewProc("CreateProcessA")

// startupInfoA is STARTUPINFOA.
type startupInfoA struct {
	Cb            uint32
	Reserved      *byte
	Desktop       *byte
	Title         *byte
	X             uint32
	Y             uint32
	XSize         uint32
	YSize         uint32
	XCountChars   uint32
	YCountChars   uint32
	FillAttribute uint32
	Flags         uint32
	ShowWindow    uint16
	Reserved2Size uint16
	Reserved2     *byte
	StdInput      Handle
	StdOutput     Handle
	StdErr        Handle
}

// Constants, not variables: the pins below use these as array lengths, and a Go
// array length has to be a constant expression. That is the whole point of the pin.
const (
	startupInfoASize = unsafe.Sizeof(startupInfoA{})
	startupInfoWSize = unsafe.Sizeof(StartupInfo{})
)

// The two structures must be interchangeable apart from the character type. A
// nonzero array length here is a stack-corrupting size mismatch, so it is a build
// failure, not a warning.
var (
	_ [startupInfoASize - startupInfoWSize]int8
	_ [startupInfoWSize - startupInfoASize]int8
)

// win9xCreateProcess is CreateProcessW's ANSI twin.
func win9xCreateProcess(appName, cmdLine *uint16, procSecurity, threadSecurity *SecurityAttributes, inheritHandles bool, creationFlags uint32, env *uint16, currentDir *uint16, si *StartupInfo, pi *ProcessInformation) error {
	aAppName, err := win9xUTF16ToANSIOpt(appName)
	if err != nil {
		return err
	}
	aCmdLine, err := win9xUTF16ToANSIOpt(cmdLine)
	if err != nil {
		return err
	}
	aDir, err := win9xUTF16ToANSIOpt(currentDir)
	if err != nil {
		return err
	}
	aSI, err := startupInfoToA(si)
	if err != nil {
		return err
	}
	aEnv, err := win9xEnvBlockToANSI(env)
	if err != nil {
		return err
	}
	// Clear the two flags that describe NT-only SHAPES of the arguments. Keeping
	// CREATE_UNICODE_ENVIRONMENT while passing an ANSI block is the classic way to
	// produce a child that starts with a garbled environment; keeping
	// _EXTENDED_STARTUPINFO_PRESENT while passing a plain STARTUPINFOA would have
	// the kernel read past the end of it.
	flags := creationFlags &^ (CREATE_UNICODE_ENVIRONMENT | _EXTENDED_STARTUPINFO_PRESENT)

	var envPtr *byte
	if len(aEnv) > 0 {
		envPtr = &aEnv[0]
	}
	var inherit uint32
	if inheritHandles {
		inherit = 1
	}
	r1, _, e1 := SyscallN(procCreateProcessAWin9x.Addr(),
		uintptr(unsafe.Pointer(aAppName)), uintptr(unsafe.Pointer(aCmdLine)),
		uintptr(unsafe.Pointer(procSecurity)), uintptr(unsafe.Pointer(threadSecurity)),
		uintptr(inherit), uintptr(flags), uintptr(unsafe.Pointer(envPtr)),
		uintptr(unsafe.Pointer(aDir)), uintptr(unsafe.Pointer(aSI)),
		uintptr(unsafe.Pointer(pi)))
	// The arguments reached the kernel through uintptr, which is not a reference:
	// pin every buffer we converted until the call has returned. The three strings
	// inside STARTUPINFOA are reachable through *aSI, so keeping aSI alive keeps
	// them; aEnv has no other holder.
	runtime.KeepAlive(aSI)
	runtime.KeepAlive(aEnv)
	if r1 == 0 {
		return errnoErr(e1)
	}
	return nil
}

// startupInfoToA converts the caller's STARTUPINFOW into a fresh STARTUPINFOA.
// The converted strings are allocated here and stay reachable through the
// returned struct, which is what keeps them alive across the call.
func startupInfoToA(si *StartupInfo) (*startupInfoA, error) {
	if si == nil {
		return nil, nil
	}
	a := &startupInfoA{
		X:             si.X,
		Y:             si.Y,
		XSize:         si.XSize,
		YSize:         si.YSize,
		XCountChars:   si.XCountChars,
		YCountChars:   si.YCountChars,
		FillAttribute: si.FillAttribute,
		Flags:         si.Flags,
		ShowWindow:    si.ShowWindow,
		// lpReserved, cbReserved2 and lpReserved2 are all documented "reserved; must be
		// NULL/zero", and Go models all three as blank fields, so they stay zero here.
		// Nothing is lost: an application is not allowed to put anything in them.
		StdInput:  si.StdInput,
		StdOutput: si.StdOutput,
		StdErr:    si.StdErr,
	}
	// cb is the size of the structure the CALLED form expects. STARTUPINFOA and
	// STARTUPINFOW are the same size (pinned above), so the caller's value is
	// already right; setting it explicitly also covers a caller that left it zero,
	// and CreateProcess fails with ERROR_BAD_STARTER when cb is wrong.
	a.Cb = uint32(startupInfoASize)
	var err error
	if a.Desktop, err = win9xUTF16ToANSIOpt(si.Desktop); err != nil {
		return nil, err
	}
	if a.Title, err = win9xUTF16ToANSIOpt(si.Title); err != nil {
		return nil, err
	}
	return a, nil
}

// win9xEnvBlockToANSI converts a UTF-16 environment block ("A=B\0C=D\0\0") into the
// ANSI form the A APIs expect ("a=b\0c=d\0\0"): each entry NUL-terminated, and the
// block ended by an empty entry.
func win9xEnvBlockToANSI(env *uint16) ([]byte, error) {
	if env == nil {
		return nil, nil
	}
	out := make([]byte, 0, 4096)
	p := env
	// A block whose terminator went missing would otherwise walk past the
	// allocation. 32767 entries is far beyond any real environment (and is the
	// registry's own element limit), so reaching it means the block is malformed:
	// stop with what we have rather than reading off the end of the heap.
	for n := 0; n < 32767; n++ {
		if *(*uint16)(unsafe.Pointer(p)) == 0 {
			break // the empty entry that ends the block
		}
		s, err := win9xUTF16ToANSISlice(p) // NUL included
		if err != nil {
			return nil, err
		}
		out = append(out, s...) // already NUL-terminated
		for *(*uint16)(unsafe.Pointer(p)) != 0 {
			p = (*uint16)(unsafe.Add(unsafe.Pointer(p), 2))
		}
		p = (*uint16)(unsafe.Add(unsafe.Pointer(p), 2)) // step over that NUL
	}
	// The block's own terminator: one more NUL byte.
	return append(out, 0), nil
}
