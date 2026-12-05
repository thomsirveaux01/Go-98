// Copyright 2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package sysrand

// win98-fork: Go's stock Windows path calls ProcessPrng from
// bcryptprimitives.dll (Windows 8+). That DLL does not exist on
// Windows 9x, and the classic RtlGenRandom/SystemFunction036 is
// XP+ only (Geoff Chappell ADVAPI32 export history: first exported in
// 5.1). On 9x the usable entropy source is the legacy CryptoAPI
// CryptAcquireContextA/CryptGenRandom pair, documented down to
// Windows 95. Probe ProcessPrng once (Find() — no panic on missing
// export); fall back to CryptoAPI. Measured 2026-12-05: bcrypt
// LazyProc panics "winapi error #1157" on the Win98 SE guest (T22 S1).

import (
	"errors"
	"internal/syscall/windows"
	"sync"
	"syscall"
	"unsafe"
)

var (
	rngOnce   sync.Once
	rngErr    error
	usePrng   bool
	advapi32  = syscall.NewLazyDLL("advapi32.dll")
	procCFR   = advapi32.NewProc("CryptGenRandom")
	procCAC   = advapi32.NewProc("CryptAcquireContextA")
	cspHandle uintptr
)

const provRSAFull = 1
const cryptVerifyContext = 0xF0000000

func initRNG() {
	if windows.ProcessPrngFind() == nil {
		usePrng = true
		return
	}
	// Legacy path: acquire a verify-context CSP handle once.
	var h uintptr
	r, _, e := procCAC.Call(
		uintptr(unsafe.Pointer(&h)), 0, 0, provRSAFull, cryptVerifyContext)
	if r == 0 {
		rngErr = errors.New("sysrand: CryptAcquireContextA failed: " + e.Error())
		return
	}
	cspHandle = h
}

func read(b []byte) error {
	rngOnce.Do(initRNG)
	if rngErr != nil {
		return rngErr
	}
	if usePrng {
		return windows.ProcessPrng(b)
	}
	if len(b) == 0 {
		return nil
	}
	r, _, e := procCFR.Call(cspHandle, uintptr(len(b)), uintptr(unsafe.Pointer(&b[0])))
	if r == 0 {
		return errors.New("sysrand: CryptGenRandom failed: " + e.Error())
	}
	return nil
}
