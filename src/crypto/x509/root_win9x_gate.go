// Copyright 2025 The win98se-fork authors.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build windows

package x509

// win98-fork: CryptoAPI chain verification is unusable on Windows 9x.
// Measured 2026-12-05 (T23, Win98 SE guest): Certificate.Verify routed
// into systemVerify (CertGetCertificateChain) and the process was killed
// by the 98 crypt32 with NO Go panic output at all — a hard fault inside
// 16-bit-backed CryptoAPI. With the gate active, Verify returns proper
// Go errors and https-roots completes (verified live 2026-12-05).
//
// Detection: GetVersionExA (plain OSVERSIONINFOA — the OSVERSIONINFOEX
// struct FAILS on 9x, measured r=0) with dwPlatformId == 1
// (VER_PLATFORM_WIN32_WINDOWS; NT == 2). Measured on guest: r=1 pid=1
// ver=4.10. Earlier failed probes (recorded so nobody retries them):
// kernel32!CreateIoCompletionPort is a stub that EXISTS on 98 SE;
// package-init-time println never reaches the console.

import (
	"sync"
	"syscall"
	"unsafe"
)

var (
	skipSystemVerifyOnce sync.Once
	skipSystemVerify     bool
)

type osversioninfoa struct {
	dwOSVersionInfoSize uint32
	dwMajorVersion      uint32
	dwMinorVersion      uint32
	dwBuildNumber       uint32
	dwPlatformId        uint32
	szCSDVersion        [128]byte
}

// getSystemVerifyFlag returns true when the platform (CryptoAPI) verifier
// must be skipped — i.e. we are running on Windows 9x/ME.
func getSystemVerifyFlag() bool {
	skipSystemVerifyOnce.Do(func() {
		kernel32 := syscall.NewLazyDLL("kernel32.dll")
		gve := kernel32.NewProc("GetVersionExA")
		var vi osversioninfoa
		vi.dwOSVersionInfoSize = uint32(unsafe.Sizeof(vi))
		r, _, _ := gve.Call(uintptr(unsafe.Pointer(&vi)))
		skipSystemVerify = r != 0 && vi.dwPlatformId == 1 // VER_PLATFORM_WIN32_WINDOWS
	})
	return skipSystemVerify
}
