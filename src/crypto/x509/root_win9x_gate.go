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
// must be skipped — i.e. we are running on Windows 9x/ME, or on NT below
// Vista (NT4/2000/XP/2003).
//
// win98se-fork W2K bring-up (g98#101, measured 2026-12-19 on win2k-ts98):
// W2K SP4's crypt32.dll DOES export CertGetCertificateChain (checked the
// guest's own DLL export table — the "Windows XP+" doc table is not the
// truth), yet systemVerify still faults the process on W2K: nil-deref AV at
// root_windows.go:263 (the LowerQualityChains/unsafe.Slice region), addr=0x1
// — consistent with W2K's older, smaller CERT_CHAIN_CONTEXT leaving the
// newer Go struct fields garbage. The pure-Go verifier plus baked roots is
// the proven path (9x runs on it today), so the CryptoAPI verifier stays
// off everywhere below Vista.
func getSystemVerifyFlag() bool {
	skipSystemVerifyOnce.Do(func() {
		kernel32 := syscall.NewLazyDLL("kernel32.dll")
		gve := kernel32.NewProc("GetVersionExA")
		var vi osversioninfoa
		vi.dwOSVersionInfoSize = uint32(unsafe.Sizeof(vi))
		r, _, _ := gve.Call(uintptr(unsafe.Pointer(&vi)))
		if r == 0 {
			return
		}
		// 9x/ME: VER_PLATFORM_WIN32_WINDOWS (the original gate).
		// NT below Vista (platform 2, major <= 5: NT4/2000/XP/2003): new gate.
		skipSystemVerify = vi.dwPlatformId == 1 ||
			(vi.dwPlatformId == 2 && vi.dwMajorVersion <= 5)
	})
	return skipSystemVerify
}
