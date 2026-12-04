// Copyright 2025 The win98se-fork authors.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// win98se-fork: Win98-compatible clocks for windows/386.
//
// WHY: the stock windows/386 clocks (sys_windows_386.s nanotime1 and
// time_windows_386.s time·now) read the KUSER_SHARED_DATA page at
// 0x7FFE0000 (InterruptTime 0x7FFE0008, SystemTime 0x7FFE0014 — see
// time_windows.h). That page is an NT-family construct (KeUserSharedData /
// SharedUserData); the Windows 9x kernel does not map it. The first read
// faults: measured on the Win98 SE VM 2026-12-04 — T14.EXE (fork#6d) died
// inside runtime ticksType.init (runtime.go:33) → nanotime1 → AV. External
// references: MSDN "Shared User Data" (KUSER_SHARED_DATA) documents NT-family
// only; ReactOS keeps separate Win9x/NT paths for the same reason.
//
// FIX: use kernel32 APIs that exist on Win98:
//   - monotonic: QueryPerformanceCounter (present since Win98; on uniprocessor
//     machines Win98 backs it with a high-resolution counter, ~1-3.5 MHz or
//     TSC rate — far better than the 55 ms system-clock tick).
//   - wall: GetSystemTimeAsFileTime (100 ns units since 1601-01-01, same
//     format the stock INTERRUPT_TIME/SYSTEM_TIME values used).
//
// Both were verified importable from kernel32.dll on this VM (fork builds).

//go:build windows && 386 && !faketime

package runtime

import "unsafe"

// win98QPFreq caches the QueryPerformanceFrequency (ticks per second).
// Benign race: every writer computes the identical value, and the value is
// < 2^32 on every real machine (worst case TSC < 4 GHz), so a 32-bit "torn"
// read still yields the correct value (high word is always 0).
var win98QPFreq int64

// nanotime1 replaces the stock assembly implementation (removed from
// sys_windows_386.s). QPC ticks → nanoseconds, overflow-safe:
// ns = (t/f)*1e9 + (t%f)*1e9/f.
//
//go:nosplit
func nanotime1() int64 {
	var t int64
	stdcall(_QueryPerformanceCounter, uintptr(unsafe.Pointer(&t)))
	f := win98QPFreq
	if f == 0 {
		var fr int64
		stdcall(_QueryPerformanceFrequency, uintptr(unsafe.Pointer(&fr)))
		if fr <= 0 {
			// QPC unusable (should not happen on Win98): treat ticks as
			// 100 ns units so time still advances.
			f = 10000000
		} else {
			f = fr
		}
		win98QPFreq = f
	}
	q := t / f
	r := t - q*f
	return q*1e9 + r*1e9/f
}

// time_now replaces the stock time·now assembly (removed from
// time_windows_386.s; timeasm.go excludes windows/386).
//
//go:linkname time_now time.now
func time_now() (sec int64, nsec int32, mono int64) {
	mono = nanotime1()
	var ft int64 // FILETIME: 100 ns units since 1601-01-01
	stdcall(_GetSystemTimeAsFileTime, uintptr(unsafe.Pointer(&ft)))
	const unixEpochDelta = 116444736000000000 // 1601→1970, 100 ns units
	t := ft - unixEpochDelta                   // 100 ns units since Unix epoch
	sec = t / 10000000
	nsec = int32((t - sec*10000000) * 100)
	return
}
