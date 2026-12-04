// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !faketime

// win98se-fork: time·now assembly REMOVED for windows/386.
// The stock implementation read KUSER_SHARED_DATA (InterruptTime at
// 0x7FFE0008 and SystemTime at 0x7FFE0014 — see time_windows.h) with no
// availability check. That page is NT-only and is not mapped on Win9x: the
// first read faults (measured on the Win98 SE VM, 2026-12-04). The Go
// implementation in time_win98.go (QueryPerformanceCounter for the monotonic
// clock, GetSystemTimeAsFileTime for wall time) replaces it; timeasm.go's
// build tag excludes windows/386 accordingly.
