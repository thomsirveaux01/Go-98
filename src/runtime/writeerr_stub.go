// Copyright 2025 The win98se-fork authors.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// win98se-fork: no-op stub for the C:\THROW.TXT output mirror so the shared
// write() hook in time_nofake.go compiles on every GOOS. The real
// implementation is mirrorWriteToFile in os_windows.go.

//go:build !windows

package runtime

import "unsafe"

//go:nosplit
func mirrorWriteToFile(fd uintptr, p unsafe.Pointer, n int32) {}
