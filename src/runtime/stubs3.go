// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// win98se-fork: windows/386 excluded — nanotime1 is implemented in Go in
// time_win98.go (the stock asm reads the NT-only KUSER_SHARED_DATA page).
//go:build !aix && !darwin && !freebsd && !openbsd && !plan9 && !solaris && !wasip1 && !(windows && 386)

package runtime

//go:wasmimport gojs runtime.nanotime1
func nanotime1() int64
