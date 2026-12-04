// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "textflag.h"

TEXT _rt0_386_windows(SB),NOSPLIT,$0
	JMP	_rt0_386(SB)

// When building with -buildmode=(c-shared or c-archive), this
// symbol is called. For dynamic libraries it is called when the
// library is loaded. For static libraries it is called when the
// final executable starts, during the C runtime initialization
// phase.
TEXT _rt0_386_windows_lib(SB),NOSPLIT,$0
	JMP	_rt0_386_lib(SB)

TEXT _main(SB),NOSPLIT,$0
	// Remove the return address from the stack.
	// rt0_go doesn't expect it to be there.
	ADDL	$4, SP
	MOVL	0(SP), AX		// argc
	MOVL	4(SP), CX		// argv
	// win98se-fork D-4 (batch 1.5): install the initial thread's (m0) SEH
	// frame — Win98 has no VEH. Relocate argc/argv to the new SP and park
	// the registration record {prev, handler} at 8(SP): rt0_go/mstart never
	// return, so SP only descends and these 8 bytes are reserved for the
	// thread's lifetime. (New Ms get theirs in tstart, sys_windows_386.s.)
	SUBL	$16, SP
	MOVL	AX, 0(SP)		// argc (rt0_go reads (SP))
	MOVL	CX, 4(SP)		// argv
	MOVL	$runtime·sehtramp(SB), AX
	MOVL	AX, 12(SP)		// handler
	XORL	AX, AX			// AX = 0: FS base register for [FS:0]
	MOVL	0(AX)(FS), CX		// old chain head
	MOVL	CX, 8(SP)		// prev
	LEAL	8(SP), CX
	MOVL	CX, 0(AX)(FS)		// fs:[0] = our frame
	JMP	runtime·rt0_go(SB)
