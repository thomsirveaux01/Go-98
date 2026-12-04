// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "textflag.h"

TEXT _rt0_386_windows(SB),NOSPLIT,$0
	// win98se-fork D-4 fix (batch 1.5): this is the REAL PE entry for
	// internal linking (cmd/link: entry = "_rt0_<arch>_<os>", lib.go).
	// fork#15 first parked the m0 SEH-frame install in _main below, which
	// only runs under external linking — measured consequence: sehtramp
	// entry count 0, AVs went straight to the unhandled filter. Install
	// here: argc/argv per _rt0_386's convention (argc@8(SP), argv@12(SP)),
	// registration record {prev, handler} parked 8 bytes below the new SP
	// (rt0_go/mstart never return; SP only descends — reserved for the
	// thread's lifetime). Then hand off exactly as _rt0_386 would.
	// Entry stack convention: PE entry has argc@[SP], argv@[SP+4] (that is
	// what _rt0_386's 8(SP)/12(SP) reads resolve to through its $8 frame).
	MOVL	0(SP), AX		// argc
	MOVL	4(SP), CX		// argv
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
	// win98se-fork batch-1.5: init dedicated SEH handler stack top early
	// (65536 == sehHandlerStackSize in signal_windows.go — keep in sync);
	// initsig repeats this Go-side. sehtramp falls back to the dispatch
	// stack if this is still 0.
	LEAL	runtime·sehHandlerStackData+65536(SB), AX
	ANDL	$-8, AX
	MOVL	AX, runtime·sehHandlerStackTop(SB)
	JMP	runtime·rt0_go(SB)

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
	// frame — Win98 has no VEH. (EXTERNAL-linking entry only; the
	// internal-linking PE entry _rt0_386_windows above carries the same
	// install.) Relocate argc/argv to the new SP and park
	// the registration record {prev, handler} at 8(SP): rt0_go/mstart never
	// return, so SP only descends and these 8 bytes are reserved for the
	// thread's lifetime. (New Ms get theirs in tstart, sys_windows_386.s.)
	// win98se-fork batch-1.5: dedicated SEH handler stack top (see the
	// _rt0_386_windows entry above; 65536 == sehHandlerStackSize).
	LEAL	runtime·sehHandlerStackData+65536(SB), AX
	ANDL	$-8, AX
	MOVL	AX, runtime·sehHandlerStackTop(SB)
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
