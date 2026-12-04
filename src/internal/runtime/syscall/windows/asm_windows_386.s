// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "go_asm.h"
#include "textflag.h"

TEXT ·StdCall<ABIInternal>(SB),NOSPLIT,$4-8
	MOVL	fn+0(FP), AX
	MOVL	AX, 0(SP)
	CALL	·asmstdcall(SB)
	MOVL	AX, ret+4(FP)
	RET

TEXT ·asmstdcall(SB),NOSPLIT,$0-4
	MOVL	fn+0(FP), BX
	MOVL	SP, BP	// save stack pointer

	// SetLastError(0) — win98se-fork (docs/07 D-3): fs:0x34 is garbage on
	// Win98 (and writing fs-relative memory outside the shim field can hang
	// the VMM — measured, run 11). Call the real API; the stdcall callee
	// pops the arg (same arg-passing idiom as below — keeps PUSH/POP balanced).
	SUBL	$4, SP
	MOVL	$0, 0(SP)
	MOVL	·_SetLastError(SB), AX
	CALL	AX

	MOVL	StdCallInfo_N(BX), CX

	// Fast version, do not store args on the stack.
	CMPL	CX, $0
	JE	docall

	// Copy args to the stack.
	MOVL	CX, AX
	SALL	$2, AX
	SUBL	AX, SP			// room for args
	MOVL	SP, DI
	MOVL	StdCallInfo_Args(BX), SI
	CLD
	REP; MOVSL

docall:
	// Call stdcall or cdecl function.
	// DI SI BP BX are preserved, SP is not
	CALL	StdCallInfo_Fn(BX)
	MOVL	BP, SP

	// Return result.
	MOVL	fn+0(FP), BX
	MOVL	AX, StdCallInfo_R1(BX)
	MOVL	DX, StdCallInfo_R2(BX)

	// GetLastError() — win98se-fork (docs/07 D-3): real API, returns in EAX.
	MOVL	·_GetLastError(SB), AX
	CALL	AX

	RET
