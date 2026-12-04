// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "go_asm.h"
#include "go_tls.h"
#include "textflag.h"
#include "time_windows.h"

// Offsets into Thread Environment Block (pointer in FS)
#define TEB_TlsSlots 0xE10
#define TEB_ArbitraryPtr 0x14

// get/set last error
// win98se-fork (docs/07 D-3): fs:0x34 is NOT LastError on Win98 (static VMM
// pointer — garbage; measured run 12). Call the real GetLastError API instead
// (exists on Win98; round-trip proven run 12).
TEXT runtime·getlasterror(SB),NOSPLIT,$0
	MOVL	runtime·_GetLastError(SB), AX
	CALL	AX
	MOVL	AX, ret+0(FP)
	RET

TEXT runtime·sigFetchGSafe<ABIInternal>(SB),NOSPLIT,$0
	get_tls(AX)
	CMPL	AX, $0
	JE	2(PC)
	MOVL	g(AX), AX
	MOVL	AX, ret+0(FP)
	RET

// Called by Windows as a Vectored Exception Handler (VEH).
// AX is pointer to struct containing
// exception record and context pointers.
// CX is the kind of sigtramp function.
// Return value of sigtrampgo is stored in AX.
TEXT sigtramp<>(SB),NOSPLIT,$0-0
	SUBL	$40, SP

	// save callee-saved registers
	MOVL	BX, 28(SP)
	MOVL	BP, 16(SP)
	MOVL	SI, 20(SP)
	MOVL	DI, 24(SP)

	MOVL	AX, 0(SP)
	MOVL	CX, 4(SP)
	CALL	runtime·sigtrampgo(SB)
	MOVL	8(SP), AX

	// restore callee-saved registers
	MOVL	24(SP), DI
	MOVL	20(SP), SI
	MOVL	16(SP), BP
	MOVL	28(SP), BX

	ADDL	$40, SP
	// RET 4 (return and pop 4 bytes parameters)
	BYTE $0xC2; WORD $4
	RET // unreached; make assembler happy

// win98se-fork D-4 (batch 1.5): per-thread SEH handler — replaces the NT-only
// vectored-exception-handler registration (Win98 has no VEH). Installed as the
// SEH chain head (fs:[0]) on every thread by _main (m0, rt0_windows_386.s) and
// tstart (new Ms, below). Signature:
//
//	EXCEPTION_DISPOSITION __cdecl sehtramp(PEXCEPTION_RECORD Record,
//	    PVOID EstablisherFrame, PCONTEXT Context, PVOID DispatcherContext)
//
// Calling convention: the OS dispatcher pops the four args (cdecl) — Win9x
// kernel32 call site is `CALL handler` + `ADD ESP,10h` (godevtool.com Win32 EH
// disassembly, external; Pietrek MSJ 1997 prototype) → plain RET here.
// Dispositions coincide with sigtrampgo's returns: ContinueExecution=0,
// ContinueSearch=1.
//
// Handler ABI facts are MEASURED on this VM (run 12, docs/06 §2.4): params
// (Record, Frame, Context@ebp+0x10), CONTEXT matches NT layout (Eip@+0xB8),
// CONTINUE_EXECUTION with modified context resumes at patched Eip.
TEXT ·sehtramp(SB),NOSPLIT,$0-0
	// Chain-unwind phases (EH_UNWINDING|EH_EXIT_UNWIND): Go logic must not
	// run; keep searching so foreign/C-runtime frames unwind normally.
	MOVL	4(SP), CX		// Record
	MOVL	8(CX), CX		// ExceptionFlags
	TESTL	$6, CX			// EH_UNWINDING(2) | EH_EXIT_UNWIND(4)
	JNE		search

	MOVL	4(SP), AX		// Record
	MOVL	12(SP), CX		// Context
	SUBL	$40, SP
	// save callee-saved registers (same discipline as sigtramp)
	MOVL	BX, 28(SP)
	MOVL	BP, 16(SP)
	MOVL	SI, 20(SP)
	MOVL	DI, 24(SP)
	// build EXCEPTION_POINTERS {Record, Context} at 32(SP) and pass its
	// address as sigtrampgo(ep, kind=callbackVEH) — stack slots per sigtramp.
	MOVL	AX, 32(SP)
	MOVL	CX, 36(SP)
	LEAL	32(SP), AX
	MOVL	AX, 0(SP)
	MOVL	$const_callbackVEH, CX
	MOVL	CX, 4(SP)
	CALL	runtime·sigtrampgo(SB)
	MOVL	8(SP), AX		// disposition (return slot, per sigtramp)
	// restore callee-saved registers
	MOVL	24(SP), DI
	MOVL	20(SP), SI
	MOVL	16(SP), BP
	MOVL	28(SP), BX
	ADDL	$40, SP
	RET				// cdecl: dispatcher pops the four args
search:
	MOVL	$1, AX			// ExceptionContinueSearch
	RET

// Trampoline to resume execution from exception handler.
// This is part of the control flow guard workaround.
// It switches stacks and jumps to the continuation address.
// DX and CX are set above at the end of sigtrampgo
// in the context that starts executing at sigresume.
TEXT runtime·sigresume(SB),NOSPLIT,$0
	MOVL	DX, SP
	JMP	CX

TEXT runtime·exceptiontramp(SB),NOSPLIT,$0
	MOVL	argframe+0(FP), AX
	MOVL	$const_callbackVEH, CX
	JMP	sigtramp<>(SB)

TEXT runtime·firstcontinuetramp(SB),NOSPLIT,$0-0
	// is never called
	INT	$3

TEXT runtime·lastcontinuetramp(SB),NOSPLIT,$0-0
	MOVL	argframe+0(FP), AX
	MOVL	$const_callbackLastVCH, CX
	JMP	sigtramp<>(SB)

TEXT runtime·callbackasm1(SB),NOSPLIT,$0
	MOVL	0(SP), AX	// will use to find our callback context

	// remove return address from stack, we are not returning to callbackasm, but to its caller.
	ADDL	$4, SP

	// address to callback parameters into CX
	LEAL	4(SP), CX

	// save registers as required for windows callback
	PUSHL	DI
	PUSHL	SI
	PUSHL	BP
	PUSHL	BX

	// Go ABI requires DF flag to be cleared.
	CLD

	// determine index into runtime·cbs table
	SUBL	$runtime·callbackasm(SB), AX
	MOVL	$0, DX
	MOVL	$5, BX	// divide by 5 because each call instruction in runtime·callbacks is 5 bytes long
	DIVL	BX
	SUBL	$1, AX	// subtract 1 because return PC is to the next slot

	// Create a struct callbackArgs on our stack.
	SUBL	$(12+callbackArgs__size), SP
	MOVL	AX, (12+callbackArgs_index)(SP)		// callback index
	MOVL	CX, (12+callbackArgs_args)(SP)		// address of args vector
	MOVL	$0, (12+callbackArgs_result)(SP)	// result
	LEAL	12(SP), AX	// AX = &callbackArgs{...}

	// Call cgocallback, which will call callbackWrap(frame).
	MOVL	$0, 8(SP)	// context
	MOVL	AX, 4(SP)	// frame (address of callbackArgs)
	LEAL	·callbackWrap(SB), AX
	MOVL	AX, 0(SP)	// PC of function to call
	CALL	runtime·cgocallback(SB)

	// Get callback result.
	MOVL	(12+callbackArgs_result)(SP), AX
	// Get popRet.
	MOVL	(12+callbackArgs_retPop)(SP), CX	// Can't use a callee-save register
	ADDL	$(12+callbackArgs__size), SP

	// restore registers as required for windows callback
	POPL	BX
	POPL	BP
	POPL	SI
	POPL	DI

	// remove callback parameters before return (as per Windows spec)
	POPL	DX
	ADDL	CX, SP
	PUSHL	DX

	CLD

	RET

// void tstart(M *newm);
TEXT tstart<>(SB),NOSPLIT,$8-4
	MOVL	newm+0(FP), CX		// m
	MOVL	m_g0(CX), DX		// g

	// Layout new m scheduler stack on os stack.
	MOVL	SP, AX
	MOVL	AX, (g_stack+stack_hi)(DX)
	SUBL	$(64*1024), AX		// initial stack size (adjusted later)
	MOVL	AX, (g_stack+stack_lo)(DX)
	ADDL	$const_stackGuard, AX
	MOVL	AX, g_stackguard0(DX)
	MOVL	AX, g_stackguard1(DX)

	// Set up tls.
	LEAL	m_tls(CX), DI
	MOVL	CX, g_m(DX)
	MOVL	DX, g(DI)
	MOVL	DI, 4(SP)
	CALL	runtime·setldt(SB) // clobbers CX and DX

	// win98se-fork D-4 (batch 1.5): install this thread's SEH frame (Win98
	// has no VEH). Registration record {prev, handler} lives in these 8 bytes
	// below SP; mstart never returns, so SP never rises back over it — it is
	// reserved for the thread's lifetime. fs:[0] writes are the standard
	// Win98 SEH mechanism (measured safe on this VM, run 12 — unlike fs:0x60).
	SUBL	$8, SP
	MOVL	$·sehtramp(SB), AX
	MOVL	AX, 4(SP)		// handler
	XORL	AX, AX
	MOVL	0(AX)(FS), CX		// old chain head
	MOVL	CX, 0(SP)		// prev
	MOVL	SP, 0(AX)(FS)		// fs:[0] = our frame

	// Someday the convention will be D is always cleared.
	CLD

	CALL	runtime·stackcheck(SB)	// clobbers AX,CX
	CALL	runtime·mstart(SB)

	RET

// uint32 tstart_stdcall(M *newm);
TEXT runtime·tstart_stdcall(SB),NOSPLIT,$0
	MOVL	newm+0(FP), BX

	PUSHL	BX
	CALL	tstart<>(SB)
	POPL	BX

	// Adjust stack for stdcall to return properly.
	MOVL	(SP), AX		// save return address
	ADDL	$4, SP			// remove single parameter
	MOVL	AX, (SP)		// restore return address

	XORL	AX, AX			// return 0 == success

	RET

// setldt(int slot, int base, int size)
TEXT runtime·setldt(SB),NOSPLIT,$0-12
	MOVL	base+4(FP), DX
	MOVL	runtime·tls_g(SB), CX
	MOVL	DX, 0(CX)(FS)
	RET

// win98se-fork: nanotime1 assembly REMOVED for windows/386. The stock
// implementation reads KUSER_SHARED_DATA InterruptTime (0x7ffe0008 — see
// time_windows.h). That page is NT-only and is not mapped on Win9x: the
// first read faults (measured on the Win98 SE VM, 2026-12-04: AV during
// ticksType.init → runtime.go:33). The Go implementation in time_win98.go
// (QueryPerformanceCounter-based) provides runtime·nanotime1 instead.

// This is called from rt0_go, which runs on the system stack
// using the initial stack allocated by the OS.
TEXT runtime·wintls(SB),NOSPLIT,$0
	// win98se-fork (docs/07 D-2): Win98's TEB has no TlsSlots array at 0xE10 —
	// reads return garbage and writes hit VMM-owned memory (measured on VM,
	// runs 9/12). Store g via the TIB ArbitraryUserPointer (0x14) instead:
	// measured writable, persists across kernel32 calls, per-thread.
	// This is stock Go's own TLS_OUT_OF_INDEXES fallback path, made the only
	// path. TlsAlloc is skipped entirely; all get_tls/set_tls/setldt accesses
	// go through runtime·tls_g and follow automatically.
	// SAFETY: the ONLY fs-relative write remaining in the runtime is to 0x14
	// (setldt) — other fs writes can hard-hang the Win98 VMM (measured, run 11).
	MOVL	$TEB_ArbitraryPtr, CX
	MOVL	CX, runtime·tls_g(SB)
	RET
