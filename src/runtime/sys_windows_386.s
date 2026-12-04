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
	// EXCEPTION_RECORD layout: Code@+0, Flags@+4, ExceptionRecord@+8 —
	// flags are at +4, NOT +8 (fork#15 v1 read +8 and misfired on Win98's
	// nested-AV records, where ExceptionRecord@+8 is a non-NULL pointer).
	// win98se-fork batch-1.5 instrumentation (sehDbg, see signal_windows.go):
	// [0] entry count, [1] guard-passed count, [6] last Code, [7] last Flags.
	MOVL	4(SP), CX		// Record
	ADDL	$1, runtime·sehDbg+0(SB)
	MOVL	0(CX), AX
	MOVL	AX, runtime·sehDbg+24(SB)
	MOVL	4(CX), AX
	MOVL	AX, runtime·sehDbg+28(SB)
	MOVL	4(CX), CX		// ExceptionFlags
	TESTL	$6, CX			// EH_UNWINDING(2) | EH_EXIT_UNWIND(4)
	JNE		unwindph
	JMP		guard
unwindph:
	ADDL	$1, runtime·sehDbg+92(SB)	// [23] unwinding-phase entries (v14)
	JMP		search
guard:

	// win98se-fork batch-1.5 v6: PURE-ASM handler + pre-armed continuation.
	// Measured: v4 (Go leg on dedicated 64 KB stack) → process silent death;
	// v5 (minimal Go probe on that stack) → WHOLE-GUEST hang (~65 % CPU, VMM
	// level). Entering Go from this handler is fatal on Win98, mechanism
	// unknown (D7). v6 therefore calls NO Go at all: the only handler action
	// is the armed-resume — Go pre-records (faultAddr, resumeEip) via
	// runtime·sehArm before a risky access; on a matching AV we patch
	// CONTEXT.Eip (+0xB8, ABI measured run 12) to the resume stub and return
	// CONTINUE_EXECUTION (0). Everything else declines (search). Bare-asm
	// handlers returned cleanly in every probe to date (run 12, handoff #1).
	MOVL	runtime·sehInHandler(SB), AX
	TESTL	AX, AX
	JNE		nested
	MOVL	$1, runtime·sehInHandler(SB)
	MOVL	4(SP), CX			// Record
	MOVL	12(SP), DX			// Context
	MOVL	CX, runtime·sehDbg+48(SB)	// [12] last Record ptr
	MOVL	8(SP), AX
	MOVL	AX, runtime·sehDbg+52(SB)	// [13] last EstablisherFrame ptr
	MOVL	DX, runtime·sehDbg+56(SB)	// [14] last Context ptr
	ADDL	$1, runtime·sehDbg+4(SB)	// [1] guard passed

	// armed-resume check: sehArmed && Record->ExceptionAddress == sehFaultAddr.
	// v8 FIX (D7): ExceptionAddress is at +0xC (Pietrek MSJ 1997 EXCEPTION_RECORD:
	// Code@0, Flags@4, RecordPtr@8, Address@C) — v6 read +8 (the nested-record
	// POINTER), which never equals the fault address → handler always declined
	// → unhandled AV killed the process. That, not handler-magic, was v6's miss.
	// v10: record what the handler SEES at every armed decline (dbg[17]=
	// ExceptionAddress, dbg[18]=faultAddr, dbg[1]=code) — v6's exit-path
	// behavior suggests the handler DOES run but declines; this proves it and
	// shows exactly what mismatched.
	MOVL	runtime·sehArmed(SB), AX
	TESTL	AX, AX
	JE		decline
	MOVL	0xC(CX), AX			// Record->ExceptionAddress (@+0xC)
	MOVL	AX, runtime·sehDbg+68(SB)	// [17] last seen ExceptionAddress
	MOVL	0(CX), AX
	MOVL	AX, runtime·sehDbg+4(SB)	// [1] last seen exception code
	MOVL	runtime·sehFaultAddr(SB), BX
	MOVL	BX, runtime·sehDbg+72(SB)	// [18] armed faultAddr
	CMPL	0xC(CX), BX
	JNE		decline
	// HIT: disarm, record, patch Eip, resume at the pre-armed stub.
	MOVL	$0, runtime·sehArmed(SB)
	ADDL	$1, runtime·sehDbg+68(SB)	// [17] armed-resume hits
	MOVL	AX, runtime·sehDbg+72(SB)	// [18] hit ExceptionAddress
	MOVL	0(CX), AX
	MOVL	AX, runtime·sehDbg+4(SB)	// [1] reuse: last hit exception CODE
	MOVL	runtime·sehResumeEip(SB), AX
	MOVL	AX, 0xB8(DX)			// CONTEXT.Eip = resume stub
	MOVL	$0, runtime·sehInHandler(SB)
	XORL	AX, AX			// ExceptionContinueExecution
	RET				// cdecl: dispatcher pops the four args
decline:
	MOVL	$0, runtime·sehInHandler(SB)
	JMP		search
nested:
	ADDL	$1, runtime·sehDbg+60(SB)	// [15] reentry-guard declines
search:
	MOVL	$1, AX			// ExceptionContinueSearch
	RET

// win98se-fork batch-1.5 v8: re-install the SEH chain frame on the CURRENT
// thread immediately before a risky access. Measured v7: the frame installed
// at startup is GONE by the time main runs (chain head = foreign record with
// handler 0 at 0x80fe34) — something during runtime init/DLL loading replaces
// the chain. sehPush writes our static frame {prev=fs:[0], handler=sehtramp}
// at fs:[0] and is safe to call repeatedly (idempotent while head==ours).
// The frame is static BSS — never popped; handler resumes via patched Eip so
// no unwind ever touches it. NOT thread-safe by design (single-threaded
// critical path; per-thread frames are the eventual production design).
//
//	func sehPush()
TEXT runtime·sehPush(SB),NOSPLIT,$0
	MOVL	$·sehtramp(SB), AX
	MOVL	AX, ·sehFrame+4(SB)	// handler (refresh: image base-fixed, cheap)
	XORL	AX, AX
	MOVL	0(AX)(FS), CX		// prev = current fs:[0]
	MOVL	CX, ·sehFrame+0(SB)
	LEAL	·sehFrame(SB), CX
	MOVL	CX, 0(AX)(FS)		// fs:[0] = our frame
	RET

// static registration record {prev, handler}; see sehPush. WRITABLE (BSS).
GLOBL ·sehFrame(SB), NOPTR, $8

// win98se-fork batch-1.5 v11: on-stack SEH frame test.
// Measured v6–v10: static BSS frame installs at fs:[0] (readback confirms),
// yet sehtramp is NEVER entered — sehDbg guard-passed [1]=0 rules out
// "ran and declined". Leading hypothesis (D7, unverified): Win98's kernel32
// dispatcher validates each chain frame lies within the thread's stack
// bounds and abandons the search at an off-stack frame (consistent with
// STEP2's recovery flowing through the SetUnhandledExceptionFilter
// last-chance path while chain frames stay dead).
//
// runtime·sehStackRun(faultAddr, riskyFn, resumeAddr uintptr) int32
//   $24 locals; frame slots (FP-relative after assembler SP adjust):
//     0(FP)  prev fs:[0] value
//     4(FP)  handler (= sehtramp)      } the SEH frame itself lives at
//     8(FP)  saved faultAddr           } SP+0..+7 == {prev, handler}
//    12(FP)  saved riskyFn
//    16(FP)  saved resumeAddr
//   Returns 1 if the armed-resume continuation ran, 0 otherwise.
//   NOSPLIT throughout: no stack checks on the fault path. riskyFn is called
//   with the fault address in EAX (see ·riskyRead); its CALL return address
//   sits on the stack, so when sehtramp patches CONTEXT.Eip to resumeAddr and
//   the stub RETs, execution lands right after the CALL here.
// Call layout note: CALL sehArm pushes 4 (return addr), so the callee's
// FP-relative arg offsets map to OUR locals: faultAddr=8(FP), resume=16(FP),
// arm=20(FP) — exactly where we place them below.
TEXT runtime·sehStackRun(SB),NOSPLIT,$24
	MOVL	faultAddr+48(SP), AX
	MOVL	AX, 8(SP)
	MOVL	riskyFn+52(SP), AX
	TESTL	AX, AX
	JNE		haverf
	LEAL	runtime·riskyRead(SB), AX	// default risky fn
haverf:
	MOVL	AX, 12(SP)
	MOVL	resumeAddr+56(SP), AX
	MOVL	AX, 16(SP)
	XORL	AX, AX
	MOVL	AX, 20(SP)		// hit flag = 0 (normal-completion path)
	CALL	runtime·sehArm(SB)	// arms sehtramp; clobbers AX/CX only
	XORL	AX, AX
	MOVL	0(AX)(FS), CX		// prev = fs:[0]
	MOVL	CX, 0(SP)
	MOVL	$·sehtramp(SB), CX
	MOVL	CX, 4(SP)			// handler
	MOVL	SP, 0(AX)(FS)		// fs:[0] = SP → {prev, handler} ON THE STACK
	// Resume path (v12, corrected): the stub is frameless (no locals → no
	// prologue; arm6ResumeHit is a GLOBAL, FP-independent). At fault SP=F-4
	// (our CALL pushed riskyRead's retaddr = postcall at F-4). Handler patches
	// CONTEXT.Eip=stub: stub body runs, its RET pops F-4 → postcall with
	// SP=F — identical to the normal (no-fault) return where riskyRead's RET
	// pops the same slot. Hit detection: armed-resume counter sehDbg[17]
	// (sehDbg+68) snapshot before/after in 20(SP).
	MOVL	runtime·sehDbg+68(SB), AX
	MOVL	AX, 20(SP)
	CALL	12(SP)			// riskyFn(faultAddr in EAX) → AV here
postcall:
	XORL	AX, AX
	MOVL	0(SP), CX
	MOVL	CX, 0(AX)(FS)		// restore fs:[0] = prev
	MOVL	runtime·sehDbg+68(SB), AX
	CMPL	20(SP), AX
	JEQ		nohit
	MOVL	$1, AX
	RET
nohit:
	XORL	AX, AX
	RET

// runtime·sehStackRunNoFrame(faultAddr, resumeAddr uintptr) int32 — v14:
// arm the filter/chain handler, call riskyRead(faultAddr), NO chain frame
// installed. If the last-chance filter fires and Win98 honors its
// CONTINUE_EXECUTION, execution resumes at resumeAddr and we return 1.
TEXT runtime·sehStackRunNoFrame(SB),NOSPLIT,$16
	// locals 0..12(SP); args at 16(SP)=faultAddr, 20(SP)=resumeAddr
	MOVL	faultAddr+16(SP), AX
	MOVL	AX, 0(SP)
	MOVL	resumeAddr+20(SP), AX
	MOVL	AX, 4(SP)
	MOVL	$1, AX
	MOVL	AX, 8(SP)
	CALL	runtime·sehArm(SB)
	MOVL	runtime·sehDbg+68(SB), AX
	MOVL	AX, 12(SP)		// sehDbg[17] snapshot
	MOVL	0(SP), AX		// faultAddr in EAX for riskyRead
	MOVL	$runtime·riskyRead(SB), CX
	CALL	CX
nfrpost:
	XORL	AX, AX
	MOVL	runtime·sehDbg+68(SB), CX
	CMPL	12(SP), CX
	JEQ		nfrmiss
	MOVL	$1, AX
nfrmiss:
	RET

// v11 risky read: fault address in EAX (set by caller before CALL); READS it
// (AV). NOSPLIT $0 — faulting EIP inside this function; return address (into
// sehStackRun) is at [ESP] when the AV fires. Return value in EAX.
TEXT runtime·riskyRead(SB),NOSPLIT,$0
	MOVL	0(AX), AX
	RET

// win98se-fork batch-1.5 v7 diagnostic: code address of ·sehtramp, so a
// probe can identify our frame while walking the SEH chain.
TEXT runtime·sehTrampAddr(SB),NOSPLIT,$0-4
	LEAL	·sehtramp(SB), AX
	MOVL	AX, ret+0(FP)
	RET

// win98se-fork batch-1.5 v9 diagnostic: address of the static SEH frame.
TEXT runtime·sehFrameAddr(SB),NOSPLIT,$0-4
	LEAL	·sehFrame(SB), AX
	MOVL	AX, ret+0(FP)
	RET

// win98se-fork batch-1.5 v6: arm/disarm the pure-asm armed-resume.
//	func sehArm(faultAddr, resumeEip uintptr, arm int32)
// Go-side entry is REQUIRED to happen outside exception dispatch (normal
// thread context) — the handler only reads these globals.
TEXT runtime·sehArm(SB),NOSPLIT,$0
	MOVL	faultAddr+0(FP), AX
	MOVL	AX, runtime·sehFaultAddr(SB)
	MOVL	resumeEip+8(FP), AX
	MOVL	AX, runtime·sehResumeEip(SB)
	MOVL	arm+12(FP), AX
	MOVL	AX, runtime·sehArmed(SB)
	RET

// Trampoline to resume execution from exception handler.
// This is part of the control flow guard workaround.
// It switches stacks and jumps to the continuation address.
// DX and CX are set above at the end of sigtrampgo
// in the context that starts executing at sigresume.
TEXT runtime·sigresume(SB),NOSPLIT,$0
	ADDL	$1, runtime·sehDbg+36(SB) // [9] win98se-fork probe: did we get here?
	MOVL	DX, SP
	JMP	CX

TEXT runtime·exceptiontramp(SB),NOSPLIT,$0
	MOVL	argframe+0(FP), AX
	MOVL	$const_callbackVEH, CX
	JMP	sigtramp<>(SB)

TEXT runtime·firstcontinuetramp(SB),NOSPLIT,$0-0
	// is never called
	INT	$3

// win98se-fork batch-1.5 v14a BISECT: stock lastcontinuetramp restored
// (v12–v14 custom pure-asm filter SUSPECTED of hanging the guest at process
// startup: v13/v13c/v14 all hung the guest before T16 logged its first line;
// v12 was the last build that booted+ran normally. v14a keeps every other
// v14 change — if normal operation returns, the filter tramp is the cause.)
TEXT runtime·lastcontinuetramp(SB),NOSPLIT,$0-0
	MOVL	argframe+0(FP), AX
	MOVL	$const_callbackLastVCH, CX
	JMP	sigtramp<>(SB)

GLOBL runtime·sehDbgLineBuf(SB), NOPTR, $320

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
