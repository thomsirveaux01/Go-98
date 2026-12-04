// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package runtime

import (
	"internal/abi"
	"internal/runtime/syscall/windows"
	"unsafe"
)

func preventErrorDialogs() {
	errormode := stdcall(_GetErrorMode)
	stdcall(_SetErrorMode, errormode|windows.SEM_FAILCRITICALERRORS|windows.SEM_NOGPFAULTERRORBOX|windows.SEM_NOOPENFILEERRORBOX)

	// win98se-fork: WER (Windows Error Reporting) does not exist on Win98 —
	// WerGetFlags/WerSetFlags calls removed (docs/07 D-1: source-level removal
	// so the imports vanish). The GetErrorMode/SetErrorMode above exist on
	// Win98 and already suppress the critical-errors dialog.
}

// enableWER re-enables Windows error reporting without fault reporting UI.
func enableWER() {
	// re-enable Windows Error Reporting
	errormode := stdcall(_GetErrorMode)
	if errormode&windows.SEM_NOGPFAULTERRORBOX != 0 {
		stdcall(_SetErrorMode, errormode^windows.SEM_NOGPFAULTERRORBOX)
	}
}

// in sys_windows_386.s, sys_windows_amd64.s, and sys_windows_arm64.s
func exceptiontramp()
func firstcontinuetramp()
func lastcontinuetramp()
func sehtramp()
func sigresume()

func initExceptionHandler() {
	// win98se-fork (docs/07 D-4): Win98 has no vectored exception handling —
	// AddVectoredExceptionHandler removed. Batch 1.5: per-thread SEH frames
	// are installed at thread birth (_main for m0, tstart for new Ms — see
	// sys_windows_386.s ·sehtramp), carrying Go's fault handling (nil/AV/
	// divide-by-zero → sigpanic → panics) on Win98.
	// SetUnhandledExceptionFilter (exists on Win98) stays as the last-chance
	// filter for faults Go's SEH chain declines (returns CONTINUE_SEARCH).
	if GOARCH == "386" {
		// use SetUnhandledExceptionFilter for windows-386.
		// note: SetUnhandledExceptionFilter handler won't be called, if debugging.
		stdcall(_SetUnhandledExceptionFilter, abi.FuncPCABI0(lastcontinuetramp))
	} else {
		stdcall(_AddVectoredContinueHandler, 1, abi.FuncPCABI0(firstcontinuetramp))
		stdcall(_AddVectoredContinueHandler, 0, abi.FuncPCABI0(lastcontinuetramp))
	}
}

// isAbort returns true, if context r describes exception raised
// by calling runtime.abort function.
//
//go:nosplit
func isAbort(r *windows.Context) bool {
	pc := r.PC()
	if GOARCH == "386" || GOARCH == "amd64" {
		// In the case of an abort, the exception IP is one byte after
		// the INT3 (this differs from UNIX OSes).
		pc--
	}
	return isAbortPC(pc)
}

// isgoexception reports whether this exception should be translated
// into a Go panic or throw.
//
// It is nosplit to avoid growing the stack in case we're aborting
// because of a stack overflow.
//
//go:nosplit
func isgoexception(info *windows.ExceptionRecord, r *windows.Context) bool {
	// Only handle exception if executing instructions in Go binary
	// (not Windows library code).
	// TODO(mwhudson): needs to loop to support shared libs
	if r.PC() < firstmoduledata.text || firstmoduledata.etext < r.PC() {
		return false
	}

	// Go will only handle some exceptions.
	switch info.ExceptionCode {
	default:
		return false
	case windows.EXCEPTION_ACCESS_VIOLATION:
	case windows.EXCEPTION_IN_PAGE_ERROR:
	case windows.EXCEPTION_INT_DIVIDE_BY_ZERO:
	case windows.EXCEPTION_INT_OVERFLOW:
	case windows.EXCEPTION_FLT_DENORMAL_OPERAND:
	case windows.EXCEPTION_FLT_DIVIDE_BY_ZERO:
	case windows.EXCEPTION_FLT_INEXACT_RESULT:
	case windows.EXCEPTION_FLT_OVERFLOW:
	case windows.EXCEPTION_FLT_UNDERFLOW:
	case windows.EXCEPTION_BREAKPOINT:
	case windows.EXCEPTION_ILLEGAL_INSTRUCTION: // breakpoint arrives this way on arm64
	}
	return true
}

const (
	callbackVEH = iota
	callbackFirstVCH
	callbackLastVCH
)

// win98se-fork batch-1.5 AV-recover instrumentation (temporary): counters
// incremented by sehtramp (asm) and every decline/handle site. Printed by
// winthrow as "SEHDBG ...". Delete once the Win98 AV-recover root cause is
// fixed. Slots:
//
//	[0] sehtramp entered        [1] unwind-guard passed
//	[2] sigtrampgo g==nil       [3] isgoexception=false
//	[4] handled (CONTINUE_EXEC) [5] lastcontinuehandler entered
//	[6] last Record.ExceptionCode seen at sehtramp entry
//	[7] last Record.Flags seen at sehtramp entry
//	[8] sigtrampgo entered      [9] 386 direct-call taken (was sigresume)
//	[10] sigpanic entered       [11] 386 direct-resume returned
//	[12] last Record ptr        [13] last EstablisherFrame ptr
//	[14] last Context ptr       [15] sehtramp reentry-guard declines
//	[16] sehProbeGo calls (v5 bisection; unused in v6)
//	[17] armed-resume hits   [18] last armed-resume fault addr
//	[19] last-chance filter entries (v12)
//	[20] last filter exception code
//	[21] last filter ExceptionAddress
//	[22] filter armed-resume hits
var sehDbg [24]uint32

// sehProbeGo is the batch-1.5 bisection probe (v5): the ONLY Go code sehtramp
// calls this build. It runs on the dedicated handler stack, increments one
// BSS counter, and declines (CONTINUE_SEARCH). Purpose: distinguish "entering
// ANY Go function from the Win98 chain handler is fatal" (process still dies
// silently, no unhandled-filter output) from "Go entry is fine; the fault is
// deeper in sigtrampgo/exceptionhandler/PushCall/resume" (clean winthrow
// traceback + exit 2, sehDbg[16]=1).
//
//go:nosplit
func sehProbeGo() int32 {
	sehDbg[16]++
	return windows.EXCEPTION_CONTINUE_SEARCH
}

// win98se-fork batch-1.5: dedicated stack for the SEH chain handler's Go
// code. Measured 2026-12-04: ANY Go call made from the Win98 chain handler
// hangs the process (bare-asm probe with the same arg reads returns cleanly;
// first Go CALL → title bar frozen, no output — consistent with a nested
// fault/dispatch loop). Leading hypothesis (inference, D7): Win98's
// dispatcher invokes chain handlers on a small/temporary stack; Go's call
// depth (sehtramp → sigtrampgo → exceptionhandler, all nosplit but still
// a few hundred bytes + pushes) overflows it → nested AV → dispatch loop.
// sehtramp therefore switches SP to the top of this static stack before
// calling sigtrampgo and restores the saved dispatch-stack SP before RET.
// sehInHandler is a reentry guard: a second entry while the first is still
// active means our handler code itself faulted — decline (CONTINUE_SEARCH)
// instead of looping. sehSavedSP/sehInHandler are globals: safe on Win98
// because kernel32 serializes exception dispatch (measured 2026-12-04:
// other threads block in kernel32 during dispatch). If a nested fault ever
// leaves sehInHandler=1, the process is already headed for the unhandled
// filter — no recovery path is needed.
const sehHandlerStackSize = 64 << 10

var (
	sehHandlerStackData [sehHandlerStackSize]byte // BSS; unused since v6 (kept for v7 experiments)
	sehHandlerStackTop  uintptr                   // top of data, 8-byte aligned
	sehSavedSP          uintptr                   // dispatch-stack SP to restore before RET
	sehInHandler        uint32                    // reentry guard flag
)

// win98se-fork batch-1.5 v6: pre-armed continuation state, read by the
// pure-asm sehtramp (see sys_windows_386.s). Set ONLY from normal Go thread
// context (never during dispatch).
var (
	sehArmed     uint32  // 1 = armed
	sehFaultAddr uintptr // expected Record->ExceptionAddress
	sehResumeEip uintptr // CONTEXT.Eip value on hit
)

// sehArm is implemented in sys_windows_386.s (pure asm; no Go frame in
// the handler at any point).
func sehArm(faultAddr, resumeEip uintptr, arm int32)

//go:linkname SehArm win98se.SehArm
func SehArm(faultAddr uintptr, resume uintptr, arm int32) {
	sehArm(faultAddr, resume, arm)
}

// sehPush re-installs the SEH chain frame on the calling thread (asm, see
// sys_windows_386.s sehPush note).
func sehPush()

//go:linkname SehPush win98se.SehPush
func SehPush() { sehPush() }

// sehStackRun is the v11 on-stack-frame hypothesis test (asm, see
// sys_windows_386.s note): installs {prev, sehtramp} as an SEH frame on the
// actual thread stack, arms armed-resume, calls the runtime's riskyRead on
// faultAddr, restores fs:[0]. Returns 1 if the continuation ran.
func sehStackRun(faultAddr, riskyFn, resumeAddr uintptr) int32

//go:linkname SehStackRun win98se.SehStackRun
func SehStackRun(faultAddr uintptr, riskyFn uintptr, resumeAddr uintptr) int32 {
	return sehStackRun(faultAddr, riskyFn, resumeAddr)
}

// sehStackRunNoFrame is the v14 filter-only test: armed AV with NO chain
// frame installed — exercises the SetUnhandledExceptionFilter path alone.
func sehStackRunNoFrame(faultAddr, resumeAddr uintptr) int32

//go:linkname SehStackRunNoFrame win98se.SehStackRunNoFrame
func SehStackRunNoFrame(faultAddr uintptr, resumeAddr uintptr) int32 {
	return sehStackRunNoFrame(faultAddr, resumeAddr)
}

// implemented in sys_windows_386.s (LEAL of the asm handler symbol)
func sehTrampAddr() uintptr

//go:linkname SehTrampAddr win98se.SehTrampAddr
func SehTrampAddr() uintptr {
	return sehTrampAddr()
}

// implemented in sys_windows_386.s (LEAL of the static frame)
func sehFrameAddr() uintptr

//go:linkname SehFrameAddr win98se.SehFrameAddr
func SehFrameAddr() uintptr {
	return sehFrameAddr()
}

// win98se-fork batch-1.5 debug facility: exposes the SEH instrumentation
// counters to probes. Pushed to a non-stdlib symbol path so probes can pull
// it (Go's linkname policy otherwise rejects pulls of runtime symbols from
// package main). Probe side:
//
//	//go:linkname sehDbgSnapFn win98se.SehDbgSnapshot
//	func sehDbgSnapFn() [24]uint32
//
//go:linkname SehDbgSnapshot win98se.SehDbgSnapshot
func SehDbgSnapshot() (out [24]uint32) {
	return sehDbg
}

//go:nosplit
func sehDbgLine(tag string) {
	print("SEHDBG ", tag,
		" ", sehDbg[0], " ", sehDbg[1], " ", sehDbg[2], " ", sehDbg[3],
		" ", sehDbg[4], " ", sehDbg[5], " code ", hex(sehDbg[6]),
		" flags ", hex(sehDbg[7]), " sg ", sehDbg[8],
		" resume ", sehDbg[9], " sigpanic ", sehDbg[10],
		" directret ", sehDbg[11],
		" rec ", hex(sehDbg[12]), " frame ", hex(sehDbg[13]),
		" ctx ", hex(sehDbg[14]), " nested ", sehDbg[15],
		" probe ", sehDbg[16], "\n")
}

// sigFetchGSafe is like getg() but without panicking
// when TLS is not set.
// Only implemented on windows/386, which is the only
// arch that loads TLS when calling getg(). Others
// use a dedicated register.
func sigFetchGSafe() *g

func sigFetchG() *g {
	if GOARCH == "386" {
		return sigFetchGSafe()
	}
	return getg()
}

// sigtrampgo is called from the exception handler function, sigtramp,
// written in assembly code.
// Return EXCEPTION_CONTINUE_EXECUTION if the exception is handled,
// else return EXCEPTION_CONTINUE_SEARCH.
//
// It is nosplit for the same reason as exceptionhandler.
//
//go:nosplit
func sigtrampgo(ep *windows.ExceptionPointers, kind int) int32 {
	sehDbg[8]++ // bisection: reached sigtrampgo (before sigFetchG)
	gp := sigFetchG()
	if gp == nil {
		sehDbg[2]++
		return windows.EXCEPTION_CONTINUE_SEARCH
	}

	var fn func(info *windows.ExceptionRecord, r *windows.Context, gp *g) int32
	switch kind {
	case callbackVEH:
		fn = exceptionhandler
	case callbackFirstVCH:
		fn = firstcontinuehandler
	case callbackLastVCH:
		fn = lastcontinuehandler
	default:
		throw("unknown sigtramp callback")
	}

	// Check if we are running on g0 stack, and if we are,
	// call fn directly instead of creating the closure.
	// for the systemstack argument.
	//
	// A closure can't be marked as nosplit, so it might
	// call morestack if we are at the g0 stack limit.
	// If that happens, the runtime will call abort
	// and end up in sigtrampgo again.
	// TODO: revisit this workaround if/when closures
	// can be compiled as nosplit.
	//
	// Note that this scenario should only occur on
	// TestG0StackOverflow. Any other occurrence should
	// be treated as a bug.
	var ret int32
	if GOARCH == "386" {
		// win98se-fork D-4 (batch 1.5): call fn DIRECTLY on the current
		// stack. systemstack()/mcall's g0 stack switch has never run from
		// an OS exception-dispatch context on Win98 — measured 2026-12-04:
		// with the stock systemstack path, T16 HUNG inside dispatch (title
		// bar stayed "T16", no winthrow output). exceptionhandler is
		// nosplit and does no stack growth, so no switch is required.
		sehDbg[9]++ // marker: direct-call path taken (replaces sigresume marker on 386)
		ret = fn(ep.Record, ep.Context, gp)
	} else if gp != gp.m.g0 {
		systemstack(func() {
			ret = fn(ep.Record, ep.Context, gp)
		})
	} else {
		ret = fn(ep.Record, ep.Context, gp)
	}
	if ret == windows.EXCEPTION_CONTINUE_SEARCH {
		return ret
	}

	// win98se-fork D-4 (batch 1.5): on windows/386 (Win98 target) resume
	// DIRECTLY into the sigpanic0 call exceptionhandler pushed: EIP/ESP are
	// already patched in the context, ESP stays on the goroutine stack
	// (measured, run 12: Win98 honors patched EIP with goroutine-stack ESP
	// and resumes there). The stock sigresume detour below passes the
	// resume SP/PC through the context's EDX/ECX registers; on Win98 that
	// dies silently (measured 2026-12-04: handler returned
	// CONTINUE_EXECUTION, process vanished with zero output — consistent
	// with the Win98 dispatch epilogue clobbering EDX/ECX around context
	// restore, so sigresume JMPs to garbage inside VMM → silent kill).
	if GOARCH == "386" {
		// NO I/O here: kernel32 is not reentrant during Win98 exception
		// dispatch — a print()/WriteFile from the handler path BSODed the
		// guest at BFF87EDF (fatal 0E, system heap) on 2026-12-04. Counters
		// only; the probe reads them via go:linkname outside dispatch.
		sehDbg[11]++
		return ret
	}

	// Check if we need to set up the control flow guard workaround.
	// On Windows, the stack pointer in the context must lie within
	// system stack limits when we resume from exception.
	// Store the resume SP and PC in alternate registers
	// and return to sigresume on the g0 stack.
	// sigresume makes no use of the stack at all,
	// loading SP from RX and jumping to RY, being RX and RY two scratch registers.
	// Note that blindly smashing RX and RY is only safe because we know sigpanic
	// will not actually return to the original frame, so the registers
	// are effectively dead. But this does mean we can't use the
	// same mechanism for async preemption.
	if ep.Context.PC() == abi.FuncPCABI0(sigresume) {
		// sigresume has already been set up by a previous exception.
		return ret
	}
	prepareContextForSigResume(ep.Context)
	ep.Context.SetSP(gp.m.g0.sched.sp)
	ep.Context.SetPC(abi.FuncPCABI0(sigresume))
	return ret
}

// Called by sigtramp from Windows VEH handler.
// Return value signals whether the exception has been handled (EXCEPTION_CONTINUE_EXECUTION)
// or should be made available to other handlers in the chain (EXCEPTION_CONTINUE_SEARCH).
//
// This is nosplit to avoid growing the stack until we've checked for
// _EXCEPTION_BREAKPOINT, which is raised by abort() if we overflow the g0 stack.
//
//go:nosplit
func exceptionhandler(info *windows.ExceptionRecord, r *windows.Context, gp *g) int32 {
	sehDbg[6] = uint32(info.ExceptionCode)
	sehDbg[7] = info.ExceptionFlags
	// (stage-2 bisection block removed 2026-12-04: full handler now runs on
	// the dedicated handler stack installed by sehtramp — see
	// sehHandlerStackData above.)
	if !isgoexception(info, r) {
		sehDbg[3]++
		return windows.EXCEPTION_CONTINUE_SEARCH
	}

	if gp.throwsplit || isAbort(r) {
		// We can't safely sigpanic because it may grow the stack.
		// Or this is a call to abort.
		// Don't go through any more of the Windows handler chain.
		// Crash now.
		winthrow(info, r, gp)
	}

	// After this point, it is safe to grow the stack.

	// Make it look like a call to the signal func.
	// Have to pass arguments out of band since
	// augmenting the stack frame would break
	// the unwinding code.
	gp.sig = info.ExceptionCode
	gp.sigcode0 = info.ExceptionInformation[0]
	gp.sigcode1 = info.ExceptionInformation[1]
	gp.sigpc = r.PC()

	// Only push runtime·sigpanic if r.ip() != 0.
	// If r.ip() == 0, probably panicked because of a
	// call to a nil func. Not pushing that onto sp will
	// make the trace look like a call to runtime·sigpanic instead.
	// (Otherwise the trace will end at runtime·sigpanic and we
	// won't get to see who faulted.)
	// Also don't push a sigpanic frame if the faulting PC
	// is the entry of asyncPreempt. In this case, we suspended
	// the thread right between the fault and the exception handler
	// starting to run, and we have pushed an asyncPreempt call.
	// The exception is not from asyncPreempt, so not to push a
	// sigpanic call to make it look like that. Instead, just
	// overwrite the PC. (See issue #35773)
	if r.PC() != 0 && r.PC() != abi.FuncPCABI0(asyncPreempt) {
		r.PushCall(abi.FuncPCABI0(sigpanic0), r.PC())
	} else {
		// Not safe to push the call. Just clobber the frame.
		r.SetPC(abi.FuncPCABI0(sigpanic0))
	}
	sehDbg[4]++
	return windows.EXCEPTION_CONTINUE_EXECUTION
}

// sehhandler is reached as part of the SEH chain.
//
// It is nosplit for the same reason as exceptionhandler.
//
//go:nosplit
func sehhandler(_ *windows.ExceptionRecord, _ uint64, _ *windows.Context, dctxt *windows.DISPATCHER_CONTEXT) int32 {
	g0 := getg()
	if g0 == nil || g0.m.curg == nil {
		// No g available, nothing to do here.
		return windows.EXCEPTION_CONTINUE_SEARCH_SEH
	}
	// The Windows SEH machinery will unwind the stack until it finds
	// a frame with a handler for the exception or until the frame is
	// outside the stack boundaries, in which case it will call the
	// UnhandledExceptionFilter. Unfortunately, it doesn't know about
	// the goroutine stack, so it will stop unwinding when it reaches the
	// first frame not running in g0. As a result, neither non-Go exceptions
	// handlers higher up the stack nor UnhandledExceptionFilter will be called.
	//
	// To work around this, manually unwind the stack until the top of the goroutine
	// stack is reached, and then pass the control back to Windows.
	gp := g0.m.curg
	ctxt := dctxt.Ctx()
	var base, sp uintptr
	for {
		entry := stdcall(_RtlLookupFunctionEntry, ctxt.PC(), uintptr(unsafe.Pointer(&base)), 0)
		if entry == 0 {
			break
		}
		stdcall(_RtlVirtualUnwind, 0, base, ctxt.PC(), entry, uintptr(unsafe.Pointer(ctxt)), 0, uintptr(unsafe.Pointer(&sp)), 0)
		if sp < gp.stack.lo || gp.stack.hi <= sp {
			break
		}
	}
	return windows.EXCEPTION_CONTINUE_SEARCH_SEH
}

// It seems Windows searches ContinueHandler's list even
// if ExceptionHandler returns EXCEPTION_CONTINUE_EXECUTION.
// firstcontinuehandler will stop that search,
// if exceptionhandler did the same earlier.
//
// It is nosplit for the same reason as exceptionhandler.
//
//go:nosplit
func firstcontinuehandler(info *windows.ExceptionRecord, r *windows.Context, gp *g) int32 {
	if !isgoexception(info, r) {
		return windows.EXCEPTION_CONTINUE_SEARCH
	}
	return windows.EXCEPTION_CONTINUE_EXECUTION
}

// lastcontinuehandler is reached, because runtime cannot handle
// current exception. lastcontinuehandler will print crash info and exit.
//
// It is nosplit for the same reason as exceptionhandler.
//
//go:nosplit
func lastcontinuehandler(info *windows.ExceptionRecord, r *windows.Context, gp *g) int32 {
	sehDbg[5]++
	if islibrary || isarchive {
		// Go DLL/archive has been loaded in a non-go program.
		// If the exception does not originate from go, the go runtime
		// should not take responsibility of crashing the process.
		return windows.EXCEPTION_CONTINUE_SEARCH
	}

	// VEH is called before SEH, but arm64 MSVC DLLs use SEH to trap
	// illegal instructions during runtime initialization to determine
	// CPU features, so if we make it to the last handler and we're
	// arm64 and it's an illegal instruction and this is coming from
	// non-Go code, then assume it's this runtime probing happen, and
	// pass that onward to SEH.
	if GOARCH == "arm64" && info.ExceptionCode == windows.EXCEPTION_ILLEGAL_INSTRUCTION &&
		(r.PC() < firstmoduledata.text || firstmoduledata.etext < r.PC()) {
		return windows.EXCEPTION_CONTINUE_SEARCH
	}

	winthrow(info, r, gp)
	return 0 // not reached
}

// Always called on g0. gp is the G where the exception occurred.
//
//go:nosplit
func winthrow(info *windows.ExceptionRecord, r *windows.Context, gp *g) {
	g0 := getg()

	if panicking.Load() != 0 { // traceback already printed
		exit(2)
	}
	panicking.Store(1)

	// In case we're handling a g0 stack overflow, blow away the
	// g0 stack bounds so we have room to print the traceback. If
	// this somehow overflows the stack, the OS will trap it.
	g0.stack.lo = 0
	g0.stackguard0 = g0.stack.lo + stackGuard
	g0.stackguard1 = g0.stackguard0

	print("Exception ", hex(info.ExceptionCode), " ", hex(info.ExceptionInformation[0]), " ", hex(info.ExceptionInformation[1]), " ", hex(r.PC()), "\n")
	sehDbgLine("throw")

	print("PC=", hex(r.PC()), "\n")
	if g0.m.incgo && gp == g0.m.g0 && g0.m.curg != nil {
		if iscgo {
			print("signal arrived during external code execution\n")
		}
		gp = g0.m.curg
	}
	print("\n")

	g0.m.throwing = throwTypeRuntime
	g0.m.caughtsig.set(gp)

	level, _, docrash := gotraceback()
	if level > 0 {
		tracebacktrap(r.PC(), r.SP(), r.LR(), gp)
		tracebackothers(gp)
		dumpregs(r)
	}

	if docrash {
		dieFromException(info, r)
	}

	exit(2)
}

func sigpanic() {
	sehDbg[10]++ // counter only — no I/O (may run inside dispatch context)
	gp := getg()
	if !canpanic() {
		throw("unexpected signal during runtime execution")
	}

	switch gp.sig {
	case windows.EXCEPTION_ACCESS_VIOLATION, windows.EXCEPTION_IN_PAGE_ERROR:
		if gp.sigcode1 < 0x1000 {
			panicmem()
		}
		if gp.paniconfault {
			panicmemAddr(gp.sigcode1)
		}
		if inUserArenaChunk(gp.sigcode1) {
			// We could check that the arena chunk is explicitly set to fault,
			// but the fact that we faulted on accessing it is enough to prove
			// that it is.
			print("accessed data from freed user arena ", hex(gp.sigcode1), "\n")
		} else {
			print("unexpected fault address ", hex(gp.sigcode1), "\n")
		}
		throw("fault")
	case windows.EXCEPTION_INT_DIVIDE_BY_ZERO:
		panicdivide()
	case windows.EXCEPTION_INT_OVERFLOW:
		panicoverflow()
	case windows.EXCEPTION_FLT_DENORMAL_OPERAND,
		windows.EXCEPTION_FLT_DIVIDE_BY_ZERO,
		windows.EXCEPTION_FLT_INEXACT_RESULT,
		windows.EXCEPTION_FLT_OVERFLOW,
		windows.EXCEPTION_FLT_UNDERFLOW:
		panicfloat()
	}
	throw("fault")
}

// Following are not implemented.

func initsig(preinit bool) {
	// win98se-fork batch-1.5: dedicated SEH handler stack top (see
	// sehHandlerStackData above). The asm entries (_rt0_386_windows/_main)
	// also set this before rt0_go runs, so the handler is covered even for
	// faults earlier than initsig; this is the Go-side belt-and-braces.
	top := uintptr(unsafe.Pointer(&sehHandlerStackData[0])) + sehHandlerStackSize
	sehHandlerStackTop = top &^ 7
}

func sigenable(sig uint32) {
}

func sigdisable(sig uint32) {
}

func sigignore(sig uint32) {
}

func signame(sig uint32) string {
	return ""
}

//go:nosplit
func crash() {
	dieFromException(nil, nil)
}

// dieFromException raises an exception that bypasses all exception handlers.
// This provides the expected exit status for the shell.
//
//go:nosplit
func dieFromException(info *windows.ExceptionRecord, r *windows.Context) {
	if info == nil {
		gp := getg()
		if gp.sig != 0 {
			// Try to reconstruct an exception record from
			// the exception information stored in gp.
			info = &windows.ExceptionRecord{
				ExceptionAddress: gp.sigpc,
				ExceptionCode:    gp.sig,
				NumberParameters: 2,
			}
			info.ExceptionInformation[0] = gp.sigcode0
			info.ExceptionInformation[1] = gp.sigcode1
		} else {
			// By default, a failing Go application exits with exit code 2.
			// Use this value when gp does not contain exception info.
			info = &windows.ExceptionRecord{
				ExceptionCode: 2,
			}
		}
	}
	// win98se-fork: RaiseFailFastException does not exist on Win98. Exit with
	// code 2 (Go's conventional crash status) instead.
	stdcall(_ExitProcess, 2)
}

// gsignalStack is unused on Windows.
type gsignalStack struct{}
