// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// win98se-fork #19: select()-based netpoll replaces the NT IOCP
// implementation. Win9x has no IOCP (CreateIoCompletionPort returns
// ERROR_CALL_NOT_IMPLEMENTED on this guest, measured fork#14) and no
// GetQueuedCompletionStatusEx. Winsock2 select() is the classic Win98
// waiting mechanism (docs/08 phase-2 plan, human-approved).
//
// Design mirrors netpoll_aix.go (on-demand arming + wake channel), with
// two Win98-specific adaptations, both MEASURED on this guest (T20,
// 2026-12-05):
//
//  1. The wake channel is a TCP loopback socketpair (listen/bind/
//     connect/accept), NOT UDP: Win98's select() is event-based for UDP
//     and misses datagrams that arrive while no select is pending
//     (T-B failed, T-B2 passed: pending-at-arrival works, queued-before-
//     select does not; TCP is state-based and reliable).
//  2. UDP sockets registered with the poller get a state-based
//     fallback: when any UDP socket is armed, the select timeout is
//     capped at udpProbePeriod and every pass probes unreported armed
//     UDP sockets with ioctlsocket(FIONREAD). Missed-event datagrams
//     are therefore detected within one probe period (100 ms).
//
// Timer integration is native: the select timeout IS the timer
// deadline; wakeNetPoller -> netpollBreak sends one TCP byte.
// Level-triggered select + arm-on-wait/clear-on-report gives the
// edge-like semantics the generic netpoll.go expects (GOOS gate in
// netpoll.go poll_runtime_pollWait includes windows per this fork).
//
// The 64-entry FD_SETSIZE of Winsock select caps the poll list at
// maxPollFDs user sockets + 1 break socket (docs/08 risk 4).

package runtime

import (
	"internal/runtime/atomic"
	"unsafe"
)

// Winsock constants (winsock2.h).
const (
	_afInet     = 2
	_sockStream = 1
	_sockDgram  = 2
	_ipProtoUDP = 17
	// 127.0.0.1 in sockaddr_in.sin_addr: NETWORK byte order, i.e. bytes
	// 7F 00 00 01 in memory = 0x0100007F on little-endian. (First run
	// used 0x7F000001 = 1.0.0.127 -> bind WSAEADDRNOTAVAIL; fixed the
	// same day, measured.)
	_inAddrLoopbk = 0x0100007F
	_fionbio      = 0x8004667E // ioctlsocket: non-blocking on/off
	_fionread     = 0x4004667F // ioctlsocket: queued bytes (state-based)
	_solSocket    = 0xFFFF
	_soType       = 0x1008
	_socketError  = ^uintptr(0) // INVALID_SOCKET / SOCKET_ERROR
	_wsaEINTR     = 10004
	_ebadf        = 9 // EBADF (unused; distinct codes below replace it)
)

// udpProbePeriod caps the select timeout when any UDP socket is armed
// (ns = 100 ms). Bounds the latency of the FIONREAD fallback probe.
const udpProbePeriod = int64(100000000)

// maxPollFDs is the user-socket cap: Winsock select() fd_set holds
// FD_SETSIZE=64 sockets; one slot is reserved for the break socket.
const maxPollFDs = 63

const (
	pdEventRead  = int32(1)
	pdEventWrite = int32(2)
)

// rawSockaddrIn is sockaddr_in (16 bytes).
type rawSockaddrIn struct {
	family uint16
	portBE uint16
	addr   uint32
	zero   [8]byte
}

// winTimeval is Winsock timeval.
type winTimeval struct {
	sec  int32
	usec int32
}

// winFdSet is Winsock fd_set: a COUNTED ARRAY, not a bitmask
// (measured, docs/04 §11 trap 8).
type winFdSet struct {
	count uint32
	fds   [64]uintptr
}

func (s *winFdSet) add(fd uintptr) bool {
	if s.count >= uint32(len(s.fds)) {
		return false
	}
	s.fds[s.count] = fd
	s.count++
	return true
}

func fdInSet(s *winFdSet, fd uintptr) bool {
	for i := uint32(0); i < s.count; i++ {
		if s.fds[i] == fd {
			return true
		}
	}
	return false
}

var (
	// ws2_32 procs resolved at netpollinit (runtime-owned; the syscall
	// package's LazyDLL path is not reachable from the runtime).
	netpollSelectOK bool // ws2_32 loaded, break pair up; select mode live
	pWsaStartup     stdFunction
	pWsaSocket      stdFunction
	pWsaBind        stdFunction
	pWsaGetsockname stdFunction
	pWsaGetsockopt  stdFunction
	pWsaIoctl       stdFunction
	pWsaListen      stdFunction
	pWsaConnect     stdFunction
	pWsaAccept      stdFunction
	pWsaSend        stdFunction
	pWsaRecv        stdFunction
	pWsaClosesock   stdFunction
	pWsaSelect      stdFunction
	pWsaGetlasterr  stdFunction

	// TCP loopback break channel (socketpair emulated via loopback):
	// rdwake is the recv end (polled, non-blocking), wrwake the send end.
	rdwake uintptr
	wrwake uintptr

	// Poll registry (aix model): fixed array, mutexed; pd.user is the index.
	pds            [maxPollFDs]*pollDesc
	pdFDs          [maxPollFDs]uintptr
	pdEv           [maxPollFDs]int32
	pdUDP          [maxPollFDs]bool // SOCK_DGRAM: needs FIONREAD fallback
	pdCount        int
	mtxpoll        mutex
	mtxset         mutex
	pendingUpdates int32

	netpollWakeSig atomic.Uint32 // used to avoid duplicate calls of netpollBreak

	// fork#14 fallback: if ws2_32 init fails, keep the auto-reset event
	// degrade so non-network programs still run (timers only, no sockets).
	netpollWakeEvent uintptr
)

// netpollLastError returns the Winsock last-error of the current thread.
func netpollLastError() int32 {
	return int32(stdcall(pWsaGetlasterr))
}

// netpollGetProc resolves a ws2_32 export by ASCII name.
func netpollGetProc(dll uintptr, name string) stdFunction {
	var buf [32]byte
	if len(name) >= len(buf) {
		return nil
	}
	copy(buf[:], name)
	buf[len(name)] = 0
	p := stdcall(_GetProcAddress, dll, uintptr(unsafe.Pointer(&buf[0])))
	if p == 0 {
		println("runtime: netpoll: ws2_32 export not found: ", name, " errno=", getlasterror())
		return nil
	}
	return stdFunction(unsafe.Pointer(p))
}

func netpollinit() {
	// fork#14 degrade fallback (kept): wake event for timer-only netpoll.
	netpollWakeEvent = stdcall(_CreateEventA, 0, 0, 0, 0)

	wsname := [...]byte{'w', 's', '2', '_', '3', '2', '.', 'd', 'l', 'l', 0}
	dll := stdcall(_LoadLibraryA, uintptr(unsafe.Pointer(&wsname[0])))
	if dll == 0 {
		println("runtime: netpoll: LoadLibraryA(ws2_32.dll) failed (errno=", getlasterror(), "); netpoll degraded (win98se-fork)")
		return
	}
	fail := func(what string) {
		println("runtime: netpoll: ", what, " failed (winsock errno=", netpollLastError(), "); netpoll degraded (win98se-fork)")
		netpollSelectOK = false
	}

	pWsaStartup = netpollGetProc(dll, "WSAStartup")
	pWsaSocket = netpollGetProc(dll, "socket")
	pWsaBind = netpollGetProc(dll, "bind")
	pWsaGetsockname = netpollGetProc(dll, "getsockname")
	pWsaGetsockopt = netpollGetProc(dll, "getsockopt")
	pWsaIoctl = netpollGetProc(dll, "ioctlsocket")
	pWsaListen = netpollGetProc(dll, "listen")
	pWsaConnect = netpollGetProc(dll, "connect")
	pWsaAccept = netpollGetProc(dll, "accept")
	pWsaSend = netpollGetProc(dll, "send")
	pWsaRecv = netpollGetProc(dll, "recv")
	pWsaClosesock = netpollGetProc(dll, "closesocket")
	pWsaSelect = netpollGetProc(dll, "select")
	pWsaGetlasterr = netpollGetProc(dll, "WSAGetLastError")
	if pWsaStartup == nil || pWsaSocket == nil || pWsaBind == nil ||
		pWsaGetsockname == nil || pWsaGetsockopt == nil || pWsaIoctl == nil ||
		pWsaListen == nil || pWsaConnect == nil || pWsaAccept == nil ||
		pWsaSend == nil || pWsaRecv == nil || pWsaClosesock == nil ||
		pWsaSelect == nil || pWsaGetlasterr == nil {
		fail("resolve exports")
		return
	}

	// Winsock 2.2; accept whatever returns. Harmless if internal/poll
	// has already called WSAStartup (refcounted). 512-byte WSADATA
	// (docs/04 §11 trap 11).
	var wsaData [512]byte
	if int32(stdcall(pWsaStartup, uintptr(0x202), uintptr(unsafe.Pointer(&wsaData[0])))) != 0 {
		fail("WSAStartup")
		return
	}

	// TCP loopback break pair: ls bind(:0) -> getsockname -> listen ->
	// wrwake connect -> rdwake accept -> close ls. All instant on
	// loopback; TCP select is state-based on Win98 (measured).
	ls := stdcall(pWsaSocket, _afInet, _sockStream, 0)
	if ls == _socketError {
		fail("socket(break-listen)")
		return
	}
	sa := rawSockaddrIn{family: _afInet, portBE: 0, addr: _inAddrLoopbk}
	if stdcall(pWsaBind, ls, uintptr(unsafe.Pointer(&sa)), 16) == _socketError {
		fail("bind(break-listen)")
		return
	}
	namelen := int32(16)
	if stdcall(pWsaGetsockname, ls, uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&namelen))) == _socketError {
		fail("getsockname(break-listen)")
		return
	}
	if stdcall(pWsaListen, ls, 1) == _socketError {
		fail("listen(break-listen)")
		return
	}
	wrwake = stdcall(pWsaSocket, _afInet, _sockStream, 0)
	if wrwake == _socketError {
		fail("socket(wrwake)")
		return
	}
	if stdcall(pWsaConnect, wrwake, uintptr(unsafe.Pointer(&sa)), 16) == _socketError {
		fail("connect(wrwake)")
		return
	}
	rdwake = stdcall(pWsaAccept, ls, 0, 0)
	if rdwake == _socketError {
		fail("accept(rdwake)")
		return
	}
	stdcall(pWsaClosesock, ls)
	one := int32(1)
	if stdcall(pWsaIoctl, rdwake, _fionbio, uintptr(unsafe.Pointer(&one))) == _socketError {
		fail("ioctlsocket(rdwake)")
		return
	}
	if stdcall(pWsaIoctl, wrwake, _fionbio, uintptr(unsafe.Pointer(&one))) == _socketError {
		fail("ioctlsocket(wrwake)")
		return
	}

	netpollSelectOK = true
	println("runtime: netpoll: select-mode active, TCP break (win98se-fork #19)")
}

func netpollIsPollDescriptor(fd uintptr) bool {
	if !netpollSelectOK {
		return false
	}
	return fd == rdwake || fd == wrwake
}

// netpollSendBreak sends one byte to rdwake, waking a blocked select.
func netpollSendBreak() {
	var b [1]byte
	stdcall(pWsaSend, wrwake, uintptr(unsafe.Pointer(&b[0])), 1, 0)
	// Errors are not actionable: a full socket buffer means an earlier
	// byte is still pending, which will also wake the poller.
}

// netpollwakeup signals a blocked select that the registry changed
// (aix pattern; caller holds mtxpoll).
func netpollwakeup() {
	if pendingUpdates == 0 {
		pendingUpdates = 1
		netpollSendBreak()
	}
}

// Distinct netpollopen failure codes (self-diagnostic for tests; the
// generic layer only cares zero-vs-nonzero, but T-series logs them).
const (
	errPollNotInit = int32(101)
	errPollNotSock = int32(102)
	errPollFull    = int32(103)
)

func netpollopen(fd uintptr, pd *pollDesc) int32 {
	if !netpollSelectOK {
		return errPollNotInit
	}
	// select() only accepts sockets; reject anything else (files) so one
	// bad fd cannot break the whole select call (WSAENOTSOCK).
	socktype := int32(0)
	typelen := int32(4)
	if stdcall(pWsaGetsockopt, fd, _solSocket, _soType,
		uintptr(unsafe.Pointer(&socktype)), uintptr(unsafe.Pointer(&typelen))) == _socketError {
		return errPollNotSock
	}
	lock(&mtxpoll)
	netpollwakeup()
	lock(&mtxset)
	unlock(&mtxpoll)
	if pdCount >= maxPollFDs {
		unlock(&mtxset)
		return errPollFull // Winsock select fd_set capacity (docs/08 risk 4)
	}
	pd.user = uint32(pdCount)
	pdFDs[pdCount] = fd
	pds[pdCount] = pd
	pdEv[pdCount] = 0
	pdUDP[pdCount] = socktype == _sockDgram
	pdCount++
	unlock(&mtxset)
	return 0
}

func netpollclose(fd uintptr) int32 {
	if !netpollSelectOK {
		return 0
	}
	lock(&mtxpoll)
	netpollwakeup()
	lock(&mtxset)
	unlock(&mtxpoll)
	for i := 0; i < pdCount; i++ {
		if pdFDs[i] == fd {
			pdCount--
			pdFDs[i] = pdFDs[pdCount]
			pds[i] = pds[pdCount]
			pdEv[i] = pdEv[pdCount]
			pdUDP[i] = pdUDP[pdCount]
			pds[i].user = uint32(i)
			pdFDs[pdCount] = 0
			pds[pdCount] = nil
			pdEv[pdCount] = 0
			pdUDP[pdCount] = false
			break
		}
	}
	unlock(&mtxset)
	return 0
}

func netpollarm(pd *pollDesc, mode int) {
	if !netpollSelectOK {
		return
	}
	lock(&mtxpoll)
	netpollwakeup()
	lock(&mtxset)
	unlock(&mtxpoll)
	// mtxset protects us from stale pollDescs (aix comment).
	if int(pd.user) < pdCount && pds[pd.user] == pd {
		switch mode {
		case 'r':
			pdEv[pd.user] |= pdEventRead
		case 'w':
			pdEv[pd.user] |= pdEventWrite
		}
	}
	unlock(&mtxset)
}

// netpollBreak interrupts a select.
func netpollBreak() {
	// Failing to cas indicates there is an in-flight wakeup, so we're done here.
	if !netpollWakeSig.CompareAndSwap(0, 1) {
		return
	}

	if !netpollSelectOK {
		// fork#14 degrade: no winsock; SetEvent wakes a blocked netpoll
		// (auto-reset keeps the signal pending until consumed).
		if netpollWakeEvent != 0 && stdcall(_SetEvent, netpollWakeEvent) == 0 {
			netpollWakeSig.Store(0)
		}
		return
	}

	netpollSendBreak()
}

// netpollDegradedWait implements the fork#14 timer-only fallback: blocks
// on the wake event, never returns ready goroutines.
func netpollDegradedWait(delay int64) (gList, int32) {
	if netpollWakeEvent != 0 {
		var wait uint32
		switch {
		case delay < 0:
			wait = 0xFFFFFFFF // INFINITE
		case delay == 0:
			wait = 0
		case delay > 1e15:
			wait = uint32(1e15 / 1e6)
		case delay < 1e6:
			wait = 1
		default:
			wait = uint32(delay / 1e6)
		}
		mp := getg().m
		if wait != 0 {
			mp.blocked = true
		}
		stdcall(_WaitForSingleObject, netpollWakeEvent, uintptr(wait))
		if wait != 0 {
			mp.blocked = false
		}
		netpollWakeSig.Store(0)
	}
	return gList{}, 0
}

// netpollUdpProbe reports whether fd (an armed UDP socket) has queued
// bytes, via state-based FIONREAD. Used when select() (event-based for
// UDP on Win98) did not report it.
func netpollUdpProbe(fd uintptr) bool {
	n := int32(0)
	if stdcall(pWsaIoctl, fd, _fionread, uintptr(unsafe.Pointer(&n))) == _socketError {
		return false
	}
	return n > 0
}

// netpoll checks for ready network connections.
// Returns a list of goroutines that become runnable,
// and a delta to add to netpollWaiters.
// This must never return an empty list with a non-zero delta.
//
// delay < 0: blocks indefinitely
// delay == 0: does not block, just polls
// delay > 0: block for up to that many nanoseconds
//
//go:nowritebarrierrec
func netpoll(delay int64) (gList, int32) {
	if !netpollSelectOK {
		// Before netpollinit (or after init failure): keep stock/fork#14
		// behavior. Return immediately with nothing ready if no event.
		if netpollWakeEvent != 0 {
			return netpollDegradedWait(delay)
		}
		return gList{}, 0
	}

retry:
	lock(&mtxpoll)
	lock(&mtxset)
	unlock(&mtxpoll)
	pendingUpdates = 0

	var rd, wr winFdSet
	rd.add(rdwake)
	udpArmed := 0
	for i := 0; i < pdCount; i++ {
		if pdEv[i]&pdEventRead != 0 && pdUDP[i] {
			udpArmed++
		}
		switch pdEv[i] {
		case pdEventRead:
			rd.add(pdFDs[i])
		case pdEventWrite:
			wr.add(pdFDs[i])
		case pdEventRead | pdEventWrite:
			rd.add(pdFDs[i])
			wr.add(pdFDs[i])
		}
	}
	var wrp uintptr
	if wr.count > 0 {
		wrp = uintptr(unsafe.Pointer(&wr))
	}

	// Unlike aix we DO poll on delay==0 (select timeout 0 is cheap on
	// Win98), which avoids starving poller waiters while some M stays
	// busy and never enters a blocking netpoll.
	// Cap the wait while UDP sockets are armed so the FIONREAD
	// fallback bounds the latency of select's missed UDP events.
	if udpArmed > 0 && delay != 0 && (delay < 0 || delay > udpProbePeriod) {
		delay = udpProbePeriod
	}
	var tv winTimeval
	var tvp *winTimeval
	switch {
	case delay < 0:
		tvp = nil // INFINITE
	case delay == 0:
		tv = winTimeval{}
		tvp = &tv
	default:
		if delay > 1e15 { // ~11.5 days cap
			delay = 1e15
		}
		tv.sec = int32(delay / 1e9)
		us := (delay % 1e9 + 999) / 1000 // round up, >= 1 us
		if us == 0 {
			us = 1
		}
		tv.usec = int32(us)
		tvp = &tv
	}

	mp := getg().m
	if delay != 0 {
		mp.blocked = true
	}
	// select ignores nfds on Windows (pass 0). select rewrites the sets
	// in place to contain only the ready fds.
	n := stdcall(pWsaSelect, 0, uintptr(unsafe.Pointer(&rd)), wrp, 0,
		uintptr(unsafe.Pointer(tvp)))
	if delay != 0 {
		mp.blocked = false
	}

	if n == _socketError {
		errno := netpollLastError()
		unlock(&mtxset)
		if errno == _wsaEINTR {
			// If a timed sleep was interrupted, just return to
			// recalculate how long we should sleep now.
			if tvp != nil && (tvp.sec != 0 || tvp.usec != 0) {
				return gList{}, 0
			}
			goto retry
		}
		println("runtime: netpoll: select failed (errno=", errno, " len(pds)=", pdCount, ")")
		throw("runtime: netpoll: select failed")
	}

	var toRun gList
	delta := int32(0)
	if n > 0 && fdInSet(&rd, rdwake) {
		// Drain the break channel. Only consume the wakeup signal when
		// blocking; a non-blocking poll must leave it pending for the
		// blocked poller (aix semantics).
		if delay != 0 {
			var b [1]byte
			for {
				r := stdcall(pWsaRecv, rdwake, uintptr(unsafe.Pointer(&b[0])), 1, 0)
				if int32(r) <= 0 {
					break
				}
			}
			netpollWakeSig.Store(0)
		}
		n--
	}
	for i := 0; i < pdCount; i++ {
		var mode int32
		if fdInSet(&rd, pdFDs[i]) {
			mode += 'r'
			pdEv[i] &= ^pdEventRead // disarm; re-armed by next pollWait
		}
		if fdInSet(&wr, pdFDs[i]) {
			mode += 'w'
			pdEv[i] &= ^pdEventWrite
		}
		// Win98 UDP fallback: select is event-based for datagrams and
		// can miss data that arrived while no select was pending
		// (measured T20 T-B vs T-B2, 2026-12-05). FIONREAD is
		// state-based; probe armed UDP sockets select did not report.
		if mode&'r' == 0 && pdEv[i]&pdEventRead != 0 && pdUDP[i] && netpollUdpProbe(pdFDs[i]) {
			mode += 'r'
			pdEv[i] &= ^pdEventRead
		}
		if mode != 0 {
			delta += netpollready(&toRun, pds[i], mode)
			if n > 0 {
				n--
			}
		}
	}
	unlock(&mtxset)
	return toRun, delta
}
