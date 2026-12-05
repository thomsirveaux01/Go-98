// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package poll

import (
	"errors"
	"internal/race"
	"internal/syscall/windows"
	"io"
	"runtime"
	"sync"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

var (
	initErr error
	ioSync  uint64
)

// ifsHandlesOnly returns true if the system only has IFS handles for TCP sockets.
// See https://support.microsoft.com/kb/2568167 for details.
var ifsHandlesOnly = sync.OnceValue(func() bool {
	protos := [2]int32{syscall.IPPROTO_TCP, 0}
	var buf [32]syscall.WSAProtocolInfo
	len := uint32(unsafe.Sizeof(buf))
	n, err := syscall.WSAEnumProtocols(&protos[0], &buf[0], &len)
	if err != nil {
		return false
	}
	for i := range n {
		if buf[i].ServiceFlags1&syscall.XP1_IFS_HANDLES == 0 {
			return false
		}
	}
	return true
})

// canSkipCompletionPortOnSuccess returns true if we use FILE_SKIP_COMPLETION_PORT_ON_SUCCESS for the given handle.
// See https://support.microsoft.com/kb/2568167 for details.
func canSkipCompletionPortOnSuccess(h syscall.Handle, isSocket bool) bool {
	if !isSocket {
		// Non-socket handles can use SetFileCompletionNotificationModes without problems.
		return true
	}
	if ifsHandlesOnly() {
		// If the system only has IFS handles for TCP sockets, then there is nothing else to check.
		return true
	}
	var info syscall.WSAProtocolInfo
	size := int32(unsafe.Sizeof(info))
	if syscall.Getsockopt(h, syscall.SOL_SOCKET, windows.SO_PROTOCOL_INFOW, (*byte)(unsafe.Pointer(&info)), &size) != nil {
		return false
	}
	return info.ServiceFlags1&syscall.XP1_IFS_HANDLES != 0
}

// InitWSA initiates the use of the Winsock DLL by the current process.
// It is called from the net package at init time to avoid
// loading ws2_32.dll when net is not used.
var InitWSA = sync.OnceFunc(func() {
	var d syscall.WSAData
	e := syscall.WSAStartup(uint32(0x202), &d)
	if e != nil {
		initErr = e
	}
})

// operation contains superset of data necessary to perform all async IO.
type operation struct {
	// Used by IOCP interface, it must be first field
	// of the struct, as our code relies on it.
	o syscall.Overlapped

	// fields used by runtime.netpoll
	runtimeCtx uintptr
	mode       int32
}

func (o *operation) setOffset(off int64) {
	o.o.OffsetHigh = uint32(off >> 32)
	o.o.Offset = uint32(off)
}

func (fd *FD) overlapped(o *operation) *syscall.Overlapped {
	if fd.isBlocking {
		// Don't return the overlapped object if the file handle
		// doesn't use overlapped I/O. It could be used, but
		// that would then use the file pointer stored in the
		// overlapped object rather than the real file pointer.
		return nil
	}
	return &o.o
}

func newWsaBuf(b []byte) *syscall.WSABuf {
	return &syscall.WSABuf{Buf: unsafe.SliceData(b), Len: uint32(len(b))}
}

var wsaBufsPool = sync.Pool{
	New: func() any {
		buf := make([]syscall.WSABuf, 0, 16)
		return &buf
	},
}

func newWSABufs(buf *[][]byte) *[]syscall.WSABuf {
	bufsPtr := wsaBufsPool.Get().(*[]syscall.WSABuf)
	*bufsPtr = (*bufsPtr)[:0]
	for _, b := range *buf {
		if len(b) == 0 {
			*bufsPtr = append(*bufsPtr, syscall.WSABuf{})
			continue
		}
		for len(b) > maxRW {
			*bufsPtr = append(*bufsPtr, syscall.WSABuf{Len: maxRW, Buf: &b[0]})
			b = b[maxRW:]
		}
		if len(b) > 0 {
			*bufsPtr = append(*bufsPtr, syscall.WSABuf{Len: uint32(len(b)), Buf: &b[0]})
		}
	}
	return bufsPtr
}

func freeWSABufs(bufsPtr *[]syscall.WSABuf) {
	// Clear pointers to buffers so they can be released by garbage collector.
	bufs := *bufsPtr
	for i := range bufs {
		bufs[i].Buf = nil
	}
	// Proper usage of a sync.Pool requires each entry to have approximately
	// the same memory cost. To obtain this property when the stored type
	// contains a variably-sized buffer, we add a hard limit on the maximum buffer
	// to place back in the pool.
	//
	// See https://go.dev/issue/23199
	if cap(*bufsPtr) > 128 {
		*bufsPtr = nil
	}
	wsaBufsPool.Put(bufsPtr)
}

// wsaMsgPool is a pool of WSAMsg structures that can only hold a single WSABuf.
var wsaMsgPool = sync.Pool{
	New: func() any {
		return &windows.WSAMsg{
			Buffers:     &syscall.WSABuf{},
			BufferCount: 1,
		}
	},
}

// newWSAMsg creates a new WSAMsg with the provided parameters.
// Use [freeWSAMsg] to free it.
func newWSAMsg(p []byte, oob []byte, flags int, rsa *wsaRsa) *windows.WSAMsg {
	// The returned object can't be allocated in the stack because it is accessed asynchronously
	// by Windows in between several system calls. If the stack frame is moved while that happens,
	// then Windows may access invalid memory.

	// Use a pool to reuse allocations.
	msg := wsaMsgPool.Get().(*windows.WSAMsg)
	msg.Buffers.Len = uint32(len(p))
	msg.Buffers.Buf = unsafe.SliceData(p)
	if len(oob) > 0 {
		msg.Control = syscall.WSABuf{
			Len: uint32(len(oob)),
			Buf: unsafe.SliceData(oob),
		}
	}
	msg.Flags = uint32(flags)
	if rsa != nil {
		msg.Name = &rsa.name
		msg.Namelen = rsa.namelen
	}
	return msg
}

func freeWSAMsg(msg *windows.WSAMsg) {
	// Clear pointers to buffers so they can be released by garbage collector.
	msg.Name = nil
	msg.Namelen = 0
	msg.Buffers.Len = 0
	msg.Buffers.Buf = nil
	msg.Control.Len = 0
	msg.Control.Buf = nil
	wsaMsgPool.Put(msg)
}

// wsaRsa bundles a [syscall.RawSockaddrAny] with its length for efficient caching.
//
// When used by WSARecvFrom, wsaRsa must be on the heap. See
// https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsarecvfrom.
type wsaRsa struct {
	name    syscall.RawSockaddrAny
	namelen int32
}

var wsaRsaPool = sync.Pool{
	New: func() any {
		return new(wsaRsa)
	},
}

func newWSARsa() *wsaRsa {
	rsa := wsaRsaPool.Get().(*wsaRsa)
	rsa.name = syscall.RawSockaddrAny{}
	rsa.namelen = int32(unsafe.Sizeof(syscall.RawSockaddrAny{}))
	return rsa
}

var operationPool = sync.Pool{
	New: func() any {
		return new(operation)
	},
}

// waitIO waits for the IO operation to complete,
// handling cancellation if necessary.
func (fd *FD) waitIO(o *operation) error {
	if o.o.HEvent != 0 {
		// The overlapped handle is not added to the runtime poller,
		// the only way to wait for the IO to complete is block until
		// the overlapped event is signaled.
		_, err := syscall.WaitForSingleObject(o.o.HEvent, syscall.INFINITE)
		return err
	}
	// Wait for our request to complete.
	err := fd.pd.wait(int(o.mode), fd.isFile)
	switch err {
	case nil:
		// IO completed successfully.
	case ErrNetClosing, ErrFileClosing, ErrDeadlineExceeded:
		// IO interrupted by "close" or "timeout", cancel our request.
		// ERROR_NOT_FOUND can be returned when the request succeded
		// between the time wait returned and CancelIoEx was executed.
		if err := syscall.CancelIoEx(fd.Sysfd, &o.o); err != nil && err != syscall.ERROR_NOT_FOUND {
			// TODO(brainman): maybe do something else, but panic.
			panic(err)
		}
		fd.pd.waitCanceled(int(o.mode))
	default:
		// No other error is expected.
		panic("unexpected runtime.netpoll error: " + err.Error())
	}
	return err
}

// execIO executes a single IO operation o.
// It supports both synchronous and asynchronous IO.
// pinPtrs is a list of pointers that will be pinned to a fixed location in memory
// during the lifetime of the operation.
func (fd *FD) execIO(
	mode int,
	submit func(o *operation) (uint32, error),
	pinPtrs ...any,
) (int, error) {
	// Notify runtime netpoll about starting IO.
	err := fd.pd.prepare(mode, fd.isFile)
	if err != nil {
		return 0, err
	}
	o := operationPool.Get().(*operation)
	defer operationPool.Put(o)
	*o = operation{
		runtimeCtx: fd.pd.runtimeCtx,
		mode:       int32(mode),
	}
	o.setOffset(fd.offset)
	if !fd.isBlocking {
		var pinner *runtime.Pinner
		if mode == 'r' {
			pinner = &fd.readPinner
		} else {
			pinner = &fd.writePinner
		}
		defer pinner.Unpin()

		pinner.Pin(o)
		for _, ptr := range pinPtrs {
			pinner.Pin(ptr)
		}

		if !fd.associated {
			// If the handle is opened for overlapped IO but we can't
			// use the runtime poller, then we need to use an
			// event to wait for the IO to complete.
			h, err := windows.CreateEvent(nil, 0, 0, nil)
			if err != nil {
				// This shouldn't happen when all CreateEvent arguments are zero.
				panic(err)
			}
			// Set the low bit so that the external IOCP doesn't receive the completion packet.
			o.o.HEvent = h | 1
			defer syscall.CloseHandle(h)
		}
	}
	// Start IO.
	qty, err := submit(o)
	var waitErr error
	// Blocking operations shouldn't return ERROR_IO_PENDING.
	// Continue without waiting if that happens.
	if !fd.isBlocking && (err == syscall.ERROR_IO_PENDING || (err == nil && fd.waitOnSuccess)) {
		// IO started asynchronously or completed synchronously but
		// a sync notification is required. Wait for it to complete.
		waitErr = fd.waitIO(o)
		if fd.isFile {
			err = windows.GetOverlappedResult(fd.Sysfd, &o.o, &qty, false)
		} else {
			var flags uint32
			err = windows.WSAGetOverlappedResult(fd.Sysfd, &o.o, &qty, false, &flags)
		}
	}
	switch err {
	case syscall.ERROR_OPERATION_ABORTED:
		// ERROR_OPERATION_ABORTED may have been caused by us. In that case,
		// map it to our own error. Don't do more than that, each submitted
		// function may have its own meaning for each error.
		if waitErr != nil {
			// IO canceled by the poller while waiting for completion.
			err = waitErr
		} else if fd.kind == kindPipe && fd.closing() {
			// Close uses CancelIoEx to interrupt concurrent I/O for pipes.
			// If the fd is a pipe and the Write was interrupted by CancelIoEx,
			// we assume it is interrupted by Close.
			err = errClosing(fd.isFile)
		}
	case windows.ERROR_IO_INCOMPLETE:
		// waitIO couldn't wait for the IO to complete.
		if waitErr != nil {
			// The wait error will be more informative.
			err = waitErr
		}
	}
	return int(qty), err
}

// wsaFIONBIO is the ioctlsocket FIONBIO code (win98se-fork #20; syscall
// package has no constant for it).
// Value is negative as int32: 0x8004667E overflows int32 range.
const wsaFIONBIO int32 = -2147221122 // 0x8004667E

// soError is SOL_SOCKET/SO_ERROR (0x1007); syscall package lacks the constant.
const soError = 0x1007

// procIoctlsocket is ws2_32!ioctlsocket (win98se-fork #20).
var procIoctlsocket = syscall.NewLazyDLL("ws2_32.dll").NewProc("ioctlsocket")

// setSockNonblock puts a socket in non-blocking mode via
// ioctlsocket(FIONBIO). Measured on Win98 (T21 run 8/9): the call only
// succeeds when the FIONBIO code is an untyped constant literal at the
// Call site — the same value through an int32 typed const, variable, or
// function parameter fails with WSAEINVAL (10022). Do not "clean up".
func setSockNonblock(s syscall.Handle) error {
	one := int32(1)
	r, _, e := procIoctlsocket.Call(uintptr(s), 0x8004667E /*FIONBIO*/, uintptr(unsafe.Pointer(&one)))
	if int32(r) == -1 {
		return e
	}
	return nil
}

// sockIOLoop is the win98se-fork #20 blocking+runtime-poller socket IO
// model. Win98 has no overlapped IOCP (fork#14 measured), so sockets are
// put in non-blocking mode at Init and every socket op retries through
// the select()-based runtime poller (fork#19) - the unix fd_posix model,
// proven on this guest by T20. op performs one non-blocking attempt.
func (fd *FD) sockIOLoop(mode int, op func() (int, error)) (int, error) {
	for {
		n, err := op()
		if err == nil {
			return n, nil
		}
		if errno, ok := err.(syscall.Errno); ok && errno == syscall.WSAEWOULDBLOCK && fd.pd.pollable() {
			if perr := fd.pd.prepare(mode, fd.isFile); perr != nil {
				return n, perr
			}
			if werr := fd.pd.wait(mode, fd.isFile); werr != nil {
				return n, werr
			}
			continue
		}
		return n, err
	}
}

// FD is a file descriptor. The net and os packages embed this type in
// a larger type representing a network connection or OS file.
type FD struct {
	// Lock sysfd and serialize access to Read and Write methods.
	fdmu fdMutex

	// System file descriptor. Immutable until Close.
	Sysfd syscall.Handle

	// I/O poller.
	pd pollDesc

	// The file offset for the next read or write.
	// Overlapped IO operations don't use the real file pointer,
	// so we need to keep track of the offset ourselves.
	offset int64

	// For console I/O.
	lastbits       []byte   // first few bytes of the last incomplete rune in last write
	readuint16     []uint16 // buffer to hold uint16s obtained with ReadConsole
	readbyte       []byte   // buffer to hold decoding of readuint16 from utf16 to utf8
	readbyteOffset int      // readbyte[readOffset:] is yet to be consumed with file.Read

	// Semaphore signaled when file is closed.
	csema uint32

	// Don't wait from completion port notifications for successful
	// operations that complete synchronously.
	waitOnSuccess bool

	// Whether this is a streaming descriptor, as opposed to a
	// packet-based descriptor like a UDP socket.
	IsStream bool

	// Whether a zero byte read indicates EOF. This is false for a
	// message based socket connection.
	ZeroReadIsEOF bool

	// KeepFileCompletionModes prevents Init from changing the file object's
	// completion notification modes.
	KeepFileCompletionModes bool

	// Whether the handle is owned by os.File.
	isFile bool

	// The kind of this file.
	kind fileKind

	// Whether FILE_FLAG_OVERLAPPED was not set when opening the file.
	isBlocking bool

	// Whether the handle is currently associated with the IOCP.
	associated bool

	// readPinner and writePinner are automatically unpinned
	// before execIO returns.
	readPinner  runtime.Pinner
	writePinner runtime.Pinner
}

// setOffset sets the offset fields of the overlapped object
// to the given offset. The fd read/write lock must be held.
//
// Overlapped IO operations don't update the offset fields
// of the overlapped object nor the file pointer automatically,
// so we do that manually here.
// Note that this is a best effort that only works if the file
// pointer is completely owned by this operation. We could
// call seek to allow other processes or other operations on the
// same file to see the updated offset. That would be inefficient
// and won't work for concurrent operations anyway. If concurrent
// operations are needed, then the caller should serialize them
// using an external mechanism.
func (fd *FD) setOffset(off int64) {
	fd.offset = off
}

// addOffset adds the given offset to the current offset.
func (fd *FD) addOffset(off int) {
	fd.offset += int64(off)
}

// fileKind describes the kind of file.
type fileKind byte

const (
	kindNet fileKind = iota
	kindFile
	kindConsole
	kindPipe
)

// Init initializes the FD. The Sysfd field should already be set.
// This can be called multiple times on a single FD.
// The net argument is a network name from the net package (e.g., "tcp"),
// or "file" or "console" or "dir".
// Set pollable to true if fd should be managed by runtime netpoll.
// Pollable must be set to true for overlapped fds.
func (fd *FD) Init(net string, pollable bool) error {
	if initErr != nil {
		return initErr
	}

	switch net {
	case "file":
		fd.kind = kindFile
	case "console":
		fd.kind = kindConsole
	case "pipe":
		fd.kind = kindPipe
	default:
		// We don't actually care about the various network types.
		fd.kind = kindNet
	}
	fd.isFile = fd.kind != kindNet
	fd.isBlocking = !pollable

	if !pollable {
		return nil
	}

	// The default behavior of the Windows I/O manager is to queue a completion
	// port entry for successful operations that complete synchronously when
	// the handle is opened for overlapped I/O. We will try to disable that
	// behavior below, as it requires an extra syscall.
	fd.waitOnSuccess = true

	// win98se-fork: ntdll!NtQueryInformationFile is absent on Win98 and
	// the generated LazyProc wrapper panics on missing exports
	// (measured 2026-12-05). Probe first; when absent behave as the
	// "query failed" path already does below.
	ntqifAvailable := procNtQueryInformationFileProbe.Find() == nil

	if fd.KeepFileCompletionModes && !ntqifAvailable {
		fd.waitOnSuccess = false
		return nil
	}

	if fd.KeepFileCompletionModes {
		// Query the existing skip-success mode so we don't wait for a
		// suppressed completion or skip waiting for an expected one.
		var info windows.FILE_IO_COMPLETION_NOTIFICATION_INFORMATION
		if err := windows.NtQueryInformationFile(fd.Sysfd, &windows.IO_STATUS_BLOCK{},
			unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), windows.FileIoCompletionNotificationInformation); err != nil {
			// Without knowing the modes, neither waiting for a completion
			// packet on success nor skipping it is safe. Leave the handle
			// unassociated and use explicit events for pending I/O instead.
			// Inline success needs no wait, and deadlines are unavailable.
			fd.waitOnSuccess = false
			return nil
		}
		fd.waitOnSuccess = info.Flags&syscall.FILE_SKIP_COMPLETION_PORT_ON_SUCCESS == 0
	}

	// It is safe to add overlapped handles that also perform I/O
	// outside of the runtime poller. The runtime poller will ignore
	// I/O completion notifications not initiated by us.
	err := fd.pd.init(fd)
	if err != nil {
		return err
	}
	fd.associated = true

	// win98se-fork #20: sockets must be non-blocking for the
	// blocking+poller IO model (sockIOLoop retries via pd.wait).
	if fd.kind == kindNet {
		if err := setSockNonblock(fd.Sysfd); err != nil {
			return err
		}
	}

	if !fd.KeepFileCompletionModes {
		// FILE_SKIP_SET_EVENT_ON_HANDLE is always safe to use. We don't use that feature
		// and it adds some overhead to the Windows I/O manager.
		// See https://devblogs.microsoft.com/oldnewthing/20200221-00/?p=103466.
		//
		// win98se-fork: SetFileCompletionNotificationModes is Vista+; on
		// Win98 the LazyProc wrapper panics (measured 2026-12-05, T21:
		// "Failed to find SetFileCompletionNotificationModes ... #127"
		// killed every net.Listen/dial). Probe with Find() (no panic) and
		// skip — the modes are a pure optimization.
		if procSetFileCompletionNotificationModesProbe.Find() == nil {
			modes := uint8(syscall.FILE_SKIP_SET_EVENT_ON_HANDLE)
			if canSkipCompletionPortOnSuccess(fd.Sysfd, fd.kind == kindNet) {
				modes |= syscall.FILE_SKIP_COMPLETION_PORT_ON_SUCCESS
			}
			if syscall.SetFileCompletionNotificationModes(fd.Sysfd, modes) == nil {
				if modes&syscall.FILE_SKIP_COMPLETION_PORT_ON_SUCCESS != 0 {
					fd.waitOnSuccess = false
				}
			}
		}
	}
	return nil
}

// win98se-fork: availability probes for Vista+ kernel32/ntdll exports.
// LazyProc.Find reports availability without panicking; the generated
// wrappers call .Addr() which panics when the export is missing.
var (
	procSetFileCompletionNotificationModesProbe = syscall.NewLazyDLL("kernel32.dll").NewProc("SetFileCompletionNotificationModes")
	procNtQueryInformationFileProbe             = syscall.NewLazyDLL("ntdll.dll").NewProc("NtQueryInformationFile")
)

// DisassociateIOCP disassociates the file handle from the IOCP.
// The disassociate operation will not succeed if there is any
// in-progress I/O operation on the file handle.
func (fd *FD) DisassociateIOCP() error {
	// There is a small race window between execIO checking fd.disassociated and
	// DisassociateIOCP setting it. NtSetInformationFile will fail anyway if
	// there is any in-progress I/O operation, so just take a read-write lock
	// to ensure there is no in-progress I/O and fail early if we can't get the lock.
	if ok, err := fd.tryReadWriteLock(); err != nil || !ok {
		if err == nil {
			err = errors.New("can't disassociate the handle while there is in-progress I/O")
		}
		return err
	}
	defer fd.readWriteUnlock()

	if !fd.associated {
		// Nothing to disassociate.
		return nil
	}

	info := windows.FILE_COMPLETION_INFORMATION{}
	if err := windows.NtSetInformationFile(fd.Sysfd, &windows.IO_STATUS_BLOCK{}, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), windows.FileReplaceCompletionInformation); err != nil {
		return err
	}
	// tryReadWriteLock means we have exclusive access to fd.
	fd.associated = false
	// Don't call fd.pd.close(), it would be too racy.
	// There is no harm on leaving fd.pd open until Close is called.
	return nil
}

func (fd *FD) destroy() error {
	if fd.Sysfd == syscall.InvalidHandle {
		return syscall.EINVAL
	}
	// Poller may want to unregister fd in readiness notification mechanism,
	// so this must be executed before fd.CloseFunc.
	fd.pd.close()
	var err error
	switch fd.kind {
	case kindNet:
		// The net package uses the CloseFunc variable for testing.
		err = CloseFunc(fd.Sysfd)
	default:
		err = syscall.CloseHandle(fd.Sysfd)
	}
	fd.Sysfd = syscall.InvalidHandle
	runtime_Semrelease(&fd.csema)
	return err
}

// Close closes the FD. The underlying file descriptor is closed by
// the destroy method when there are no remaining references.
func (fd *FD) Close() error {
	if !fd.fdmu.increfAndClose() {
		return errClosing(fd.isFile)
	}

	if fd.kind == kindPipe {
		syscall.CancelIoEx(fd.Sysfd, nil)
	}
	// unblock pending reader and writer
	fd.pd.evict()
	err := fd.decref()
	// Wait until the descriptor is closed. If this was the only
	// reference, it is already closed.
	runtime_Semacquire(&fd.csema)
	return err
}

// Windows ReadFile and WSARecv use DWORD (uint32) parameter to pass buffer length.
// This prevents us reading blocks larger than 4GB.
// See golang.org/issue/26923.
const maxRW = 1 << 30 // 1GB is large enough and keeps subsequent reads aligned

func pinPtrsFromBuf(buf []byte) []any {
	if len(buf) == 0 {
		return nil
	}
	return []any{unsafe.SliceData(buf)}
}

// Read implements io.Reader.
func (fd *FD) Read(buf []byte) (int, error) {
	if fd.kind == kindFile {
		if err := fd.readWriteLock(); err != nil {
			return 0, err
		}
		defer fd.readWriteUnlock()
	} else {
		if err := fd.readLock(); err != nil {
			return 0, err
		}
		defer fd.readUnlock()
	}

	if len(buf) > maxRW {
		buf = buf[:maxRW]
	}

	var n int
	var err error
	switch fd.kind {
	case kindConsole:
		n, err = fd.readConsole(buf)
	case kindFile, kindPipe:
		n, err = fd.execIO('r', func(o *operation) (qty uint32, err error) {
			err = syscall.ReadFile(fd.Sysfd, buf, &qty, fd.overlapped(o))
			return qty, err
		}, pinPtrsFromBuf(buf)...)
		fd.addOffset(n)
		switch err {
		case syscall.ERROR_HANDLE_EOF:
			err = io.EOF
		case syscall.ERROR_BROKEN_PIPE:
			// ReadFile only documents ERROR_BROKEN_PIPE for pipes.
			if fd.kind == kindPipe {
				err = io.EOF
			}
		}
	case kindNet:
		// win98se-fork #20: plain recv + poller (fork#19), no overlapped.
		n, err = fd.sockIOLoop('r', func() (int, error) {
			return syscall.Recv(fd.Sysfd, buf, 0)
		})
		if race.Enabled {
			race.Acquire(unsafe.Pointer(&ioSync))
		}
	}
	if len(buf) != 0 {
		err = fd.eofError(n, err)
	}
	return n, err
}

var ReadConsole = syscall.ReadConsole // changed for testing

// readConsole reads utf16 characters from console File,
// encodes them into utf8 and stores them in buffer b.
// It returns the number of utf8 bytes read and an error, if any.
func (fd *FD) readConsole(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}

	if fd.readuint16 == nil {
		// Note: syscall.ReadConsole fails for very large buffers.
		// The limit is somewhere around (but not exactly) 16384.
		// Stay well below.
		fd.readuint16 = make([]uint16, 0, 10000)
		fd.readbyte = make([]byte, 0, 4*cap(fd.readuint16))
	}

	for fd.readbyteOffset >= len(fd.readbyte) {
		n := cap(fd.readuint16) - len(fd.readuint16)
		if n > len(b) {
			n = len(b)
		}
		var nw uint32
		err := ReadConsole(fd.Sysfd, &fd.readuint16[:len(fd.readuint16)+1][len(fd.readuint16)], uint32(n), &nw, nil)
		if err != nil {
			return 0, err
		}
		uint16s := fd.readuint16[:len(fd.readuint16)+int(nw)]
		fd.readuint16 = fd.readuint16[:0]
		buf := fd.readbyte[:0]
		for i := 0; i < len(uint16s); i++ {
			r := rune(uint16s[i])
			if utf16.IsSurrogate(r) {
				if i+1 == len(uint16s) {
					if nw > 0 {
						// Save half surrogate pair for next time.
						fd.readuint16 = fd.readuint16[:1]
						fd.readuint16[0] = uint16(r)
						break
					}
					r = utf8.RuneError
				} else {
					r = utf16.DecodeRune(r, rune(uint16s[i+1]))
					if r != utf8.RuneError {
						i++
					}
				}
			}
			buf = utf8.AppendRune(buf, r)
		}
		fd.readbyte = buf
		fd.readbyteOffset = 0
		if nw == 0 {
			break
		}
	}

	src := fd.readbyte[fd.readbyteOffset:]
	var i int
	for i = 0; i < len(src) && i < len(b); i++ {
		x := src[i]
		if x == 0x1A { // Ctrl-Z
			if i == 0 {
				fd.readbyteOffset++
			}
			break
		}
		b[i] = x
	}
	fd.readbyteOffset += i
	return i, nil
}

// Pread emulates the Unix pread system call.
func (fd *FD) Pread(buf []byte, off int64) (int, error) {
	if fd.kind == kindPipe {
		// Pread does not work with pipes
		return 0, syscall.ESPIPE
	}

	if err := fd.readWriteLock(); err != nil {
		return 0, err
	}
	defer fd.readWriteUnlock()

	if len(buf) > maxRW {
		buf = buf[:maxRW]
	}

	n, err := fd.execIO('r', func(o *operation) (qty uint32, err error) {
		// Overlapped handles don't have the file pointer updated
		// when performing I/O operations, so there is no need to
		// call Seek to reset the file pointer.
		// Also, some overlapped file handles don't support seeking.
		// See https://go.dev/issues/74951.
		if fd.isBlocking {
			curoffset, err := syscall.Seek(fd.Sysfd, 0, io.SeekCurrent)
			if err != nil {
				return 0, err
			}
			defer syscall.Seek(fd.Sysfd, curoffset, io.SeekStart)
		}
		o.setOffset(off)

		err = syscall.ReadFile(fd.Sysfd, buf, &qty, &o.o)
		return qty, err
	}, pinPtrsFromBuf(buf)...)
	if err == syscall.ERROR_HANDLE_EOF {
		err = io.EOF
	}
	if len(buf) != 0 {
		err = fd.eofError(n, err)
	}
	return n, err
}

// ReadFrom wraps the recvfrom network call.
func (fd *FD) ReadFrom(buf []byte) (int, syscall.Sockaddr, error) {
	if len(buf) == 0 {
		return 0, nil, nil
	}
	if len(buf) > maxRW {
		buf = buf[:maxRW]
	}
	if err := fd.readLock(); err != nil {
		return 0, nil, err
	}
	defer fd.readUnlock()

	// win98se-fork #20: plain recvfrom + poller (fork#19).
	var sa syscall.Sockaddr
	n, err := fd.sockIOLoop('r', func() (int, error) {
		nn, f, e := syscall.Recvfrom(fd.Sysfd, buf, 0)
		sa = f
		return nn, e
	})
	err = fd.eofError(n, err)
	if err != nil {
		return n, nil, err
	}
	return n, sa, nil
}

// ReadFromInet4 wraps the recvfrom network call for IPv4.
func (fd *FD) ReadFromInet4(buf []byte, sa4 *syscall.SockaddrInet4) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	if len(buf) > maxRW {
		buf = buf[:maxRW]
	}
	if err := fd.readLock(); err != nil {
		return 0, err
	}
	defer fd.readUnlock()

	// win98se-fork #20: plain recvfrom + poller (fork#19).
	var from4 syscall.Sockaddr
	n, err := fd.sockIOLoop('r', func() (int, error) {
		nn, f, e := syscall.Recvfrom(fd.Sysfd, buf, 0)
		from4 = f
		return nn, e
	})
	err = fd.eofError(n, err)
	if err != nil {
		return n, err
	}
	if v, ok := from4.(*syscall.SockaddrInet4); ok && v != nil {
		*sa4 = *v
	}
	return n, err
}

// ReadFromInet6 wraps the recvfrom network call for IPv6.
func (fd *FD) ReadFromInet6(buf []byte, sa6 *syscall.SockaddrInet6) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	if len(buf) > maxRW {
		buf = buf[:maxRW]
	}
	if err := fd.readLock(); err != nil {
		return 0, err
	}
	defer fd.readUnlock()

	// win98se-fork #20: plain recvfrom + poller (fork#19).
	var from6 syscall.Sockaddr
	n, err := fd.sockIOLoop('r', func() (int, error) {
		nn, f, e := syscall.Recvfrom(fd.Sysfd, buf, 0)
		from6 = f
		return nn, e
	})
	err = fd.eofError(n, err)
	if err != nil {
		return n, err
	}
	if v, ok := from6.(*syscall.SockaddrInet6); ok && v != nil {
		*sa6 = *v
	}
	return n, err
}

// Write implements io.Writer.
func (fd *FD) Write(buf []byte) (int, error) {
	if fd.kind == kindFile {
		if err := fd.readWriteLock(); err != nil {
			return 0, err
		}
		defer fd.readWriteUnlock()
	} else {
		if err := fd.writeLock(); err != nil {
			return 0, err
		}
		defer fd.writeUnlock()
	}

	var ntotal int
	for {
		max := len(buf)
		if max-ntotal > maxRW {
			max = ntotal + maxRW
		}
		b := buf[ntotal:max]
		var n int
		var err error
		switch fd.kind {
		case kindConsole:
			n, err = fd.writeConsole(b)
		case kindPipe, kindFile:
			n, err = fd.execIO('w', func(o *operation) (qty uint32, err error) {
				err = syscall.WriteFile(fd.Sysfd, b, &qty, fd.overlapped(o))
				return qty, err
			}, pinPtrsFromBuf(b)...)
			fd.addOffset(n)
		case kindNet:
			if race.Enabled {
				race.ReleaseMerge(unsafe.Pointer(&ioSync))
			}
			// win98se-fork #20: plain send + poller (fork#19).
			n, err = fd.sockIOLoop('w', func() (int, error) {
				return syscall.Send(fd.Sysfd, b, 0)
			})
		}
		ntotal += n
		if ntotal == len(buf) || err != nil {
			return ntotal, err
		}
		if n == 0 {
			return ntotal, io.ErrUnexpectedEOF
		}
	}
}

// writeConsole writes len(b) bytes to the console File.
// It returns the number of bytes written and an error, if any.
func (fd *FD) writeConsole(b []byte) (int, error) {
	// win98se-fork #20: WriteConsoleW is NT-only (errno 120 on Win98).
	// WriteConsoleA takes bytes directly (rendered in the console
	// codepage); no UTF-16 conversion or partial-rune buffering needed.
	n := len(b)
	const maxWrite = 16000
	for len(b) > 0 {
		m := len(b)
		if m > maxWrite {
			m = maxWrite
		}
		var written uint32
		err := syscall.WriteConsoleA(fd.Sysfd, &b[0], uint32(m), &written, nil)
		if err != nil {
			return 0, err
		}
		b = b[written:]
	}
	return n, nil
}

// Pwrite emulates the Unix pwrite system call.
func (fd *FD) Pwrite(buf []byte, off int64) (int, error) {
	if fd.kind == kindPipe {
		// Pwrite does not work with pipes
		return 0, syscall.ESPIPE
	}

	if err := fd.readWriteLock(); err != nil {
		return 0, err
	}
	defer fd.readWriteUnlock()

	var ntotal int
	for {
		max := len(buf)
		if max-ntotal > maxRW {
			max = ntotal + maxRW
		}
		b := buf[ntotal:max]
		n, err := fd.execIO('w', func(o *operation) (qty uint32, err error) {
			// Overlapped handles don't have the file pointer updated
			// when performing I/O operations, so there is no need to
			// call Seek to reset the file pointer.
			// Also, some overlapped file handles don't support seeking.
			// See https://go.dev/issues/74951.
			if fd.isBlocking {
				curoffset, err := syscall.Seek(fd.Sysfd, 0, io.SeekCurrent)
				if err != nil {
					return 0, err
				}
				defer syscall.Seek(fd.Sysfd, curoffset, io.SeekStart)
			}
			o.setOffset(off + int64(ntotal))

			err = syscall.WriteFile(fd.Sysfd, b, &qty, &o.o)
			return qty, err
		}, pinPtrsFromBuf(b)...)
		if n > 0 {
			ntotal += n
		}
		if ntotal == len(buf) || err != nil {
			return ntotal, err
		}
		if n == 0 {
			return ntotal, io.ErrUnexpectedEOF
		}
	}
}

// Writev emulates the Unix writev system call.
func (fd *FD) Writev(buf *[][]byte) (int64, error) {
	if len(*buf) == 0 {
		return 0, nil
	}
	if err := fd.writeLock(); err != nil {
		return 0, err
	}
	defer fd.writeUnlock()
	if race.Enabled {
		race.ReleaseMerge(unsafe.Pointer(&ioSync))
	}
	// win98se-fork #20: send each buffer in turn + poller (WSASend
	// scatter-gather retired with overlapped IO).
	ntotal := 0
	for _, b := range *buf {
		for len(b) > 0 {
			n, err := fd.sockIOLoop('w', func() (int, error) {
				return syscall.Send(fd.Sysfd, b, 0)
			})
			ntotal += n
			if err != nil {
				TestHookDidWritev(ntotal)
				consume(buf, int64(ntotal))
				return int64(ntotal), err
			}
			b = b[n:]
		}
	}
	TestHookDidWritev(ntotal)
	consume(buf, int64(ntotal))
	return int64(ntotal), nil
}

// WriteTo wraps the sendto network call.
func (fd *FD) WriteTo(buf []byte, sa syscall.Sockaddr) (int, error) {
	if err := fd.writeLock(); err != nil {
		return 0, err
	}
	defer fd.writeUnlock()

	// win98se-fork #20: plain sendto + poller (fork#19). A datagram is
	// sent whole or not at all; the loop also covers stream partial
	// sends and the zero-byte payload case.
	ntotal := 0
	for {
		b := buf
		if len(b) > maxRW {
			b = b[:maxRW]
		}
		n, err := fd.sockIOLoop('w', func() (int, error) {
			if e := syscall.Sendto(fd.Sysfd, b, 0, sa); e != nil {
				return 0, e
			}
			return len(b), nil
		})
		ntotal += n
		if err != nil {
			return ntotal, err
		}
		buf = buf[n:]
		if len(buf) == 0 {
			return ntotal, nil
		}
	}
}

// WriteToInet4 is WriteTo, specialized for syscall.SockaddrInet4.
func (fd *FD) WriteToInet4(buf []byte, sa4 *syscall.SockaddrInet4) (int, error) {
	if err := fd.writeLock(); err != nil {
		return 0, err
	}
	defer fd.writeUnlock()

	// win98se-fork #20: plain sendto + poller (fork#19).
	ntotal := 0
	for {
		b := buf
		if len(b) > maxRW {
			b = b[:maxRW]
		}
		n, err := fd.sockIOLoop('w', func() (int, error) {
			if e := syscall.Sendto(fd.Sysfd, b, 0, sa4); e != nil {
				return 0, e
			}
			return len(b), nil
		})
		ntotal += n
		if err != nil {
			return ntotal, err
		}
		buf = buf[n:]
		if len(buf) == 0 {
			return ntotal, nil
		}
	}
}

// WriteToInet6 is WriteTo, specialized for syscall.SockaddrInet6.
func (fd *FD) WriteToInet6(buf []byte, sa6 *syscall.SockaddrInet6) (int, error) {
	if err := fd.writeLock(); err != nil {
		return 0, err
	}
	defer fd.writeUnlock()

	// win98se-fork #20: plain sendto + poller (fork#19).
	ntotal := 0
	for {
		b := buf
		if len(b) > maxRW {
			b = b[:maxRW]
		}
		n, err := fd.sockIOLoop('w', func() (int, error) {
			if e := syscall.Sendto(fd.Sysfd, b, 0, sa6); e != nil {
				return 0, e
			}
			return len(b), nil
		})
		ntotal += n
		if err != nil {
			return ntotal, err
		}
		buf = buf[n:]
		if len(buf) == 0 {
			return ntotal, nil
		}
	}
}

// Call ConnectEx. This doesn't need any locking, since it is only
// called when the descriptor is first created. This is here rather
// than in the net package so that it can use fd.wop.
func (fd *FD) ConnectEx(ra syscall.Sockaddr) error {
	// win98se-fork #20: ConnectEx is XP+; plain non-blocking connect +
	// poller wait for writability + SO_ERROR verdict (unix model,
	// fork#19 poller). Name kept for the net package call site.
	err := syscall.Connect(fd.Sysfd, ra)
	if err == nil || err == syscall.WSAEISCONN {
		return nil
	}
	errno, ok := err.(syscall.Errno)
	if !ok || errno != syscall.WSAEWOULDBLOCK || !fd.pd.pollable() {
		return err
	}
	if perr := fd.pd.prepare('w', fd.isFile); perr != nil {
		return perr
	}
	if werr := fd.pd.wait('w', fd.isFile); werr != nil {
		return werr
	}
	var v int32
	l := int32(4)
	if e := syscall.Getsockopt(fd.Sysfd, syscall.SOL_SOCKET, soError, (*byte)(unsafe.Pointer(&v)), &l); e != nil {
		return e
	}
	if v != 0 {
		return syscall.Errno(v)
	}
	return nil
}

// Accept handles accepting a socket. The sysSocket parameter is unused
// (win98se-fork #20): plain accept returns its own socket; AcceptEx's
// pre-created-socket trick is retired with overlapped IO.
func (fd *FD) Accept(sysSocket func() (syscall.Handle, error)) (syscall.Handle, syscall.Sockaddr, string, error) {
	if err := fd.readLock(); err != nil {
		return syscall.InvalidHandle, nil, "", err
	}
	defer fd.readUnlock()
	for {
		s, sa, err := syscall.Accept(fd.Sysfd)
		if err == nil {
			return s, sa, "", nil
		}
		errno, ok := err.(syscall.Errno)
		if !ok {
			return syscall.InvalidHandle, nil, "accept", err
		}
		switch errno {
		case syscall.WSAEWOULDBLOCK:
			// wait via poller (fork#19), then retry
			if perr := fd.pd.prepare('r', fd.isFile); perr != nil {
				return syscall.InvalidHandle, nil, "accept", perr
			}
			if werr := fd.pd.wait('r', fd.isFile); werr != nil {
				return syscall.InvalidHandle, nil, "accept", werr
			}
		case syscall.ERROR_NETNAME_DELETED, syscall.WSAECONNRESET, syscall.WSAECONNABORTED:
			// upstream also skips connections broken before accept;
			// WSAECONNABORTED is the classic Winsock listen-queue reset.
		default:
			return syscall.InvalidHandle, nil, "accept", err
		}
	}
}

// Seek wraps syscall.Seek.
func (fd *FD) Seek(offset int64, whence int) (int64, error) {
	if fd.kind == kindPipe {
		return 0, syscall.ESPIPE
	}
	if err := fd.readWriteLock(); err != nil {
		return 0, err
	}
	defer fd.readWriteUnlock()

	if !fd.isBlocking {
		// Windows doesn't use the file pointer for overlapped file handles,
		// there is no point on calling syscall.Seek.
		var newOffset int64
		switch whence {
		case io.SeekStart:
			newOffset = offset
		case io.SeekCurrent:
			newOffset = fd.offset + offset
		case io.SeekEnd:
			var size int64
			if err := windows.GetFileSizeEx(fd.Sysfd, &size); err != nil {
				return 0, err
			}
			newOffset = size + offset
		default:
			return 0, windows.ERROR_INVALID_PARAMETER
		}
		if newOffset < 0 {
			return 0, windows.ERROR_NEGATIVE_SEEK
		}
		fd.setOffset(newOffset)
		return newOffset, nil
	}
	n, err := syscall.Seek(fd.Sysfd, offset, whence)
	fd.setOffset(n)
	return n, err
}

// Fchmod updates syscall.ByHandleFileInformation.Fileattributes when needed.
func (fd *FD) Fchmod(mode uint32) error {
	if err := fd.incref(); err != nil {
		return err
	}
	defer fd.decref()

	var d syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(fd.Sysfd, &d); err != nil {
		return err
	}
	attrs := d.FileAttributes
	if mode&syscall.S_IWRITE != 0 {
		attrs &^= syscall.FILE_ATTRIBUTE_READONLY
	} else {
		attrs |= syscall.FILE_ATTRIBUTE_READONLY
	}
	if attrs == d.FileAttributes {
		return nil
	}

	var du windows.FILE_BASIC_INFO
	du.FileAttributes = attrs
	return windows.SetFileInformationByHandle(fd.Sysfd, windows.FileBasicInfo, unsafe.Pointer(&du), uint32(unsafe.Sizeof(du)))
}

// Fchdir wraps syscall.Fchdir.
func (fd *FD) Fchdir() error {
	if err := fd.incref(); err != nil {
		return err
	}
	defer fd.decref()
	return syscall.Fchdir(fd.Sysfd)
}

// GetFileType wraps syscall.GetFileType.
func (fd *FD) GetFileType() (uint32, error) {
	if err := fd.incref(); err != nil {
		return 0, err
	}
	defer fd.decref()
	return syscall.GetFileType(fd.Sysfd)
}

// GetFileInformationByHandle wraps GetFileInformationByHandle.
func (fd *FD) GetFileInformationByHandle(data *syscall.ByHandleFileInformation) error {
	if err := fd.incref(); err != nil {
		return err
	}
	defer fd.decref()
	return syscall.GetFileInformationByHandle(fd.Sysfd, data)
}

// RawRead invokes the user-defined function f for a read operation.
func (fd *FD) RawRead(f func(uintptr) bool) error {
	if err := fd.readLock(); err != nil {
		return err
	}
	defer fd.readUnlock()
	for {
		if f(uintptr(fd.Sysfd)) {
			return nil
		}

		// Use a zero-byte read as a way to get notified when this
		// socket is readable. h/t https://stackoverflow.com/a/42019668/332798
		_, err := fd.execIO('r', func(o *operation) (qty uint32, err error) {
			var flags uint32
			if !fd.IsStream {
				flags |= windows.MSG_PEEK
			}
			err = syscall.WSARecv(fd.Sysfd, &syscall.WSABuf{}, 1, &qty, &flags, &o.o, nil)
			return qty, err
		})
		if err == windows.WSAEMSGSIZE {
			// expected with a 0-byte peek, ignore.
		} else if err != nil {
			return err
		}
	}
}

// RawWrite invokes the user-defined function f for a write operation.
func (fd *FD) RawWrite(f func(uintptr) bool) error {
	if err := fd.writeLock(); err != nil {
		return err
	}
	defer fd.writeUnlock()

	if f(uintptr(fd.Sysfd)) {
		return nil
	}

	// TODO(tmm1): find a way to detect socket writability
	return syscall.EWINDOWS
}

func sockaddrInet4ToRaw(rsa *syscall.RawSockaddrAny, sa *syscall.SockaddrInet4) int32 {
	*rsa = syscall.RawSockaddrAny{}
	raw := (*syscall.RawSockaddrInet4)(unsafe.Pointer(rsa))
	raw.Family = syscall.AF_INET
	p := (*[2]byte)(unsafe.Pointer(&raw.Port))
	p[0] = byte(sa.Port >> 8)
	p[1] = byte(sa.Port)
	raw.Addr = sa.Addr
	return int32(unsafe.Sizeof(*raw))
}

func sockaddrInet6ToRaw(rsa *syscall.RawSockaddrAny, sa *syscall.SockaddrInet6) int32 {
	*rsa = syscall.RawSockaddrAny{}
	raw := (*syscall.RawSockaddrInet6)(unsafe.Pointer(rsa))
	raw.Family = syscall.AF_INET6
	p := (*[2]byte)(unsafe.Pointer(&raw.Port))
	p[0] = byte(sa.Port >> 8)
	p[1] = byte(sa.Port)
	raw.Scope_id = sa.ZoneId
	raw.Addr = sa.Addr
	return int32(unsafe.Sizeof(*raw))
}

func rawToSockaddrInet4(rsa *syscall.RawSockaddrAny, sa *syscall.SockaddrInet4) {
	pp := (*syscall.RawSockaddrInet4)(unsafe.Pointer(rsa))
	p := (*[2]byte)(unsafe.Pointer(&pp.Port))
	sa.Port = int(p[0])<<8 + int(p[1])
	sa.Addr = pp.Addr
}

func rawToSockaddrInet6(rsa *syscall.RawSockaddrAny, sa *syscall.SockaddrInet6) {
	pp := (*syscall.RawSockaddrInet6)(unsafe.Pointer(rsa))
	p := (*[2]byte)(unsafe.Pointer(&pp.Port))
	sa.Port = int(p[0])<<8 + int(p[1])
	sa.ZoneId = pp.Scope_id
	sa.Addr = pp.Addr
}

func sockaddrToRaw(rsa *syscall.RawSockaddrAny, sa syscall.Sockaddr) (int32, error) {
	switch sa := sa.(type) {
	case *syscall.SockaddrInet4:
		sz := sockaddrInet4ToRaw(rsa, sa)
		return sz, nil
	case *syscall.SockaddrInet6:
		sz := sockaddrInet6ToRaw(rsa, sa)
		return sz, nil
	default:
		return 0, syscall.EWINDOWS
	}
}

// ReadMsg wraps the WSARecvMsg network call.
func (fd *FD) ReadMsg(p []byte, oob []byte, flags int) (int, int, int, syscall.Sockaddr, error) {
	if err := fd.readLock(); err != nil {
		return 0, 0, 0, nil, err
	}
	defer fd.readUnlock()

	if len(p) > maxRW {
		p = p[:maxRW]
	}

	// win98se-fork #20: recvfrom replaces WSARecvMsg (no OOB on Win98;
	// oobn=0, flags=0).
	var sa syscall.Sockaddr
	n, err := fd.sockIOLoop('r', func() (int, error) {
		nn, f, e := syscall.Recvfrom(fd.Sysfd, p, 0)
		sa = f
		return nn, e
	})
	err = fd.eofError(n, err)
	if err != nil {
		return n, 0, 0, nil, err
	}
	return n, 0, 0, sa, nil
}

// ReadMsgInet4 is ReadMsg, but specialized to return a syscall.SockaddrInet4.
func (fd *FD) ReadMsgInet4(p []byte, oob []byte, flags int, sa4 *syscall.SockaddrInet4) (int, int, int, error) {
	if err := fd.readLock(); err != nil {
		return 0, 0, 0, err
	}
	defer fd.readUnlock()

	if len(p) > maxRW {
		p = p[:maxRW]
	}

	// win98se-fork #20: recvfrom replaces WSARecvMsg.
	var from4 syscall.Sockaddr
	n, err := fd.sockIOLoop('r', func() (int, error) {
		nn, f, e := syscall.Recvfrom(fd.Sysfd, p, 0)
		from4 = f
		return nn, e
	})
	err = fd.eofError(n, err)
	if err != nil {
		return n, 0, 0, err
	}
	if v, ok := from4.(*syscall.SockaddrInet4); ok && v != nil {
		*sa4 = *v
	}
	return n, 0, 0, err
}

// ReadMsgInet6 is ReadMsg, but specialized to return a syscall.SockaddrInet6.
func (fd *FD) ReadMsgInet6(p []byte, oob []byte, flags int, sa6 *syscall.SockaddrInet6) (int, int, int, error) {
	if err := fd.readLock(); err != nil {
		return 0, 0, 0, err
	}
	defer fd.readUnlock()

	if len(p) > maxRW {
		p = p[:maxRW]
	}

	// win98se-fork #20: recvfrom replaces WSARecvMsg.
	var from6 syscall.Sockaddr
	n, err := fd.sockIOLoop('r', func() (int, error) {
		nn, f, e := syscall.Recvfrom(fd.Sysfd, p, 0)
		from6 = f
		return nn, e
	})
	err = fd.eofError(n, err)
	if err != nil {
		return n, 0, 0, err
	}
	if v, ok := from6.(*syscall.SockaddrInet6); ok && v != nil {
		*sa6 = *v
	}
	return n, 0, 0, err
}

// WriteMsg wraps the WSASendMsg network call.
func (fd *FD) WriteMsg(p []byte, oob []byte, sa syscall.Sockaddr) (int, int, error) {
	if len(p) > maxRW {
		return 0, 0, errors.New("packet is too large (only 1GB is allowed)")
	}

	if err := fd.writeLock(); err != nil {
		return 0, 0, err
	}
	defer fd.writeUnlock()

	// win98se-fork #20: sendto replaces WSASendMsg (no OOB on Win98).
	n, err := fd.sockIOLoop('w', func() (int, error) {
		if e := syscall.Sendto(fd.Sysfd, p, 0, sa); e != nil {
			return 0, e
		}
		return len(p), nil
	})
	return n, 0, err
}

// WriteMsgInet4 is WriteMsg specialized for syscall.SockaddrInet4.
func (fd *FD) WriteMsgInet4(p []byte, oob []byte, sa *syscall.SockaddrInet4) (int, int, error) {
	if len(p) > maxRW {
		return 0, 0, errors.New("packet is too large (only 1GB is allowed)")
	}

	if err := fd.writeLock(); err != nil {
		return 0, 0, err
	}
	defer fd.writeUnlock()

	// win98se-fork #20: sendto replaces WSASendMsg.
	n, err := fd.sockIOLoop('w', func() (int, error) {
		if e := syscall.Sendto(fd.Sysfd, p, 0, sa); e != nil {
			return 0, e
		}
		return len(p), nil
	})
	return n, 0, err
}

// WriteMsgInet6 is WriteMsg specialized for syscall.SockaddrInet6.
func (fd *FD) WriteMsgInet6(p []byte, oob []byte, sa *syscall.SockaddrInet6) (int, int, error) {
	if len(p) > maxRW {
		return 0, 0, errors.New("packet is too large (only 1GB is allowed)")
	}

	if err := fd.writeLock(); err != nil {
		return 0, 0, err
	}
	defer fd.writeUnlock()

	// win98se-fork #20: sendto replaces WSASendMsg.
	n, err := fd.sockIOLoop('w', func() (int, error) {
		if e := syscall.Sendto(fd.Sysfd, p, 0, sa); e != nil {
			return 0, e
		}
		return len(p), nil
	})
	return n, 0, err
}

func DupCloseOnExec(fd int) (int, string, error) {
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, "GetCurrentProcess", err
	}

	var nfd syscall.Handle
	const inherit = false // analogous to CLOEXEC
	if err := syscall.DuplicateHandle(proc, syscall.Handle(fd), proc, &nfd, 0, inherit, syscall.DUPLICATE_SAME_ACCESS); err != nil {
		return 0, "DuplicateHandle", err
	}
	return int(nfd), "", nil
}
