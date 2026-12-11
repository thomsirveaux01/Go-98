// Copyright 2025 The win98se-fork authors.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package syscall

// win98-fork #31: ANSI fallbacks for the registry *W APIs on Win9x.
//
// WHY THESE ARE NOT JUST NAME TRANSLATIONS. A registry value is typed, and for
// the string types the DATA itself changes encoding, not only the value name:
// REG_SZ and REG_EXPAND_SZ are UTF-16 in the W form and ANSI in the A form, and
// REG_MULTI_SZ is a sequence of such strings. Callers above us decode that data
// as UTF-16 -- internal/syscall/windows/registry's GetStringValue ends in
// UTF16ToString -- so a shim that translated only the name and returned the ANSI
// bytes would hand back mojibake that reads as success. Converting the data in
// BOTH directions is therefore the substance of this file; the name translation
// is the trivial part.
//
// Only three types carry text (REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ). REG_LINK is
// Unicode-only with no A representation. Everything else is opaque bytes and is
// copied untouched.
//
// LENGTH UNITS ARE THE OTHER TRAP, and are why the conversions below are
// explicit rather than symmetrical:
//   - RegQueryValueEx / RegEnumValue: lpcbData is BYTES in both forms. For a
//     string type the W form counts bytes of UTF-16 INCLUDING the NUL.
//   - RegOpenKeyEx / RegCreateKeyEx / RegSetValueEx / RegDeleteKey /
//     RegDeleteValue: names are NUL-terminated pointers, no length to get wrong.
//   - RegQueryInfoKey / RegEnumKeyEx: lpcchClass and lpcchName are CHARACTERS in
//     the W form but BYTES in the A form, so a name converted ANSI->wide has to
//     write back a CHARACTER count.
//
// WHY EXPORTED (Win9xReg*). internal/syscall/windows/registry keeps its OWN
// advapi32 proc table and does not call the syscall package's Reg* wrappers, so
// shimming one of the two leaves the other calling W stubs. These exported names
// are the seam, exactly like IsWin9x. golang.org/x/sys/windows/registry is a
// THIRD table in the separate x-sys fork and needs the same treatment there.
//
// Measured (docs/18, T31): every Reg*W tested returns #120 on Win98 SE while the
// A twin works. One inversion to remember: RegEnumKeyA is ITSELF a broken stub on
// 98 (#87 on every call) while RegEnumKeyExA works, so the enumeration shim uses
// RegEnumKeyExA -- here the newer name is the working one.

import "unsafe"

var (
	win9xAdvapi32 = NewLazyDLL("advapi32.dll")

	procRegOpenKeyExAWin9x    = win9xAdvapi32.NewProc("RegOpenKeyExA")
	procRegQueryValueExAWin9x = win9xAdvapi32.NewProc("RegQueryValueExA")
	procRegSetValueExAWin9x   = win9xAdvapi32.NewProc("RegSetValueExA")
	procRegEnumValueAWin9x    = win9xAdvapi32.NewProc("RegEnumValueA")
	procRegEnumKeyExAWin9x    = win9xAdvapi32.NewProc("RegEnumKeyExA")
	procRegCreateKeyExAWin9x  = win9xAdvapi32.NewProc("RegCreateKeyExA")
	procRegDeleteKeyAWin9x    = win9xAdvapi32.NewProc("RegDeleteKeyA")
	procRegDeleteValueAWin9x  = win9xAdvapi32.NewProc("RegDeleteValueA")
	procRegQueryInfoKeyAWin9x = win9xAdvapi32.NewProc("RegQueryInfoKeyA")
	procExpandEnvStrAWin9x    = win9xKernel32.NewProc("ExpandEnvironmentStringsA")
)

const (
	regSzType        = 1
	regExpandSzType  = 2
	regMultiSzType   = 7
	errMoreDataWin9x = 234 // ERROR_MORE_DATA
)

// regTypeHasText reports whether the DATA differs in encoding between the A and
// W forms, as opposed to only the name.
func regTypeHasText(t uint32) bool {
	return t == regSzType || t == regExpandSzType || t == regMultiSzType
}

// ansiToWideNUL converts a NUL-free ANSI string into dst, a byte buffer holding
// *dstBytes bytes of UTF-16 space. On success *dstBytes is the number of bytes
// written INCLUDING the terminating NUL, which is what the W registry APIs and
// every caller above us expect for string data.
//
// Too small: returns ERROR_MORE_DATA with *dstBytes set to the size required,
// which is the W contract and what makes the callers grow their buffer and retry.
func ansiToWideNUL(ansi []byte, dst *byte, dstBytes *uint32) error {
	// No destination is not the same as a small one: writing through a nil
	// *uint32 is a Go panic, not ERROR_MORE_DATA. Callers that want only the
	// size are handled in regDataFromANSI, which never calls this with dst nil.
	if dst == nil || dstBytes == nil {
		return Errno(errMoreDataWin9x)
	}
	need := uint32(len(ansi)+1) * 2 // +1 for the NUL character
	if *dstBytes < need {
		*dstBytes = need
		return Errno(errMoreDataWin9x)
	}
	if len(ansi) == 0 {
		// A zero-length REG_SZ is legal and does get read (a value name of "" too):
		// &ansi[0] below would panic on an empty slice, and the answer is just a NUL.
		*(*uint16)(unsafe.Pointer(dst)) = 0
		*dstBytes = 2
		return nil
	}
	// Explicit input length, NOT -1. With -1 MultiByteToWideChar's return count
	// includes the terminating NUL, a different unit than the callers want; the
	// fork hit exactly that with win9xANSIToUTF16 and it is called out there now.
	w, _, _ := procMBtoWCWin9x.Call(0, 0,
		uintptr(unsafe.Pointer(&ansi[0])), uintptr(len(ansi)),
		uintptr(unsafe.Pointer(dst)), uintptr(need/2))
	if w == 0 {
		return Errno(87) // ERROR_INVALID_PARAMETER
	}
	*(*uint16)(unsafe.Add(unsafe.Pointer(dst), w*2)) = 0 // the explicit form does not
	*dstBytes = uint32(w+1) * 2
	return nil
}

// wideToANSINUL converts UTF-16 registry data into a NUL-terminated ANSI byte
// slice. A terminating NUL is added if the caller's data did not include one --
// without that, the A API we hand the result to would read past the end.
func wideToANSINUL(data []byte) ([]byte, error) {
	if len(data) < 2 {
		return []byte{0}, nil
	}
	src := unsafe.Slice((*uint16)(unsafe.Pointer(&data[0])), len(data)/2)
	if src[len(src)-1] != 0 {
		src = append(append([]uint16{}, src...), 0)
	}
	n, _, e1 := procWCtoMBWin9x.Call(0, 0, uintptr(unsafe.Pointer(&src[0])),
		uintptr(len(src)), 0, 0, 0, 0)
	if n == 0 {
		return nil, e1
	}
	buf := make([]byte, n)
	n, _, e1 = procWCtoMBWin9x.Call(0, 0, uintptr(unsafe.Pointer(&src[0])),
		uintptr(len(src)), uintptr(unsafe.Pointer(&buf[0])), n, 0, 0)
	if n == 0 {
		return nil, e1
	}
	return buf, nil
}

// ansiMultiWideSize is the byte count the wide form of an ANSI REG_MULTI_SZ
// needs: each element plus its NUL character, plus the extra NUL character that
// ends the sequence. One definition, used both to size the buffer here and to
// answer a caller that asked only for the size.
func ansiMultiWideSize(ansi []byte) uint32 {
	n := uint32(2)
	for i := 0; i < len(ansi); {
		j := i
		for j < len(ansi) && ansi[j] != 0 {
			j++
		}
		if j > i {
			n += uint32(j-i+1) * 2
		}
		i = j + 1
	}
	return n
}

// ansiMultiToWide converts an ANSI REG_MULTI_SZ ("a\0b\0") into the wide form
// ("a\0 b\0" then one extra NUL character).
func ansiMultiToWide(ansi []byte, dst *byte, dstBytes *uint32) error {
	if dst == nil || dstBytes == nil {
		return Errno(errMoreDataWin9x)
	}
	// Required size first.
	need := ansiMultiWideSize(ansi)
	if *dstBytes < need {
		*dstBytes = need
		return Errno(errMoreDataWin9x)
	}
	w := 0
	for i := 0; i < len(ansi); {
		j := i
		for j < len(ansi) && ansi[j] != 0 {
			j++
		}
		if j > i {
			// One element at a time; ansiToWideNUL always terminates.
			l := uint32((j - i + 1) * 2)
			if err := ansiToWideNUL(ansi[i:j], (*byte)(unsafe.Add(unsafe.Pointer(dst), w*2)), &l); err != nil {
				*dstBytes = uint32(w)*2 + l
				return err
			}
			w += int(l / 2)
		}
		i = j + 1
	}
	*(*uint16)(unsafe.Add(unsafe.Pointer(dst), w*2)) = 0 // the extra terminating NUL
	*dstBytes = uint32(w+1) * 2
	return nil
}

// wideToANSIBytes converts UTF-16 code units to ANSI bytes with NO terminating
// NUL: cchWideChar is the exact length, so WideCharToMultiByte neither reads past
// the end nor appends one. The MULTI_SZ writer adds its own separators.
func wideToANSIBytes(src []uint16) ([]byte, error) {
	if len(src) == 0 {
		return nil, nil
	}
	n, _, e1 := procWCtoMBWin9x.Call(0, 0, uintptr(unsafe.Pointer(&src[0])),
		uintptr(len(src)), 0, 0, 0, 0)
	if n == 0 {
		return nil, e1
	}
	buf := make([]byte, n)
	n, _, e1 = procWCtoMBWin9x.Call(0, 0, uintptr(unsafe.Pointer(&src[0])),
		uintptr(len(src)), uintptr(unsafe.Pointer(&buf[0])), n, 0, 0)
	if n == 0 {
		return nil, e1
	}
	return buf[:n], nil
}

// wideToANSIMulti converts a wide REG_MULTI_SZ into the ANSI form: one NUL byte
// after each element, then one more to end the sequence.
//
// Exactly ONE per element. Routing an element through wideToANSINUL instead --
// which is what an earlier version here did -- appended a NUL inside the
// converter and another after it, producing "a\0\0b\0\0\0". RegEnumValueA and
// RegSetValueExA read that as a one-element list followed by the end marker, so
// every element after the first would silently vanish.
func wideToANSIMulti(data []byte) ([]byte, error) {
	if len(data) < 2 {
		return []byte{0}, nil
	}
	src := unsafe.Slice((*uint16)(unsafe.Pointer(&data[0])), len(data)/2)
	out := make([]byte, 0, len(data)/2+1)
	for i := 0; i < len(src); {
		if src[i] == 0 {
			break // the double NUL that ends the sequence
		}
		j := i
		for j < len(src) && src[j] != 0 {
			j++
		}
		a, err := wideToANSIBytes(src[i:j])
		if err != nil {
			return nil, err
		}
		out = append(out, a...)
		out = append(out, 0)
		i = j + 1
	}
	return append(out, 0), nil
}

// regDataFromANSI moves data read by an A API into the caller's W-shaped buffer:
// text types get converted, everything else is copied, and both honour the
// "too small -> ERROR_MORE_DATA with the required size" contract.
func regDataFromANSI(vt uint32, ansi []byte, buf *byte, buflen *uint32) Errno {
	// "lpData can be NULL if the data is not required" (RegEnumValueW, RegQueryValueExW).
	// registry.ReadValueNames calls RegEnumValue with BOTH lpData and lpcbData NULL,
	// and GetValue(name, nil) calls RegQueryValueEx with lpData NULL. Those callers
	// want the type, and maybe the size, and get SUCCESS -- RegQueryValueExW says
	// outright: "If lpData is NULL, and lpcbData is non-NULL, the function returns
	// ERROR_SUCCESS and stores the size of the data, in bytes". Converting into a
	// buffer that does not exist was a nil-pointer write, not an error return.
	if buf == nil {
		if buflen != nil {
			*buflen = regWideDataSize(vt, ansi)
		}
		return 0
	}
	if vt == regMultiSzType {
		if err := ansiMultiToWide(ansi, buf, buflen); err != nil {
			return errnoReg(err)
		}
		return 0
	}
	if regTypeHasText(vt) {
		if err := ansiToWideNUL(trimOneNUL(ansi), buf, buflen); err != nil {
			return errnoReg(err)
		}
		return 0
	}
	n := uint32(len(ansi))
	if buflen == nil || *buflen < n {
		if buflen != nil {
			*buflen = n
		}
		return Errno(errMoreDataWin9x)
	}
	copy(unsafe.Slice(buf, int(*buflen)), ansi)
	if buflen != nil {
		*buflen = n
	}
	return 0
}

// regWideDataSize answers "how many bytes would the W form need for this data",
// which is the only thing a caller with a NULL lpData is allowed to learn. For a
// text type that is the WIDE byte count including the NUL, not the ANSI length:
// the two differ by 2x, and reporting the ANSI number would make a caller that
// allocates what we said and retries fail forever.
func regWideDataSize(vt uint32, ansi []byte) uint32 {
	if vt == regMultiSzType {
		return ansiMultiWideSize(ansi)
	}
	if regTypeHasText(vt) {
		return uint32(len(trimOneNUL(ansi))+1) * 2
	}
	return uint32(len(ansi))
}

// regDataToANSI is the write half of the same rule.
func regDataToANSI(vt uint32, buf *byte, bufsize uint32) ([]byte, error) {
	if buf == nil || bufsize == 0 {
		return nil, nil
	}
	data := unsafe.Slice(buf, int(bufsize))
	if !regTypeHasText(vt) {
		return data, nil
	}
	if vt == regMultiSzType {
		return wideToANSIMulti(data)
	}
	return wideToANSINUL(data)
}

// ansiNameToWide writes an ANSI name into a caller's UTF-16 buffer and reports
// the length the way the W enumeration APIs do: the input count is the buffer
// size INCLUDING the terminating NUL, the output count EXCLUDES it. RegEnumKeyExW
// and RegEnumValueW both say so ("the variable receives the number of characters
// stored in the buffer, not including the terminating null character"), and the A
// forms report the same thing in bytes, so the number carries over unchanged.
func ansiNameToWide(ansi []byte, chars uint32, name *uint16, charsOut *uint32) Errno {
	if name == nil || charsOut == nil || *charsOut == 0 {
		return 0
	}
	if chars == 0 {
		// The unnamed (default) value has an EMPTY name, and RegEnumValue returns it
		// with a zero length, so this is a normal case, not a corner. &ansi[0] would
		// panic on the empty slice; the answer is a bare NUL and a count of 0.
		*(*uint16)(unsafe.Pointer(name)) = 0
		*charsOut = 0
		return 0
	}
	w, _, _ := procMBtoWCWin9x.Call(0, 0, uintptr(unsafe.Pointer(&ansi[0])), uintptr(chars),
		uintptr(unsafe.Pointer(name)), uintptr(*charsOut))
	// w == *charsOut means the name filled the buffer with no room left for the NUL
	// we still have to place: writing it would run two bytes past the caller's
	// buffer. Both that and w == 0 mean "grow the buffer and retry".
	if w == 0 || w >= uintptr(*charsOut) {
		return Errno(errMoreDataWin9x)
	}
	*(*uint16)(unsafe.Add(unsafe.Pointer(name), w*2)) = 0
	*charsOut = uint32(w)
	return 0
}

// Win9xRegOpenKeyEx is RegOpenKeyExW's ANSI twin.
func Win9xRegOpenKeyEx(key Handle, subkey *uint16, options, desiredAccess uint32, result *Handle) Errno {
	aSub, cerr := win9xUTF16ToANSI(subkey)
	if cerr != nil {
		return errnoReg(cerr)
	}
	r0, _, _ := SyscallN(procRegOpenKeyExAWin9x.Addr(), uintptr(key),
		uintptr(unsafe.Pointer(aSub)), uintptr(options), uintptr(desiredAccess),
		uintptr(unsafe.Pointer(result)))
	return Errno(r0)
}

// Win9xRegQueryValueEx is RegQueryValueExW's ANSI twin.
func Win9xRegQueryValueEx(key Handle, name *uint16, reserved *uint32, valtype *uint32, buf *byte, buflen *uint32) Errno {
	aName, cerr := win9xUTF16ToANSI(name)
	if cerr != nil {
		return errnoReg(cerr)
	}
	// Read into a buffer we own. Sizing: the ANSI form of a value never needs
	// more bytes than the wide form needs, so the caller's byte count is already
	// enough for the ANSI read; double it for slack and grow on ERROR_MORE_DATA.
	size := 512
	if buflen != nil && *buflen > uint32(size) {
		size = int(*buflen) * 2
	}
	for attempt := 0; attempt < 8; attempt++ {
		tmp := make([]byte, size)
		var vt, n uint32
		n = uint32(len(tmp))
		r0, _, _ := SyscallN(procRegQueryValueExAWin9x.Addr(), uintptr(key),
			uintptr(unsafe.Pointer(aName)), uintptr(unsafe.Pointer(reserved)),
			uintptr(unsafe.Pointer(&vt)), uintptr(unsafe.Pointer(&tmp[0])),
			uintptr(unsafe.Pointer(&n)))
		if r0 == errMoreDataWin9x && int(n) > size {
			size = int(n)
			continue
		}
		if r0 != 0 {
			return Errno(r0)
		}
		if valtype != nil {
			*valtype = vt
		}
		return regDataFromANSI(vt, tmp[:n], buf, buflen)
	}
	return Errno(errMoreDataWin9x)
}

// Win9xRegSetValueEx is RegSetValueExW's ANSI twin.
func Win9xRegSetValueEx(key Handle, valueName *uint16, reserved, vtype uint32, buf *byte, bufsize uint32) Errno {
	aName, cerr := win9xUTF16ToANSI(valueName)
	if cerr != nil {
		return errnoReg(cerr)
	}
	out, cerr2 := regDataToANSI(vtype, buf, bufsize)
	if cerr2 != nil {
		return errnoReg(cerr2)
	}
	var p *byte
	if len(out) > 0 {
		p = &out[0]
	}
	r0, _, _ := SyscallN(procRegSetValueExAWin9x.Addr(), uintptr(key),
		uintptr(unsafe.Pointer(aName)), uintptr(reserved), uintptr(vtype),
		uintptr(unsafe.Pointer(p)), uintptr(len(out)))
	return Errno(r0)
}

// Win9xRegEnumValue is RegEnumValueW's ANSI twin: BOTH the value name and the
// data come back in the wrong encoding.
//
// It reads twice on purpose. The value's type is only known after the call, and
// the buffer must be sized before it, so the first pass asks for no data (which
// the API answers with ERROR_MORE_DATA and the required size), and the second
// pass reads it for real. RegEnumValue is indexed and stateless, so repeating it
// is safe. Guessing the type from the requested size instead would mis-size the
// buffer for every non-text value.
func Win9xRegEnumValue(key Handle, index uint32, name *uint16, nameLen *uint32, reserved, valtype *uint32, buf *byte, buflen *uint32) Errno {
	nbuf := make([]byte, 512)
	if nameLen != nil && int(*nameLen) > len(nbuf) {
		nbuf = make([]byte, int(*nameLen))
	}
	nl := uint32(len(nbuf))

	// Pass 1: type and data size, no data.
	var vt, dl uint32
	r0, _, _ := SyscallN(procRegEnumValueAWin9x.Addr(), uintptr(key), uintptr(index),
		uintptr(unsafe.Pointer(&nbuf[0])), uintptr(unsafe.Pointer(&nl)),
		uintptr(unsafe.Pointer(reserved)), uintptr(unsafe.Pointer(&vt)),
		uintptr(unsafe.Pointer(nil)), uintptr(unsafe.Pointer(&dl)))
	if r0 != 0 && r0 != errMoreDataWin9x {
		return Errno(r0)
	}
	if valtype != nil {
		*valtype = vt
	}

	// Pass 2: read the data itself into our own buffer.
	//
	// RESET THE NAME LENGTH FIRST. lpcchValueName is in-out: pass 1 left the
	// length of the name in it ("the variable receives the number of characters
	// stored in the buffer", RegEnumValueW), so handing it straight to pass 2 would
	// tell the API the buffer is exactly as big as the name -- one byte short of
	// the NUL -- and pass 2 would fail with ERROR_MORE_DATA on every value with a
	// name at all. The input count must be the BUFFER size.
	nl = uint32(len(nbuf))
	var dbuf []byte
	if dl > 0 {
		dbuf = make([]byte, dl)
	}
	dl2 := uint32(len(dbuf))
	var dp *byte
	if len(dbuf) > 0 {
		dp = &dbuf[0]
	}
	r0, _, _ = SyscallN(procRegEnumValueAWin9x.Addr(), uintptr(key), uintptr(index),
		uintptr(unsafe.Pointer(&nbuf[0])), uintptr(unsafe.Pointer(&nl)),
		uintptr(unsafe.Pointer(reserved)), uintptr(unsafe.Pointer(&vt)),
		uintptr(unsafe.Pointer(dp)), uintptr(unsafe.Pointer(&dl2)))
	if r0 != 0 {
		return Errno(r0)
	}
	if valtype != nil {
		*valtype = vt
	}
	nl = clampLen(nl, nbuf)
	if e := ansiNameToWide(nbuf[:nl], nl, name, nameLen); e != 0 {
		return e
	}
	return regDataFromANSI(vt, dbuf[:clampLen(dl2, dbuf)], buf, buflen)
}

// Win9xRegCreateKeyEx is RegCreateKeyExW's ANSI twin.
func Win9xRegCreateKeyEx(key Handle, subkey *uint16, reserved uint32, class *uint16, options, desired uint32, sa *SecurityAttributes, result *Handle, disposition *uint32) Errno {
	aSub, cerr := win9xUTF16ToANSI(subkey)
	if cerr != nil {
		return errnoReg(cerr)
	}
	var aClass *byte
	if class != nil {
		if aClass, cerr = win9xUTF16ToANSI(class); cerr != nil {
			return errnoReg(cerr)
		}
	}
	r0, _, _ := SyscallN(procRegCreateKeyExAWin9x.Addr(), uintptr(key),
		uintptr(unsafe.Pointer(aSub)), uintptr(reserved), uintptr(unsafe.Pointer(aClass)),
		uintptr(options), uintptr(desired), uintptr(unsafe.Pointer(sa)),
		uintptr(unsafe.Pointer(result)), uintptr(unsafe.Pointer(disposition)))
	return Errno(r0)
}

// Win9xRegDeleteKey and Win9xRegDeleteValue are plain name translations.
func Win9xRegDeleteKey(key Handle, subkey *uint16) Errno {
	a, cerr := win9xUTF16ToANSI(subkey)
	if cerr != nil {
		return errnoReg(cerr)
	}
	r0, _, _ := SyscallN(procRegDeleteKeyAWin9x.Addr(), uintptr(key), uintptr(unsafe.Pointer(a)))
	return Errno(r0)
}

func Win9xRegDeleteValue(key Handle, name *uint16) Errno {
	a, cerr := win9xUTF16ToANSI(name)
	if cerr != nil {
		return errnoReg(cerr)
	}
	r0, _, _ := SyscallN(procRegDeleteValueAWin9x.Addr(), uintptr(key), uintptr(unsafe.Pointer(a)))
	return Errno(r0)
}

// Win9xRegQueryInfoKey is RegQueryInfoKeyW's ANSI twin. Only the class name needs
// converting, and its length changes unit (bytes -> characters).
func Win9xRegQueryInfoKey(key Handle, class *uint16, classLen *uint32, reserved *uint32, subkeysLen *uint32, maxSubkeyLen *uint32, maxClassLen *uint32, valuesLen *uint32, maxValueNameLen *uint32, maxValueLen *uint32, saLen *uint32, lastWriteTime *Filetime) Errno {
	cls, cbuf, clp := win9xClassBuffer(class, classLen)
	r0, _, _ := SyscallN(procRegQueryInfoKeyAWin9x.Addr(), uintptr(key),
		uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(clp)),
		uintptr(unsafe.Pointer(reserved)), uintptr(unsafe.Pointer(subkeysLen)),
		uintptr(unsafe.Pointer(maxSubkeyLen)), uintptr(unsafe.Pointer(maxClassLen)),
		uintptr(unsafe.Pointer(valuesLen)), uintptr(unsafe.Pointer(maxValueNameLen)),
		uintptr(unsafe.Pointer(maxValueLen)), uintptr(unsafe.Pointer(saLen)),
		uintptr(unsafe.Pointer(lastWriteTime)))
	if r0 != 0 {
		// On the too-small path the W form STILL reports how much room the class
		// needs -- RegQueryInfoKeyW: "If the buffer is not big enough, the function
		// returns ERROR_MORE_DATA, and the variable contains the size of the string,
		// in characters, without counting the terminating null character" -- because a
		// caller that probed with a zero length has nothing to allocate from otherwise.
		// The A form put that number in our own length variable; hand it across before
		// returning the error. The unit is the same on both paths (bytes without the
		// NUL for A, characters without the NUL for W), so it copies unchanged.
		// No in-tree caller probes this way -- Stat and ReadKeyNames both pass
		// (nil, nil) -- but the contract is the contract.
		if cls != nil && classLen != nil {
			*classLen = *clp
		}
		return Errno(r0)
	}
	if cls != nil { // *clp is the API's updated byte count, not the size we passed in
		if cl := clampLen(*clp, cbuf); cl > 0 {
			if e := ansiNameToWide(cbuf[:cl], cl, class, classLen); e != 0 {
				return e // the class did not fit: exactly what the W form reports
			}
		}
	}
	// cSubKeys UNDER-REPORTS on Win98 (measured: HKLM\Enum advertised 0 children
	// where RegEnumKeyExA returned 13). That is the platform, not this shim, and
	// callers must enumerate rather than trust the count. rules.md records it.
	return 0
}

// Win9xRegEnumKeyEx is RegEnumKeyExW's ANSI twin. It calls RegEnumKeyExA, never
// RegEnumKeyA: the shorter name is itself a broken stub on 98.
func Win9xRegEnumKeyEx(key Handle, index uint32, name *uint16, nameLen *uint32, reserved *uint32, class *uint16, classLen *uint32, lastWriteTime *Filetime) Errno {
	nbuf := make([]byte, 512)
	if nameLen != nil && int(*nameLen) > len(nbuf) {
		nbuf = make([]byte, int(*nameLen))
	}
	nl := uint32(len(nbuf))
	cls, cbuf, clp := win9xClassBuffer(class, classLen)
	r0, _, _ := SyscallN(procRegEnumKeyExAWin9x.Addr(), uintptr(key), uintptr(index),
		uintptr(unsafe.Pointer(&nbuf[0])), uintptr(unsafe.Pointer(&nl)),
		uintptr(unsafe.Pointer(reserved)), uintptr(unsafe.Pointer(cls)),
		uintptr(unsafe.Pointer(clp)), uintptr(unsafe.Pointer(lastWriteTime)))
	if r0 != 0 {
		return Errno(r0)
	}
	nl = clampLen(nl, nbuf)
	if e := ansiNameToWide(nbuf[:nl], nl, name, nameLen); e != 0 {
		return e
	}
	if cls != nil {
		if cl := clampLen(*clp, cbuf); cl > 0 {
			if e := ansiNameToWide(cbuf[:cl], cl, class, classLen); e != 0 {
				return e
			}
		}
	}
	return 0
}

// Win9xRegExpandEnvironmentStrings is ExpandEnvironmentStringsW's ANSI twin.
//
// It reports the errno next to the count. The W contract does not need it, but
// every Go caller does: the generated wrappers in both registry packages turn
// "returned 0" into an error, and a wrapper that cannot see the last error has
// nothing to hand back. The signature was changed rather than wrapped because
// this function had NO callers -- the seam was written by #31 and left unwired,
// which is the gap #34 closes.
//
// SOURCING, because the first cut of this comment cited the current Microsoft
// page, and that page's own support table says "Minimum supported client:
// Windows 2000" -- it documents the NT-family contract and is NOT evidence about
// Windows 98. What this function actually rests on:
//
//   - WHY A TWIN EXISTS AT ALL: the W form is not on the KB Q210341 list of wide
//     functions implemented on 95/98 (that list is short and closed), so by
//     Microsoft's own "the -W entry points are stubbed" statement it returns
//     #120. That is a RULE-BASED premise, and probe/t44 group 8 MEASURES it on
//     the guest rather than trusting it.
//   - THE SIZE CONTRACT, period-accurate source: the ReactOS winetest for this
//     API (modules/rostests/winetests/kernel32/environ.c) enumerates the A form's
//     behaviour per Windows version, with expectations written against real
//     installs. It records win98 returning strlen(value)+1 for the
//     (lpDst=NULL, nSize=0) probe -- required size INCLUDING the terminating NUL
//     -- and for an explicitly too-small buffer it expects the same required
//     size, not 0. Two consequences, both of which the first cut got wrong:
//     a too-small buffer is NOT an error (so registry.ExpandString's grow loop,
//     "if n <= len(r) return, else r = make([]uint16, n)", must see a SIZE), and
//     the success count includes the NUL. GetEnvironmentVariable is the API that
//     counts WITHOUT the NUL; these two are routinely confused.
//
// The guest measurement in probe/t44 group 8 (short expand, unset variable, and
// 300 characters through a 100-character first buffer) is the authority for
// 98 SE, not any page.
func Win9xRegExpandEnvironmentStrings(src *uint16, dst *uint16, dstLen uint32) (n uint32, errno Errno) {
	aSrc, cerr := win9xUTF16ToANSI(src)
	if cerr != nil {
		return 0, errnoReg(cerr)
	}
	if dst == nil || dstLen == 0 {
		// Size probe. The count is ANSI characters including the NUL; registry
		// EXPAND_SZ values hold ASCII paths, where that is also the wide count.
		r, _, e1 := procExpandEnvStrAWin9x.Call(uintptr(unsafe.Pointer(aSrc)), 0, 0)
		if r == 0 {
			return 0, errnoReg(e1)
		}
		return uint32(r), 0
	}
	// The A form counts CHARACTERS in nSize, and one wide character is at least one
	// ANSI byte, so 2*dstLen+2 bytes cannot truncate anything that would have fit
	// in the caller's dstLen wide characters.
	tmp := make([]byte, 2*int(dstLen)+2)
	r, _, e1 := procExpandEnvStrAWin9x.Call(uintptr(unsafe.Pointer(aSrc)),
		uintptr(unsafe.Pointer(&tmp[0])), uintptr(len(tmp)))
	if r == 0 {
		return 0, errnoReg(e1)
	}
	if int(r) > len(tmp) {
		// It did not fit our generous buffer either, so the caller's buffer
		// certainly does not: report the required size and let the caller grow and
		// retry. tmp[:r] below would be OUT OF RANGE here -- the A form returned a
		// size it did not write, so this guard is a panic fix, not a nitpick.
		return uint32(r), 0
	}
	// tmp[:r] INCLUDES the terminating NUL the A form wrote, and ansiToWideNUL
	// appends its own -- so trim first, exactly as the RegQueryValueEx/RegEnumValue
	// path does with the same helper. Skipping the trim put a stray NUL in the
	// middle of the caller's string and inflated the count by one.
	nb := dstLen * 2
	if err := ansiToWideNUL(trimOneNUL(tmp[:r]), (*byte)(unsafe.Pointer(dst)), &nb); err != nil {
		if e, ok := err.(Errno); ok && e == Errno(errMoreDataWin9x) {
			// ansiToWideNUL set nb to the wide bytes required. Too small is not an
			// error in this contract: hand back the character count.
			return nb / 2, 0
		}
		return 0, errnoReg(err)
	}
	return nb / 2, 0 // characters stored including the NUL: the W contract
}

// Win9xRegLoadMUIString has no ANSI twin -- neither form exists on 9x -- so the
// honest answer is the one the platform would give. Returning 120 also keeps the
// caller off the LazyProc, whose Addr() PANICS on a missing export.
func Win9xRegLoadMUIString(key Handle, name *uint16, buf *uint16, buflen uint32, buflenCopied *uint32, flags uint32, dir *uint16) Errno {
	return Errno(120) // ERROR_CALL_NOT_IMPLEMENTED
}

// win9xClassBuffer prepares the ANSI side of a (lpClass, lpcchClass) pair and
// returns the buffer, a copy of it for bounds checks, and the pointer to pass as
// lpcchClass.
//
// The length pointer MIRRORS the caller's. RegQueryInfoKeyW and RegEnumKeyExW both
// allow lpcchClass to be NULL only when lpClass is NULL, and the stdlib's Stat()
// and ReadKeyNames pass (nil, nil) -- handing those a non-NULL length of 0 instead
// asks the API to write a class into a zero-byte buffer, i.e. an ERROR_MORE_DATA on
// a call that asked for no class at all, which would break enumeration outright.
//
// When the caller does want a class, our ANSI buffer is at least the caller's byte
// count (ANSI never needs more bytes than the wide buffer has characters) and never
// zero, so a size probe still has somewhere for the API to report the requirement.
func win9xClassBuffer(class *uint16, classLen *uint32) (cls *byte, cbuf []byte, clp *uint32) {
	if class == nil || classLen == nil {
		return nil, nil, nil
	}
	size := int(*classLen)
	if size < 1 {
		size = 1
	}
	cbuf = make([]byte, size)
	cl := new(uint32)
	*cl = uint32(size)
	return &cbuf[0], cbuf, cl
}

// clampLen bounds a length the API reported before it is used in a slice
// expression. Our own buffers are involved here, and a value past the end should
// degrade to a truncated name rather than panic the process.
func clampLen(n uint32, buf []byte) uint32 {
	if int(n) > len(buf) {
		return uint32(len(buf))
	}
	return n
}

// trimOneNUL drops a single trailing NUL so the converter adds its own.
func trimOneNUL(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == 0 {
		return b[:len(b)-1]
	}
	return b
}

// errnoReg maps an error onto the registry APIs' Errno return. These wrappers
// return a NUMBER, not an error interface, so the "boxed Errno(0) is non-nil"
// trap that applies elsewhere does not apply here: 0 genuinely means success.
func errnoReg(err error) Errno {
	if err == nil {
		return 0
	}
	if e, ok := err.(Errno); ok {
		return e
	}
	return Errno(87) // ERROR_INVALID_PARAMETER
}
