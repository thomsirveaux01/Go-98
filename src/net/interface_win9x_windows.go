// Copyright 2025 The win98se-fork authors.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// win98se-fork #25: Win9x interface enumeration via GetAdaptersInfo.
//
// Why this exists. Windows XP introduced GetAdaptersAddresses, the single call
// interface_windows.go uses for everything below. It does not exist on
// Windows 95/98/ME, so the fork's guard in adapterAddresses() made
// net.Interfaces() return ENOSYS -- measured in-guest as
// "net.Interfaces ERR route ip+net: function not implemented" on every run
// since batch 3.1a. That stub is not cosmetic: tailscale's netmon builds its
// interface state from net.Interfaces() on every platform (its state.go has no
// OS-specific variant), so on Win9x the daemon could never see an interface.
//
// WHY GetAdaptersInfo AND NOT THE MIB TABLES
// The first implementation here used the legacy MIB tables (GetIfTable for
// name/MTU/status, GetIpAddrTable for addresses). It compiled, ran, and
// returned plausible-looking garbage: two bogus interfaces with empty names
// and addresses like 0.0.0.2/2 (probe t29, 2026-12-06, checked against
// Win98's own `ipconfig /all`, which reports exactly one adapter --
// AMD PCNET Family Ethernet Adapter, 00-0C-87-0F-41-70, 10.0.2.15/24).
// A wrong struct offset does not crash; it produces data that looks right.
//
// The raw-buffer dump from that probe settled it:
//   - GetIfTable returned 10332 bytes, all zeros except one index field;
//     10332 is not a multiple of any plausible MIB_IFROW size.
//   - GetIpAddrTable returned 300 bytes containing the real address and mask,
//     but 300 is not a multiple of 24 either -- the row layout is not the
//     documented one.
//   - GetAdaptersInfo returned 640 bytes that decode exactly against the
//     documented IP_ADAPTER_INFO offsets, including the MAC byte for byte and
//     the address/mask as ANSI strings.
// So this file uses GetAdaptersInfo only, and reads addresses out of it as the
// strings the API provides -- no row-stride or endianness guessing.
//
// Field offsets are the documented IP_ADAPTER_INFO offsets, confirmed against
// the measured guest buffer. The one deviation is inside IP_ADAPTER_ADDR: on
// Win9x the address string sits 4 bytes into the entry, so list entries are 40
// bytes apart. That is a MEASURED fact about this OS, and every string is
// validated before use -- one that does not parse as IPv4 is skipped rather
// than becoming an address.
//
// MTU and operational status come from GetIfTable (MIB_IFROW), which does work
// on Win98 -- the geometry is decoded and measured in the section below.
// win9xDefaultEthMTU is now only a fallback for when that lookup comes up
// empty. (An earlier revision claimed 9x cannot report MTU at all; that was
// wrong -- see docs/15 §3.1.)
//
// Known limitations:
//   - Interface name still comes from IP_ADAPTER_INFO.Description; the MIB
//     row's wszName was empty on the test guest and bDescr duplicates the
//     description, so there is nothing to gain there.
//   - Only the first record and the first address of each list are read.
//     Win98 returned a single record and a single address; the Next chain is
//     deliberately not followed (an absolute pointer out of a foreign buffer is
//     not worth trusting for a machine with one NIC).
//   - Win98 leaves IP_ADAPTER_INFO.AdapterName empty and puts the human-
//     readable adapter name in Description, so Name prefers AdapterName and
//     falls back to Description.
//   - IPv4 only: 9x has no IPv6.

package net

import (
	"internal/syscall/windows"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// Documented IP_ADAPTER_INFO offsets, confirmed against the measured buffer.
const (
	win9xOffNext       = 0   // PIP_ADAPTER_INFO Next -- the linked-list pointer
	win9xOffAdapterName = 8   // CHAR[260] ANSI -- empty on Win98
	win9xOffDescription = 268 // CHAR[132] ANSI -- "AMD PCNET Family Ethernet Adapter"
	win9xOffAddressLen  = 400 // UINT
	win9xOffAddress     = 404 // BYTE[8]
	win9xOffIndex       = 412 // DWORD
	win9xOffType        = 416 // UINT (SNMP IfType)
)

// IP_ADAPTER_ADDR on Win9x: the address/mask strings start 4 bytes into the
// entry and consecutive entries are 40 bytes apart (measured, t29 2026-12-06).
const (
	win9xOffIpAddrList = 428 // start of the IP address list
	win9xAddrStrInEnt  = 4   // +4 within the entry: address string
	win9xMaskStrInEnt  = 20  // +20 within the entry: mask string
)

const (
	win9xIfTypeEthernet = 6  // IF_TYPE_ETHERNET_CSMACD
	win9xIfTypeFastEth  = 77 // IF_TYPE_FAST_ETHERNET
)

// win9xDefaultEthMTU is a FALLBACK used only when the GetIfTable lookup yields
// nothing for this adapter. The normal path reports the measured MTU.
const win9xDefaultEthMTU = 1500

// win9xMaxMac is the size of IP_ADAPTER_INFO.Address.
const win9xMaxMac = 8

var procGetAdaptersInfoWin9x = syscall.NewLazyDLL("iphlpapi.dll").
	NewProc("GetAdaptersInfo")

// win9xAdapter is one decoded IP_ADAPTER_INFO.
type win9xAdapter struct {
	index uint32
	typ   uint32
	mac   []byte
	name  string
	addrs []win9xAddrPair
}

type win9xAddrPair struct {
	addr, mask [4]byte
}

// cstr reads a NUL-terminated ANSI string from a raw buffer, bounded so a
// non-terminated field cannot read past the end.
func cstr(b []byte, off, max int) string {
	if off < 0 || off >= len(b) {
		return ""
	}
	end := off + max
	if end > len(b) {
		end = len(b)
	}
	rest := b[off:end]
	for i, c := range rest {
		if c == 0 {
			return string(rest[:i])
		}
	}
	return string(rest)
}

// u32 reads a little-endian DWORD.
func u32(b []byte, off int) uint32 {
	if off < 0 || off+4 > len(b) {
		return 0
	}
	return uint32(b[off]) | uint32(b[off+1])<<8 |
		uint32(b[off+2])<<16 | uint32(b[off+3])<<24
}

// parseIPv4 parses a dotted-quad string strictly: exactly four 0-255 decimal
// octets, nothing else. Anything else returns false, which is how a
// mis-located field is rejected instead of silently becoming an address.
func parseIPv4(s string) ([4]byte, bool) {
	var out [4]byte
	if s == "" {
		return out, false
	}
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return out, false
	}
	for i, p := range parts {
		if p == "" || len(p) > 3 {
			return out, false
		}
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return out, false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n > 255 {
			return out, false
		}
		out[i] = byte(n)
	}
	return out, true
}

// win9xIndex reads IP_ADAPTER_INFO.Index.
//
// MEASURED, and the reason this is not just u32: on our Win98 SE guest the
// index sits in bytes 412-413 but bytes 414-415 hold unrelated data (0x0001),
// so a full DWORD read returns 0x01000002 (= 16777218) instead of 2 (probe
// t29, 2026-12-06). Type at 416 and DhcpEnabled at 420 both read correctly,
// so the pollution is confined to those two bytes and not a layout error.
// Win9x adapter indices are small (one per NIC), so the low 16 bits are the
// index in practice.
func win9xIndex(b []byte) uint32 {
	return win9xIndexAt(b, 0)
}

// win9xIndexAt reads the interface index of the record at off.
func win9xIndexAt(b []byte, off int) uint32 {
	if off < 0 || len(b) < off+win9xOffIndex+2 {
		return 0
	}
	o := off + win9xOffIndex
	return uint32(b[o]) | uint32(b[o+1])<<8
}

// maskBits counts the 1 bits in a mask (255.255.255.0 -> 24).
func maskBits(m [4]byte) int {
	n := 0
	for _, b := range m {
		for shift := uint(0); shift < 8; shift++ {
			if b&(1<<shift) != 0 {
				n++
			}
		}
	}
	return n
}

// ---------------------------------------------------------------------------
// GetIfTable: MTU, speed and operational status.
//
// IP_ADAPTER_INFO carries no MTU and no link status. GetIfTable does, and it
// works on Win98 (OpenJDK's NetworkInterface.c uses it for exactly this). Our
// first attempt at it failed because we read the buffer as a bare array of
// MIB_IFROW; the real shape, decoded from a value-scan of the returned bytes
// (probe t30, 2026-12-06, guest-measured), is:
//
//   MIB_IFTABLE @ 0:  DWORD dwNumEntries        (= 2 on the test guest)
//                     MIB_IFROW table[]          starts at offset 4, stride 860
//
//   MIB_IFROW (860 bytes, wszName FIRST -- the documented modern order):
//     +0    wszName[256]    WCHAR, 512 bytes   (empty on this guest)
//     +512  dwIndex         DWORD -- see the friendly-index note below
//     +516  dwType          DWORD  (6 = ethernet, 24 = software loopback)
//     +520  dwMtu           DWORD  (1500 measured on the Ethernet row)
//     +524  dwSpeed         DWORD  (10,000,000 measured)
//     +528  dwPhysAddrLen   DWORD  (6)
//     +532  bPhysAddr[8]    BYTE   (00 0c 87 0f 41 70 measured)
//     +540  dwAdminStatus   DWORD
//     +544  dwOperStatus    DWORD  (1 = IfOperStatusUp, measured)
//     +548  dwLastChange    DWORD
//     +552  12 counter DWORDs (in/out octets, pkts, discards, errors, qlen)
//     +600  dwDescrLen      DWORD
//     +604  bDescr[256]     BYTE   (adapter description text)
//
// How that was established, since it is worth being able to re-derive: the
// scan found the value 1500 at exactly one offset (1384) and the known MAC at
// exactly one offset (1396) -- 12 bytes apart, which is dwMtu->bPhysAddr. A
// second island of the same shape sat 860 bytes earlier (at 516), which is
// the loopback row, and 4 + 860 + 512 = 1376 is where the Ethernet row's
// dwIndex begins. Every field above was then read back and matched against
// `ipconfig /all` and the fork#25 test.
//
// dwIndex quirk: the field reads back as 0x01000002, not 2. That is NOT
// corruption -- the upper bits are the "unfriendly" part of the index, and the
// real one is the low 24 bits (GetFriendlyIfIndex on NT; the same comment
// appears in OpenJDK's NetworkInterface.c). Mask with 0x00FFFFFF.
// Same phenomenon was measured on IP_ADAPTER_INFO.Index (win9xIndex below).
// ---------------------------------------------------------------------------

// Measured MIB_IFTABLE / MIB_IFROW geometry on Win98 SE.
const (
	win9xIfTableHeaderSize = 4   // DWORD dwNumEntries, then the row array
	win9xMibIfRowSize      = 860 // wszName[256] + the rest, see above
	win9xRowOffName        = 0
	win9xRowOffIndex       = 512
	win9xRowOffType        = 516
	win9xRowOffMtu         = 520
	win9xRowOffSpeed       = 524
	win9xRowOffPhysAddrLen = 528
	win9xRowOffPhysAddr    = 532
	win9xRowOffOperStatus  = 544
	win9xRowOffDescrLen    = 600
	win9xRowOffDescr       = 604
)

// win9xIfRow is one decoded MIB_IFROW.
type win9xIfRow struct {
	index      uint32 // low 24 bits (friendly index)
	typ        uint32
	mtu        uint32
	operStatus uint32
}

// win9xIfTable returns the MIB interface rows, keyed by friendly index.
func win9xIfTable() map[uint32]win9xIfRow {
	out := map[uint32]win9xIfRow{}
	p := syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetIfTable")
	if err := p.Find(); err != nil {
		return out
	}
	size := uint32(0)
	_, _, e1 := syscall.SyscallN(p.Addr(), 0, uintptr(unsafe.Pointer(&size)), 0)
	if e1 != 0 && e1 != syscall.ERROR_INSUFFICIENT_BUFFER {
		return out
	}
	if size < uint32(win9xIfTableHeaderSize) {
		return out
	}
	buf := make([]byte, size)
	capacity := uint32(size)
	_, _, e1 = syscall.SyscallN(p.Addr(),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&capacity)), 1)
	if e1 != 0 {
		return out
	}
	if capacity < uint32(win9xIfTableHeaderSize) {
		return out
	}
	n := (int(capacity) - win9xIfTableHeaderSize) / win9xMibIfRowSize
	if n <= 0 {
		return out
	}
	if n > 64 { // sanity bound; a bogus count must not spin
		n = 64
	}
	for i := 0; i < n; i++ {
		base := win9xIfTableHeaderSize + i*win9xMibIfRowSize
		if base+win9xRowOffOperStatus+4 > len(buf) {
			break
		}
		out[win9xFriendlyIndex(buf, base+win9xRowOffIndex)] = win9xIfRow{
			typ:        u32(buf, base+win9xRowOffType),
			mtu:        u32(buf, base+win9xRowOffMtu),
			operStatus: u32(buf, base+win9xRowOffOperStatus),
		}
	}
	return out
}

// win9xFriendlyIndex reads a DWORD interface index and masks off the
// "unfriendly" high bits (low 24 bits only).
func win9xFriendlyIndex(b []byte, off int) uint32 {
	return u32(b, off) & 0x00FFFFFF
}

// win9xGetAdaptersInfo calls GetAdaptersInfo(PIP_ADAPTER_INFO, PULONG) and
// returns the raw bytes of the first record.
//
// Note the TWO-argument signature: GetAdaptersInfo takes (buf, size) only,
// unlike GetIfTable/GetIpAddrTable which take (buf, size, bOrder). Passing a
// third argument to a stdcall function unbalances the stack -- that mistake
// produced an all-zero buffer in the first probe run.
func win9xGetAdaptersInfo() ([]byte, error) {
	p := procGetAdaptersInfoWin9x
	if err := p.Find(); err != nil {
		return nil, os.NewSyscallError("getadaptersinfo", err)
	}
	size := uint32(0)
	_, _, e1 := syscall.SyscallN(p.Addr(), 0, uintptr(unsafe.Pointer(&size)))
	if e1 != 0 && e1 != syscall.ERROR_INSUFFICIENT_BUFFER &&
		e1 != syscall.ERROR_BUFFER_OVERFLOW {
		return nil, os.NewSyscallError("getadaptersinfo(size)", e1)
	}
	if size == 0 {
		return nil, nil
	}
	buf := make([]byte, size)
	capacity := uint32(size)
	_, _, e1 = syscall.SyscallN(p.Addr(),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&capacity)))
	if e1 != 0 {
		return nil, os.NewSyscallError("getadaptersinfo", e1)
	}
	if int(capacity) > len(buf) {
		capacity = uint32(len(buf))
	}
	return buf[:capacity], nil
}

// win9xAdapterAt decodes the IP_ADAPTER_INFO record at off.
func win9xAdapterAt(buf []byte, off int) (win9xAdapter, bool) {
	if off < 0 || len(buf) <= off+win9xOffIndex+4 {
		return win9xAdapter{}, false
	}
	ad := win9xAdapter{
		index: win9xIndexAt(buf, off),
		typ:   u32(buf, off+win9xOffType),
	}
	if n := int(u32(buf, off+win9xOffAddressLen)); n > 0 {
		if n > win9xMaxMac {
			n = win9xMaxMac
		}
		if off+win9xOffAddress+n <= len(buf) {
			ad.mac = append([]byte(nil), buf[off+win9xOffAddress:off+win9xOffAddress+n]...)
		}
	}
	ad.name = cstr(buf[off:], win9xOffAdapterName, 260)
	if ad.name == "" {
		ad.name = cstr(buf[off:], win9xOffDescription, 132)
	}
	// First address entry of this adapter's IP address list.
	addrStr := cstr(buf[off:], win9xOffIpAddrList+win9xAddrStrInEnt, 16)
	if addrStr == "" {
		return ad, true
	}
	ip, ok := parseIPv4(addrStr)
	if !ok {
		return ad, true // unusable string: report no addresses, not garbage
	}
	p := win9xAddrPair{addr: ip}
	if m, ok := parseIPv4(cstr(buf[off:], win9xOffIpAddrList+win9xMaskStrInEnt, 16)); ok {
		p.mask = m
	} else {
		// No usable mask: assume the common /24 rather than reporting a /0.
		p.mask = [4]byte{255, 255, 255, 0}
	}
	ad.addrs = append(ad.addrs, p)
	return ad, true
}

// win9xAdapters decodes EVERY IP_ADAPTER_INFO record in the buffer.
//
// BUG THIS FIXES (2026-12-07): the previous code decoded only the first
// record and returned just that, on the stated assumption that Win98 has
// "only" one adapter. That is false the moment a second adapter is installed.
// With a SoftEther VPN adapter present it returned the VPN adapter alone --
// which carries an APIPA address and no route -- and SILENTLY DROPPED the
// real NIC. net.Interfaces() therefore reported one adapter when there were
// two, and tailscale's network monitor saw a link with no route, paused the
// control client, and never dialled. Transport was fine the whole time; the
// process was never asked for anything.
//
// GetAdaptersInfo returns the whole list in one buffer, chained through the
// Next pointer at offset 0. Follow it.
func win9xAdapters(buf []byte) []win9xAdapter {
	if len(buf) <= win9xOffNext+4 {
		return nil
	}
	var out []win9xAdapter
	base := uintptr(unsafe.Pointer(&buf[0]))
	off := 0
	// Sanity bound: a corrupt chain must not spin forever.
	for i := 0; i < 32; i++ {
		ad, ok := win9xAdapterAt(buf, off)
		if ok {
			out = append(out, ad)
		}
		if off+4 > len(buf) {
			break
		}
		nextPtr := uint32(buf[off]) | uint32(buf[off+1])<<8 |
			uint32(buf[off+2])<<16 | uint32(buf[off+3])<<24
		if nextPtr == 0 {
			break
		}
		// Next is an absolute address inside buf; turn it into an offset.
		// int32 arithmetic keeps the subtraction correct across the wrap.
		nextOff := int(int32(nextPtr) - int32(base))
		if nextOff <= off || nextOff+win9xOffIndex+4 > len(buf) {
			break // not forward progress, or out of bounds
		}
		off = nextOff
	}
	return out
}

// win9xAdapterFor returns the record whose interface index is idx.
func win9xAdapterFor(buf []byte, idx uint32) (win9xAdapter, bool) {
	for _, ad := range win9xAdapters(buf) {
		if ad.index == idx {
			return ad, true
		}
	}
	return win9xAdapter{}, false
}

// win9xInterfaceTable is the 9x replacement for interfaceTable.
func win9xInterfaceTable(ifindex int) ([]Interface, error) {
	buf, err := win9xGetAdaptersInfo()
	if err != nil || len(buf) == 0 {
		return nil, err
	}
	// Return EVERY matching adapter, not just the first. See win9xAdapters.
	var out []Interface
	for _, ad := range win9xAdapters(buf) {
		if ad.index == 0 {
			continue
		}
		if ifindex != 0 && int(ad.index) != ifindex {
			continue
		}
		out = append(out, win9xInterfaceFor(ad))
	}
	return out, nil
}

// win9xOnNT reports whether this is an NT-based Windows (major version >= 5).
// Version() reads RtlGetVersion via ntdll; on Win9x the export is absent and
// the fork's getVersionInfo returns a zeroed struct (major 0), so this is a
// clean 9x-vs-NT discriminator inside the net package.
var win9xOnNT = sync.OnceValue(func() bool {
	major, _, _ := windows.Version()
	return major >= 5
})

// win9xInterfaceFor builds the Interface for one decoded adapter record.
func win9xInterfaceFor(ad win9xAdapter) Interface {
	ifi := Interface{Index: int(ad.index), Name: ad.name}
	// Link-layer capabilities come from the adapter type; MTU and operational
	// status come from the MIB row for this index (measured on Win98 SE --
	// see the GetIfTable section above). The MIB lookup is best-effort: if it
	// yields nothing we keep the previous behaviour rather than losing the
	// interface entirely.
	mib, haveMib := win9xIfTable()[ad.index]
	switch ad.typ {
	case win9xIfTypeEthernet, win9xIfTypeFastEth:
		ifi.Flags |= FlagBroadcast | FlagMulticast
		ifi.MTU = win9xDefaultEthMTU // fallback only
	}
	if haveMib {
		if mib.mtu > 0 && mib.mtu < 0x10000 {
			ifi.MTU = int(mib.mtu)
		}
		// dwOperStatus 1 = IfOperStatusUp. Only clear the flags when the MIB
		// positively says down, so a parse miss cannot hide a live interface.
		if mib.operStatus == 1 {
			ifi.Flags |= FlagUp | FlagRunning
		} else if win9xOnNT() {
			// win98se-fork: NT (measured on Windows 2000 SP4, win2k-ts98,
			// 2026-12-19) reports dwOperStatus=5 (dormant) for EVERY row of
			// GetIfTable -- including the live NIC carrying the DHCP lease and
			// the loopback, which is never down. Treating anything but 1 as
			// down there left net.Interfaces() reporting no up interface, so
			// tailscale's netmon paused the control client forever (silent
			// Login hang). On NT only a positive IfOperStatusDown(2) counts
			// as down; the strict 9x rule above is unchanged.
			if mib.operStatus == 2 {
				ifi.Flags &^= FlagUp | FlagRunning
			} else {
				ifi.Flags |= FlagUp | FlagRunning
			}
		} else if haveMib && mib.typ == ad.typ {
			ifi.Flags &^= FlagUp | FlagRunning
		}
	} else {
		ifi.Flags |= FlagUp | FlagRunning
	}
	if len(ad.mac) > 0 {
		ifi.HardwareAddr = make(HardwareAddr, len(ad.mac))
		copy(ifi.HardwareAddr, ad.mac)
	}
	return ifi
}

// win9xInterfaceAddrTable is the 9x replacement for interfaceAddrTable:
// IPv4 address/mask pairs from the adapter's IP address list.
func win9xInterfaceAddrTable(ifi *Interface) ([]Addr, error) {
	buf, err := win9xGetAdaptersInfo()
	if err != nil || len(buf) == 0 {
		return nil, err
	}
	// Match by interface index. Taking "the first adapter" here returned the
	// VPN adapter's addresses for every interface.
	ad, ok := win9xAdapterFor(buf, uint32(ifi.Index))
	if err != nil || !ok {
		return nil, err
	}
	if ifi != nil && ad.index != uint32(ifi.Index) {
		return nil, nil
	}
	var ifat []Addr
	for _, p := range ad.addrs {
		ifat = append(ifat, &IPNet{
			IP:   IPv4(p.addr[0], p.addr[1], p.addr[2], p.addr[3]),
			Mask: CIDRMask(maskBits(p.mask), 8*IPv4len),
		})
	}
	return ifat, nil
}
