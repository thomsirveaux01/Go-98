// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package windows

// win98se-fork: generated wrappers resolve procs via LazyProc.Addr(),
// which panics (mustFind) when an export is missing. Win98's iphlpapi.dll
// predates GetAdaptersAddresses (Windows XP+), so callers must probe first.

// GetAdaptersAddressesAvailable reports whether iphlpapi.dll exports
// GetAdaptersAddresses on this OS.
func GetAdaptersAddressesAvailable() bool {
	return procGetAdaptersAddresses.Find() == nil
}
