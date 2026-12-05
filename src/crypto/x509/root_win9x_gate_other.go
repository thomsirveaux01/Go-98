// Copyright 2025 The win98se-fork authors.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !windows

package x509

// win98-fork: non-Windows builds never skip the platform verifier.
func getSystemVerifyFlag() bool { return false }
