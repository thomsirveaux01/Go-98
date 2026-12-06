# Go-98

**A fork of Go that compiles programs into binaries that run on Windows 98 SE.**
Toy project, hackathon entry, proudly vibe-coded (human + AI agent, mostly at
3 AM energy). The endgame: run a **Tailscale client on Windows 98**.

Go officially dropped Windows 9x support years ago. Modern Go binaries don't
even load on 98 — they die in the loader or within the first syscalls, because
the Go runtime leans hard on NT-era APIs (IOCP, VEH, TLS slots,
KUSER_SHARED_DATA, wide-string everything). This fork surgically replaces each
NT dependency with its Win9x-era equivalent until real programs work.

## What works (verified on a real Win98 SE guest)

| Area | Status |
|---|---|
| Runtime: scheduler, goroutines, GC, stacks, timers | ✅ |
| `net` + `net/http` — plain HTTP, DNS, UDP, concurrent clients | ✅ |
| `crypto/tls` — **TLS 1.3 handshakes + HTTPS GET over the internet** | ✅ |
| `crypto/x509` — cert verification (pure-Go verifier, CryptoAPI bypassed) | ✅ |
| `crypto/rand` — real entropy via legacy `CryptGenRandom` | ✅ |
| `os` — files, dirs, stat, rename, getwd, executable path, environment | ✅ |

Live proof: a Go binary on Win98 doing TLS 1.3 (`0x0304`/`0x1303`) to 1.1.1.1
and pulling `https://example.com` — on a 233 MHz Pentium II.

## What doesn't (yet)

`os/exec` (spawning processes), directory listing (`FindFirstFileW`), registry,
GUI/console subtleties, timezone details. No SSE, ever (the emulated Pentium II
Klamath predates it — every binary is SSE-free, verified by disassembly scan).
No cgo. Cooperative (not async) preemption. It's a toy; don't ship anything.

## How it works (the greatest hits)

- **Startup/TEB**: store `g` in the TEB `ArbitraryUserPointer` (fs:0x14)
  instead of NT TLS slots; real `GetLastError` API instead of fs:0x34 (a static
  VMM pointer on 98 — garbage); Win98 clocks (`QueryPerformanceCounter`)
  because `KUSER_SHARED_DATA` is NT-only and its absence was the silent AV at
  boot.
- **Exceptions**: per-thread SEH frames at fs:[0] instead of NT VEH.
- **Networking**: `select()`-based netpoll replaces IOCP (9x has no completion
  ports — the "stub that exists" fooled one probe, RIP) + a blocking-socket
  stack.
- **Crypto**: probe `ProcessPrng` → fall back to advapi32
  `CryptAcquireContextA`/`CryptGenRandom` (bcryptprimitives.dll doesn't exist;
  `RtlGenRandom` is XP+). CryptoAPI chain verification *silently kills your
  process* on 98, so x509 detects 9x via `GetVersionExA` (plain struct,
  `dwPlatformId==1`) and uses Go's pure-Go verifier instead.
- **The W→A wall**: Win9x exports dozens of `*W` APIs as stubs that return
  `ERROR_CALL_NOT_IMPLEMENTED` (or worse, half-work: `GetEnvironmentStringsW`
  returns only hidden `=C:` drive entries). The fork adds ANSI fallbacks
  across `syscall`/`os`: CreateFile, MoveFileEx (the A version is a stub too —
  emulated), GetModuleFileName, environment blocks, and more.

## Testing

All on **Windows 98 SE in 86Box** (Pentium II 233 MHz, 128 MB RAM, no SSE),
driven by an agent harness (ISO deploys, OCR'd console, raw-socket log
uploader). Test ladder T14→T25: runtime core → hello world → netpoll → raw
sockets → full `net`/`net/http` suite (TCP/UDP/DNS/HTTP/concurrency) →
TLS/cert gates → os-package smoke.

**Soak (final gate)**: 3 full suite runs on one boot (third after 11 min
idle): 45/45 sequential TLS 1.3 handshakes, 30/30 HTTPS GETs, 60/60
*concurrent* TLS dials, 150/150 binary file write/read/verify cycles, full
network suite ×3, **zero panics**, flat memory (heap ~1.9 MB, identical across
runs).

## Build & try it

```sh
# host side (macOS/Linux): build the forked toolchain
GOROOT_BOOTSTRAP=/path/to/stock/go ./make.bash

# compile anything for Win98
GOOS=windows GOARCH=386 GO386=softfloat ./bin/go build -o app.exe ./app
# copy app.exe to a Win98 box (or 86Box VM) and double-click it
```

`GO386=softfloat` is mandatory (9x-era CPUs, and we mean it).

## Structure

Baseline commit = stock Go 1.27.4 (unmodified). Each subsequent commit is one
Win9x fix with the measured evidence in its message (`fork#N: ...`). The full
debug log — every probe, dead end, and 98-ism discovered (e.g. `CreateFileA`
with `OPEN_ALWAYS` *never creates a file* on this build) — lives in the commit
messages. That's the documentation now.

## Disclaimer

Hackathon artifact. No security guarantees, no correctness guarantees,
no warranty, lots of love. If you're reading this on real Windows 98 hardware:
respects. 🫡
