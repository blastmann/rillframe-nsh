# Optional Windows desktop host owner/wake contract

Separate additive candidate, layered on the desktop v2 initial-options
source. The r1 package and both existing desktop/D3D ABI surfaces remain
independently versioned.

`nsh_windows_desktop_host_query_v1(1)` returns a size-tagged Windows-only
table with two owner-thread operations:

- `owner_hwnd(view, &hwnd)`: borrow the live top-level AppView host HWND,
  validated against the same view's current Surface and native WindowData.
  No foreground search or D3D surface handle is involved. No native window
  ownership is transferred. Re-query after dispatch; a destroyed or retired
  view cannot produce a handle. The host may use the exact live HWND to bind
  its own application-specific native integration, but must handle teardown
  itself.
- `duplicate_wake_event(view, &event)`: get a **wait-only** duplicate of
  an unnamed, manual-reset Win32 Event. The consumer owns each duplicate;
  the engine keeps a separate original. Lazy creation means old consumers
  allocate no event. A queued message (including NEED_BUFFER), or view
  retirement/native close, wakes the host. Successful consumption of the
  final message clears the signal under the queue lock; other views'
  notifications are unrelated. On close the duplicate stays signaled until
  the caller stops waiting and closes it. Caller must not signal/reset it.

The host waits on this duplicate plus its own worker/Win32 message queue,
for example with `MsgWaitForMultipleObjectsEx`, drains a bounded number
of poll operations on its owner thread, and stops on CLOSED. This does not
provide generic worker scheduling, callbacks, SMTC, window takeover,
fullscreen, or custom native components. Those remain app-side work or
separately reviewed extensions. In particular, no app-generated handles may
be passed back to the engine as view identity.

## Validation

Compile the C header regression with MSVC x64 C11 and C++17 using
`/W4 /WX /Zs`. The Rust tests in `desktop_host::tests` exercise the
table layout, missing/foreign-thread view refusal, exact hidden host
HWND, distinct view isolation, wait-only access, initial queued signal,
NEED_BUFFER, final-drain reset, worker enqueue, native destruction and
empty explicit close signal. They require the real Windows target and
`desktop-d3d11` feature. Run these alongside v1 ABI, v2 options and
D3D owner-lease regressions in the future reviewed release candidate.

No consumer default switch or actual r2 package is implied by this
source-only extension.
