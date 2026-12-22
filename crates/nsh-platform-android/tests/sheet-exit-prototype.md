# Inert Android sheet exit: prototype boundary

A controlled Sheet currently retains its Android Dialog while its Rust
SheetMotion is running. When the ModalHost receives deletion, SheetMotion has
already painted the exit; native dismiss alone cannot recover the pre-exit frame.

Local gated implementation:

1. Add a narrowly scoped opt-in in the Sheet host. With it off, other platforms,
   detents and ordinary dialogs keep the current lifecycle.
2. On accepted close, queue a native handoff before any animated state write,
   teardown, or child delete. A decline must retain the existing live dialog.
   Pass explicit modal, panel and scrim identities, not Android child positions.
   Drain the command in the view pass before reactive reconciliation, not
   with normal executor actions: a direct close can queue its region removal
   and the handoff in the same turn.
3. Verify the identities belong to the modal. Snapshot only the panel, not
   the underlying content. Remove the modal from logical input, back and
   accessibility ownership immediately, including keyboard reset and focus
   return. Leave the bitmap and scrim on the original surface, which is now
   non-focusable and non-touchable. Replacing that window with paint on the
   underlying surface left blank frames in the recorded output. Logical
   dismissal emits Native DISMISS once; finishing the paint only frees the
   old physical window.
4. Keep one tail under an activity/host lifecycle owner. Cancel it on reopen,
   replacement, detach, configuration change, teardown, or when the activity
   stops or its window becomes invisible. Do not use focus loss as a proxy:
   the modal and its host exchange focus during ordinary dismissal. Skip new
   paint while stopped or invisible, but still dismiss the live modal.
   The underlying host must itself be attached and visible, not just the
   leased dialog decor. On host detach release the outgoing window immediately.
   Only a plain rectangular solid-color scrim is supported; gradients, masks,
   backdrop effects, rounded corners, borders and other decorations are not
   represented by this paint and therefore take the immediate dismissal fallback.
5. Exercise a plain chapter sheet first. Before widening use, verify close
   button, Back, swipe/scroll handoff, backdrop, physical focus and AX,
   fast reopen, reduced motion, and 165 ms/22 point paint with recording.
   Check timed close from an in-progress opening and after a partial swipe.

The standalone Android instrumentation proves the paint path with a deliberately
prolonged animation. The opt-in Sheet/Mounter protocol is compile-checked and
mount-ordered. On Android API 35, the development host built from the same source
also passes the controlled lifecycle suite: Back veto, swipe and reopen without
a stale Close, and direct close without a request callback.

The opt-in accepts a compact exit specification: lift in logical points, a
bounded millisecond duration and four cubic Bezier coordinates. Do not bake
the consumer's design values into the host. Both the element reference and
the command receiver reject out-of-range or non-finite values before capture.
An absent or invalid specification uses the regular exit. The suite uses
non-default geometry and duration (13 points / 149 ms) so a trace can check
that both accepted close paths carry the configured value.

Run the suite on an isolated emulator with the matching development runtime:

    nsh test crates/nsh-platform-android/tests/compact-sheet-exit.test.tsx --target android --device <emulator-serial>

The native agent waits for the app after input; these tests do not measure the
rendered 165 ms / 22 point tail. Verify timing in a frame capture and run the
actual consumer path before claiming parity. Do not link this prototype into a
consumer via an unpublished dependency pin.
