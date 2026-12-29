# Windows desktop embedding: v2 initial options candidate

The separately released Windows r1 engine continues to use the v1 ABI
without a change to its tag, bytes, or source revision. A future engine
may additionally export `nsh_desktop_embed_query_v2(2)`. Its table
has the same size and common operation offsets as v1 on x64, but **only
the v2 create signature accepts options**. Do not cast tables or attempt
v2 options against a v1-only module.

Example options (UTF-8 JSON, owned by the host for the call):

```json
{"appId":"com.example.player","title":"Player","width":1200,"height":800,"appearance":"dark","iconPath":null}
```

The engine validates the exact shape and bounds defined in the C header,
then applies them to existing `AppOptions` before constructing the
`AppView`. The app ID identifies the view's native integration, not a
process-wide notification or taskbar registration. Size is initial size in
points, not a later resize request. Icon path is optional and refers to a
host-verified local file; this API does not inspect an icon's contents.
The bundle remains responsible for later window declarations and
appearance changes. Embedded notification and login-item defaults stay off,
and hidden smoke mode still skips the taskbar as in v1.

Neither v1 nor v2 transfers ownership of pointers, native allocations,
windows, or callbacks. Poll/reply/event/close and D3D target ownership
remain unchanged. HWND access, owner-thread wake, SMTC and application
native components are explicitly outside this first extension.

## Verification

- Compile the C header regression for x64 in C11 and C++17:
  `cl /nologo /W4 /WX /Zs /std:c11 /TC rillframe-dist\test-desktop-embed-v2-header.c`
  and `cl /nologo /W4 /WX /Zs /std:c++17 /TP rillframe-dist\test-desktop-embed-v2-header.c`.
- In the future owned Windows native test lane, run
  `cargo test -p nsh-platform-windows --features desktop-d3d11 options_tests`
  with the pinned target/toolchain. It verifies invalid input, default
  isolation and distinct v1/v2 tables.
- The versioned release recipe must explicitly pin the new source and
  reviewed v2 export/header, retain old v1 and D3D exports,
  run the existing native v1 ABI/D3D regression, and add a real v2
  create/poll/event/close test with a known verified bundle and actual HWND
  title/size/appearance/icon observations. No r2 package or consumer pin
  is authorized by this source-only candidate.

Do not update the Rillframe default host until this future release is tested,
the remaining owner-window/wake integration exists, and application behavior
has been verified.
