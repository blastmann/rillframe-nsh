# Windows 0.11.1 direct final-link and restricted staging candidate

Source-only v6 integration candidate, wired into existing evidence-only job but
not executed. No native execution, package, publication or consumer change. The exact actual
v5 receipt remains authoritative for run 52686722349 / artifact 18217121338:
ZIP SHA256 `1a5895310a1a3e45e9a2fb8b11f6802c16c129d17f940a1de8f880331bd03253`,
producer JSON SHA256 `e433c833bd2229964c0b6f95ae9763bc6fb493710160242aaa5423166bf0519f`.
The same-source build and static PE succeeded; exact guard AMD64 object matched
archive member, with FH4 undefined in both and observed actual PE INT/dumpbin.
But `actualLinkerInvocationObserved=false`, `verboseCausalRows=0`,
`loadedRows=0`, `mapTokenHashes=[]`; raw output/map were not retained publicly.
Do not infer whether rustc/cargo dropped text or the old regex missed it.
The held candidate DLL AccessCheck returned 0x1200a9; the candidate directory
returned 0x1200af (write/add bits), so `readOnlyCandidate=false`. No child,
loader-search, postload module, native Rust or foreign ABI invocation occurred.

## Exact existing mechanisms

The three unchanged r4 helper source files are from public commit
`490c58c3fc9d7147eb9223cd81ac7964358b586c`: `windows-desktop-prelink-proxy.rs`
SHA256 `12cb60e13db14ca28e66dd5c104e6b4fc4ca92fdf008d1d29a0da07f0af8ae25`,
`observe-windows-desktop-prelink.py` SHA256
`cf1c3353b80619d0518ae005333df9ac86a6de1c5d4e2266ecf793bb972f1f1b`, and
`project-windows-desktop-link-witness.py` SHA256
`e83459973f6b15a4a3e030d20434c724caeed66c2062aa556d578c24a41310f1`.
Only reusable path/held-executable/response/direct-input/map primitives are used;
no historical r4 release policy or workflow entry is invoked.

Pinned Rust upstream commit `58cf8f9c35b355199727627d07ae34a4e2846d67`,
`compiler/rustc_codegen_ssa/src/back/link.rs` blob `014e3ee8bd3659bf66d1d5b43bf94add8769bcc0`:
logical command written by `--print link-args` at 1272–1276, normal logging
`info!("{cmd:?}")` at 1283, response fall-back and UTF-16 BOM at 2107–2155,
actual linker stdout/stderr logging at 1061–1067, and MSVC informational output
segregated into `LINKER_INFO` at 1092–1114/1213–1215, report at 1460–1461.
Pinned Cargo submodule `5f94df4789f005f9a352888e8355ffc645b7ed0e`,
`src/compiler/mod.rs` blob `d7fa56e1c46fdf319a8f9f9c703fc63647a80aec`,
2070–2077 forwards non-JSON stderr. Consequently blanket successful-output
suppression is not established from the current 169150-byte log hash alone.
The direct root-only forwarding shim avoids both logging and regex ambiguity.

## V6 integration boundary (source only, not executed)

1. Preserve exact historical v5 run and verifier, use a new versioned observation
   schema only for new actual evidence. Source allowlist must bind all new helper
   files, parent/tree and unchanged production manifest/lock/source. No new PR.
2. After existing exact cl/link/dumpbin preflight, prepare shim with the same
   reviewed real link.exe identity and explicit absolute pinned Rust compiler image
   (not PATH/rustup proxy); hold both real binaries and shim source during preflight
   and shim compilation, verify Rust 1.99.1 exact commit/host and preflight hash.
   Keep dependency linker real; use the mandatory `held_compiled_proxy` context
   from before the final root Cargo child starts through `finish`, including
   canonical no-delete ancestors and the compiled proxy executable pinned
   FILE_SHARE_READ-only. Its exact digest and owned work anchor must match.
   The context must exit (and recheck) before acceptance/public receipt. The
   fresh hosted work scratch is exclusively owned for this run, no untrusted
   same-host writer; do not reuse an existing stage or work identity.
   add only final `cargo rustc ... -- -C linker=<shim> -C link-arg=/MAP:<map>
   -C link-arg=/VERBOSE:LIB` to existing root DLL build. Proxy requires exactly
   one /OUT matching root DLL (release/deps or release), exactly one /MAP matching
   owned output, exactly one /VERBOSE:LIB, absolute canonical inputs, no nested
   or unparsed response, one durable intent and one real successful linker call.
   It pins response bytes and every observed direct archive name (including distinct
   hardlink names) with real FILE_SHARE_READ-only regular file handles through
   the actual linker call and post-read; response/root/target/tool ancestors
   held with no FILE_SHARE_DELETE. Direct external operands and search/defaultlib
   resolutions still remain explicit unverified. It binds tool identity and final outputs;
   bounded actual linker stdout/stderr goes only to ephemeral owned scratch, not
   stdout or public artifacts. Verify Cargo's final DLL bytes equal direct output.
   Feed the exact direct log (not Cargo output) to existing FH4/loaded material
   observer; project map address rows/archive name hashes and actual adjacent
   Found/Referenced/Loaded FH4 candidates. Zero, unknown, alias, bare search,
   LTO-erased identity or source/rights uncertainty remains explicit unresolved.
3. Bind the exact owned work anchor (canonical path + private native volume/file
   identity) collected during prepare. Keep it and canonical ancestors held
   without FILE_SHARE_DELETE throughout exclusive directory/file creation. Copy
   from held no-write/no-delete source DLL handle, not a second named read. Hold
   the new stage directory and file with WRITE_DAC and no-share-delete (regular
   file also no write share). Apply protected DACL only to those held stage
   handles through SetSecurityInfo, never name-based PowerShell/Set-Acl.
   System/runner full rights; Builtin Users 0x1200a9 RX; OWNER RIGHTS read-control
   suppresses implicit owner WRITE_DAC. Verify the exact protected DACL bytes
   through same handles and recheck source/stage identities and bytes on exit.
   No cache/system/parent DACL changes. An existing/foreign stage or work anchor
   mismatch fails before mutation.
   Actual same-token AccessCheck observes stage file, dir and every canonical
   parent via the scoped helper callback while source/stage parent handles
   remain held. if any ancestor writable/unavailable, explicitly hold. The source
   helper provides parent rows inside existing held scope; do not
   splice independent tokens or infer actual results from the DACL script.
4. Same held linked DLL bytes can be used by later separately reviewed package
   assembly in the same hosted job (avoiding redundant compile), only if actual
   signature/ACL/child-search/postload/ABI/native, source/license/relink and
   distribution gates independently authorize that exact asset. No raw DLL/map,
   output paths, raw argv, response text, user data or private material in public
   receipts. No package/native/release/default authority is added by these helpers.

Standalone tests: source/parser/mock only, no actual `rustc`, linker, Win32
ACL/handle API, Cargo, hosted action or DLL execution. Mock handle tests enforce
no-write/delete share intent and assert replace/restore denial while all exact
input/ancestor/source/stage handles are live; actual Windows behavior remains
pending the independently reviewed hosted run. Synthetic map/verbose fixtures model
public MSVC output shapes and are not claimed to be retained actual run bytes.

The original v5 receipt and all four member hashes remain durable in
`producer-evidence-history/52686722349`. V6 has its own exact source parent/
path/digest pins, direct root-link and staged-candidate fields, and parent
AccessCheck mode. The old historical reader is retained; replay v5 against
the exact original reviewed v5 source tree, not a sibling/current checkout.

Pinned Cargo `src/compiler/build_runner/compilation_files.rs` blob
`139a34b29ed37ac1702bcb056d1b0fd41cbda680`, lines 1002–1010, suppresses
extra-filename metadata for local cdylib targets in the standard layout;
`src/compiler/mod.rs` 1454–1467 adds suffix only when metadata is enabled and
uses the unit output directory. The owned root DLL path check is deliberately
closed to standard release/deps or release output; foreign/override layout
settings fail before link, rather than accepting arbitrary output paths.
