# Source listing mapping NONPASS — narrow follow-up (not admitted)

Frozen official run 53168024169, job 164643450366, attempt 1, recipe
48732203d8abcae4b3d4bd0ed725ad5781e2b0ec / tree
3171ae40219c858d9afc3d56c5999e9d80448d9e. Producer step 28 failed; the
separate source-first compile receipt and listing both exist (archive
18415057555, 17,384 bytes, SHA256 392c40b7243ea3115d246fb1248c79fddab4b7b6049d60592ce22c355727267b).
The actual locked source compiled; the filtered 28-test-name listing succeeded
with natural root=0/job=1/active=0, 2,177 stdout bytes (SHA256
2754d9fe293b279cf4a6ceca562c2a67d0eba61cfc9ec0398efab62c6f1731c6), no stderr.
No test bodies were executed. The mapping observation sampled 503 times; best
sample recognized 48 pinned files, 36/37 required roles, missing only
`comctl32.dll`; 12 unknown path digests were observed. Suspended primary token
was elevated and admin-enabled. The mapping receipt remains NONPASS.

## Why the next route must be split from this one

`windows-0111-owned-source-runtime.py` launches the suspended listing root
using the producer's `_winapi.CreateProcess`; it is not the ordinary account
created and checked by `windows-0111-standard-user-cpwl.py`. The latter's
`child_token` and `windows-0111-standard-user-contract.py::validate_token`
check an actual suspended primary token's expected SID, medium integrity,
Users-only membership, no administrator group including deny-only, no elevation,
no restricting SIDs, and exact privileges. Its original fresh-logon comparison
expects a new logon SID. For a subsequently launched root **inside that verified
ordinary supervisor**, require same account, inherited logon SID/session, exact
same validated token projection, and distinct held process IDs/creation times.
The preflight layout alone cannot qualify the producer's later root.

Next actionable code: reuse the existing verified CPWL account/owner/profile
and owned-staging mechanism, add a separate listing-only claim at that owner
boundary, and execute the exact 28-name command inside that already verified
ordinary supervisor. Re-check its actual suspended child token and the exact
held image, finite Job and pipe lifecycle. Never pass credentials or elevate a
child, never reuse an earlier layout as a root token claim. No test bodies,
foreign/native/product/CLI/release modes. This new owner admission is a required
subsequent independent review; the pure projection added here grants nothing.

## COMCTL32 contract clarification, not a bypass

Microsoft's [Activation Contexts](https://learn.microsoft.com/windows/win32/sbscs/activation-contexts)
and [Visual Styles](https://learn.microsoft.com/windows/win32/controls/cookbook-overview)
document manifest-based version redirection for COMCTL32. A local synthetic
explicit Common-Controls v6 manifest, queried using CreateActCtxW and
QueryActCtxW without loading the candidate or any COMCTL DLL, returned a
specific WinSxS Common-Controls assembly directory. The actual local file there
was 2,698,608 bytes SHA256 03917eab5be3f98d53a916f91d820ffe2e226d9d3d9af6a448fee60cc9dbae5c;
System32 COMCTL32 was 742,904 bytes SHA256 67e04b3a6650430ba7b57ce01180d7a8f2e06fb04570f4c26b511e6cb05b1761.
Local synthetic query receipt SHA256 4c809b8e827c3b4ab9740a51325b0e4f03fd2b3b0e1d21053de3bdaee8097afa.
These are **local synthetic facts only**, not hosted executable evidence or
permission to load, sign, trust or redistribute either DLL.

A System32-only requirement can be wrong if the exact held executable has
an applicable activation-context dependency. The current receipt has only
unknown path digests and raw import descriptors; it does not establish which
activation context or backing file was used by the hosted EXE. Therefore no
current unknown digests are added to the allowlist; the twelve remain unknown.
A future independently reviewed discovery must bind the actual held EXE's
RT_MANIFEST resource bytes (and any external manifest or policy; fail closed
on a mismatch), activation context assembly roster, and actual loaded module
mapping plus resolved IAT backings to the same held physical file. Only the
specific amd64 Microsoft.Windows.Common-Controls assembly with token
6595b64144ccf1df may be considered as a candidate role. Reject any path alias,
uncanonical ancestor, unbound manifest/policy, alternate file or identity,
unknown mapping or unresolved IAT. Collect current finite size/hash and
Microsoft signer-chain evidence using existing trusted-file mechanisms before
any independent trust decision. No old or local file pins authorize the next
hosted image. No broad directory/basename allowlist and no substitution by
system32 merely because the import name matches. Archive evidence remains
NONPASS and cannot grant ordinary-token, runtime or test authorization.

The new pure helpers bind the historical receipt and model strict pending
source-only projections for ordinary supervisor/child equality and exact
COMCTL32 candidate role. They do not create/launch the account, parse actual
EXE resource bytes, observe a hosted activation context, certify signatures or
claim module inventory completeness. The owner and actual activation-context
capture are the next implementation work; no workflow activation is included.

## Actual same-run ordinary layout preflight distinction

Artifact 18413646212 (22,172 bytes SHA256 5581035eaedaeb871548c49da74c6f66e8f8da915834f0144af0bbc7a9d44085), native-layout.json 59,309 bytes SHA256 246fa3c431153ab11563f0c08b587dc3177e3f2ff8260b0d9773fedc07f6a94f, has actual layout token and actual suspended child token rows accepted by exact contract and CPWL child_token. Its child proof token is identical to the actual suspended child row. The ordinary token is medium integrity, non-elevated, administrators absent (including deny-only), Users enabled and exact privilege policy. Job root0/total2/active0 drained naturally with no forced termination; 13 cleanup flags are true. This is current hosted **layout preflight**, with receipt externalCallerVerified=false and candidateLoaded/nativeLoadAuthorized/cargoInvoked=false; official workflow step12 succeeded. It does not cover the later elevated producer listing, and the temporary account/stage were already cleaned. Reuse the reviewed mechanism for a new current listing owner, not the deleted account or its historical token.
