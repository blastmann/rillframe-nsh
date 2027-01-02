# Independent standard-user native lane — design and pure receipt contract

Status: source-only proposal. No account, Win32 API, process, build, candidate
mapping, workflow change, dispatch or release. Both admission constants are
unconditionally blocked. The original restricted path remains unchanged.

## Why separate

GitHub-hosted Windows VMs run as administrators with UAC disabled
([runner privileges](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)).
Plain existing CreateProcess therefore cannot be called normal non-admin
acceptance. Restricted run 52721133852, job 163166940429, artifact 18228860828,
receipt c1ca846f57d407190a0c025caa546e4064b6656ca15a326d5c775ba4134c6e5c
remains NOT_PASS: all 114 file rows and owned desktop passed, all 12 station
OpenWindowStationW masks denied 5, despite same-token full and maximum
AccessCheck success. No cause of previous child startup failure established.
A tiny /MT probe does not resolve this mismatch and is outside this lane.

## Exact first implementation boundary

A separate default-false input on current existing registered workflow,
observe_0111_standard_user_preflight; all restricted, host-pin and full
native options false. The new guard is evaluated before existing setup,
Cargo, build or candidate output. A new mutually exclusive future
observe_0111_standard_native input is not part of this proof. Current
source contract is not wired into the workflow; wiring before the actual
backend would be a misleading execution path.

1. Exact own public repository, non-main milestone branch, hosted Windows
   first manual attempt, exact independently reviewed recipe head/tree,
   immutable policy, and ordinary parent process. No local machine or
   self-hosted runner. No inherited secrets, private source, network
   requests by fixture, new SDK or packages. GitHub workflow checkout
   persist-credentials:false and contents:read.
2. Generate one nonce and one name with a fixed short prefix and random
   suffix, reject any existing user/name/SID/profile/stage. Use documented
   NetUserAdd level1 as USER_PRIV_USER, never administrator/group addition
   except exact local Builtin Users if required; independently enumerate
   actual membership, require direct Users only, no reuse. Generate
   password in parent memory, never on argv/environment/disk/log/receipt;
   use mutable native buffer and zero after LogonUserW. Pin exact new SID
   and account identity. No changes to existing accounts.
3. LogonUserW interactive, local domain, default provider. Verify actual
   normal primary token and real fresh logon SID, session, integrity
   mandatory medium 0x2000, elevation type Default, no elevation,
   administrators group entirely absent (including deny-only), no
   restricting SIDs, Users enabled. Compare exact reviewed finite
   privilege inventory. Abort on unknown service/session/profile policy.
   Use real account token with documented user logon, not a filtered
   administrator or custom restricted token. Verify same immutable
   identity and effective privileges from suspended actual child handle.
4. Dedicated hosted owner creates only newly named noninteractive station
   and desktop with finite protected DACL for exact test account/logon
   SID and parent owner; use documented logon SID on **new owned objects**
   only. No default/inherited station or desktop ACL edits. The only
   process station change is in this dedicated owner, capture original
   handles/identity/descriptor and restore them in every branch. Explicit
   lpDesktop names. Verify child actual station/desktop from held
   identities or trusted child same exact source; no name-only proof.
   If no legitimate proof, stop. Restore before close; never close
   borrowed handles.
5. Use exact fresh owned profile and stage, no source/private mount;
   LoadUserProfileW only if its profile is newly created and bound to
   exact SID and physical path. Use explicit minimal isolated environment
   with pinned system/interpreter paths and profile/temp. Use
   CreateProcessAsUserW with exact primary token, absolute pinned
   harmless executable/script, STARTUPINFOEX inherited pipe list, signed
   held image and source hashes, one suspended root. No privilege
   escalation in child. Assign actual root to anonymous KILL_ON_JOB_CLOSE
   Job before ResumeThread. Require actual same token/user/logon/session
   in suspended root. Reuse existing bounded owned-capture sequencing
   (not plain parent CreateProcess). Fixed harmless result only; no
   candidate DLL or Cargo. Single root, actual natural exit0 + Job1/0 +
   EOF, maximum 30s and 4KiB per stream; mismatch/overflow/timeout =
   NONPASS and terminate only exact owned Job. Child output must contain
   a fixed marker without paths/user names/SID/credentials. Child raw
   identity observation privately compared and sanitized.
6. After verified natural drain close process/pipe/job/token UI handles,
   unload only owned profile, DeleteProfileW only exact newly created
   SID and physical identity; no generic recursive deletion. Delete
   only exact newly created account after immediate SID recheck, verify
   absent. Owned stage only can be removed by exact retained generation
   inventory; verify no unowned path/reparse, no existing resources.
   All partial failures preserve evidence; if cleanup cannot be proven,
   refuse subsequent stages and ephemeral VM ends. No arbitrary cleanup
   of unrelated profiles/accounts/directories. No successful terminal
   receipt before original restoration and cleanup. External actual
   caller exit0 and independent verification required for completion.

Microsoft primary API references:
- https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netuseradd
- https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonuserw
- https://learn.microsoft.com/en-us/windows/win32/secauthz/processes-in-the-client-security-context
- https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw
- https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-loaduserprofilew
- https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-deleteprofilew

## Later same-run standard native proof (separate admission)

After independently verified actual harmless proof, review exactly one
same-run execution with preflight repeated on its fresh VM before the long
build. Original restricted owner and baseline admission never changed;
standard-host receipts separately label restrictedBaseline NOT_PASS and
standardHostedNative NOT_RUN/PENDING/NONPASS. Reuse existing exact locked
producer inputs/graph, one same-run CLI + DLL, direct root link and PE 43,
FH4 runtime held trust/canonical System32 path, immutable module census
and no app-local basename override. Keep all candidate raw retention,
rights, package, release/default/promotion false. Existing check-windows-
0111-source.py has exact 27 named source tests and one separate WARP/D3D
fixture. Reuse source listing, result parser, D3D capability actual
measurement, and actual separate D3D fixture with driver kind unknown.
Reuse three foreign fixtures using verified module injection only;
extract their pure case/marker logic from previous restricted file without
loosening its gate. Each case fresh owned standard token/Job/stage, exact
held candidate DLL/CLI/same-version bundles/loader policy, no unsupported
module or automatic fallback. No actual hardware/performance/private
Rillframe/device/Store proof. No raw DLL/package/upload. No new public PR.

The pure contract deliberately validates only a prospective pending
sanitized shape and rejects any claimed authority, forged admin/filter
token, incorrect child identity, old-history relabel, unsafe closure, or
wrong scope. It does not independently attest any OS API result. Actual
backend, exact image/privilege inventories, owner policy, workflow/DAG and
independent external witness are still required before activation.

## Account/profile/UI backend source tranche

The separately hard-blocked account module now contains prospective NetUserAdd /
NetUserGetInfo23 / NetUserGetLocalGroups / LogonUserW and exact-SID cleanup,
actual GetTokenInformation token queries, and a mutable native password buffer
zeroed before the account token can leave its creation scope. No account
membership or privilege is added; unexpected membership or actual privilege
set stops. No secret value is added to the receipt or exception. The profile/UI
module contains the prospective LoadUserProfileW (no privilege enable),
exact expected new path/canonical identity, UnloadUserProfile/DeleteProfileW
and dedicated parent-owned nonce station/desktop with exact two-ACE DACL
(parent SID + new actual logon SID), finite noninteractive masks, restoration
of original handles/descriptor and close-only-owned logic.

Both actual API constructors remain guarded by the unconditional contract
refusal. Dependent drain methods are intentionally hard-blocked as well;
a caller Boolean/callback is not cleanup authority. The next implementation
must connect the private actual owned Job ledger, held source/executable
and exact profile and UI lifetimes. Current code cannot start or complete
the harmless child and cannot be activated. Explicitly no workflow wiring,
candidate load, source27, WARP, foreign fixture, build or dispatch yet.

## Prospective final harmless owner, still hard-blocked

The new child is a read-only Python process with exact private bounded claim,
actual own token and profile/desktop observation, and one canonical sanitized
marker. The actual suspended process token is also queried from the parent
retained process handle before resume, separately from that marker. The
launcher uses CreateProcessAsUserW, explicit inherited private pipe list,
absolute held Python + exact five child-source files, anonymous one-member
KILL_ON_JOB_CLOSE Job, exact birth/image/token/Job recheck before single
resume, 30s/4KiB capture, root0/Job1/0/natural EOF and exact after-drain
held inputs. No process if the immutable admission gate is blocked.
Potential failure leaves pending/nonpass; never infer a successful result
from the child's marker.

The dedicated owner integrates exact profile registry key/HKU checks,
physical profile no-delete handle through active Job, new nonce-owned stage
with explicit two-ACE ACL, and exact held-handle deletion of the two fresh
empty stage directories only. Profile and owned UI teardown depend on the
private actual Job ledger, not external booleans; account deletion also
requires successful return of all scoped cleanup. If any owned lifecycle
cleanup is unverified, leave that scope NONPASS, do not guess or clean
an unverified account/profile/directory, and the disposable VM ends.
No actual account/token/desktop/Job APIs have been invoked.

Independent review must precede immutable policy construction, exact runner
tool/privilege/source/physical stage pins and current workflow/DAG changes.
This source does not implement a dispatch entry or a release/native path.
Both preflight and native gates remain unconditionally false. Actual runner
profile/account creation and child behavior are **NOT_RUN**.

## Immutable preflight caller/policy source

Current exact historical restricted schema7 receipt is now retained byte-for-
byte under producer-evidence-history/52721133852. A separate standard-user
policy proposal pins its NONPASS, existing exact 78 observed Python/System32
module size/SHA/signature projections, known signed Python executable,
source pins and a finite candidate ordinary-user privilege policy (no
privilege enable). The actual current host toolcache interpreter must match
the exact known Python byte identity and 3.12 family. Current stdlib/module
material is observed, not invented or release provenance: isolated -I -S -B,
exact allowed Python path roots, absent optional path redirectors, finite
actual parent imported source/pyc and seven startup resources, held files and
ancestors, actual standard-account effective read-only access plus actual
same-token opens/read/native identity and restoration. Current signed
runtime/module observations are checked against exact historical pins.
The child independently records its actual stdlib and mapped module subset
with exact current backing identities, validates against the held parent
runtime manifest, and its sanitized receipt retains subset hashes/indexes
and manifest. New source or mapped identities fail closed. Harmless-only
app-local Python runtime behavior is not a candidate DLL search exception.

The existing workflow now has a distinct default-false standard-user
preflight option, exclusive with legacy host/restricted/native modes.
When requested, the immutable source-policy gate precedes all setup,
Cargo or native work; ordinary preflight skips the Rust setup and compiler
steps altogether. Only a bounded sanitized JSON receipt is eligible for
upload. The admission SHA remains None and no actual caller is allowed to
run; future independently reviewed activation must pin only this harmless
policy, not native or release. Previous actual restricted receipts and
all product/producer sources/locks/defaults remain unchanged.

## Actual first standard-user preflight: immutable NONPASS

Run 52727797385 / job 163189395112 / attempt1, exact f1ad51c4 source,
all 217 source tests passed. Rust setup/compiler, prior restricted, native
and candidate paths skipped. Artifact 18229759072 ZIP SHA
a5a26505db2b90d65ede3b8c9b448a5beaa8a5a27489649949ed6efc408b374a
and inner raw734 bytes SHA
d85cc5261cce9e3dcb95a21d5c09e2774641e611b8357dcd6e1521a1ed709e37
preserved. Boundary account-membership before LogonUser/child.
Account cleanup was not verified by that receipt. Neither a default empty
membership, wrong locale, extra group nor actual query failure is inferred.

NetUserGetLocalGroups level0 supports LG_INCLUDE_INDIRECT and returns
status/read/total and a NetApiBufferFree-owned buffer. USER_PRIV_USER in
NetUserAdd is required, but does not itself prove the sole local Users
membership. Microsoft primary docs:
https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netusergetlocalgroups
https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netuseradd
https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/ns-lmaccess-user_info_1
https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-lookupaccountnamew

The narrow successor only queries the same fresh locally owned test account:
direct and LG_INCLUDE_INDIRECT statuses/counts, bounded NetApiBufferSize
and buffer inspection, finite actual local qualified SID classification
and actual localized reverse Users SID alias lookup. No raw group names,
account/user SIDs, credential, paths or arbitrary external domains emitted.
No group membership is added or changed; ordinary token/admission remains
sole exact Builtin Users only, no fallback if empty or unknown. A new
membership NONPASS receipt can additionally record exact account deletion
only if the pre-logon owned SID was rechecked, NetUserDel succeeded, and
verified absent; old receipt is never relabeled.

## Actual empty membership and explicit fresh-account Users policy

Run 52729481921 / job 163195096766 / attempt1 exact 1d1d7434:
actual 223 source tests passed. Both local direct and LG_INCLUDE_INDIRECT
queries returned status0, zero entries, null buffers. Actual well-known
Users localized reverse lookup was complete SidTypeAlias4. Old policy
correctly refused before LogonUser/child. The already-created exact account
was deleted by exact SID recheck/NetUserDel/absence (actual verified).
Artifact 18230329946 ZIP826B SHA
3943e83d47d2fed475b54754237c9296e49077784eaf658843d86410254d2894,
inner raw1230B SHA
3cc0982d79073d1dd3fbb5360b81db9d420fd1afa6b90f82c00db6f117e55897
retained unchanged. This does not relabel either historical NONPASS.

New separately reviewed disposable-host provisioning policy only permits
an exact freshly created and privately retained nonce account SID to be
added to the existing well-known Builtin Users S-1-5-32-545 (not an
Administrators group, existing account, privilege/elevation or host ACL).
It first requires the observed initial direct+indirect success/empty and
exact current local alias reverse and forward SID proof; actual NetLocal-
GroupAddMembers level0 receives one member SID only. Record numeric status,
then require both direct and indirect queries prove sole exact Users and
later ordinary medium nonadmin primary token. No automatic retry, no
fallback if status nonzero or membership unknown. On scope closure only
the same account SID we added is removed from the same exact well-known
Users group (NetLocalGroupDelMembers level0); requery both empty, then
exact SID account deletion/absence. If removal is uncertain, still only
the exact owned account may be deleted, and the result remains NONPASS.
Other memberships/accounts are never enumerated or changed. Success
requires actual add0/post sole Users/remove0/post-removal empty + exact
account absence. Failure receipts retain actual numeric status/diagnostic
and distinguish account deletion from membership restoration. No private
identifiers/paths/credentials. No actual API or account operation yet.

Primary group mutation APIs:
https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netlocalgroupaddmembers
https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/ns-lmaccess-localgroup_members_info_0
https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netlocalgroupdelmembers

No change to full-native admission, restricted baseline, release, Cargo or
default behavior; actual harmless hosted validation again requires exact
independent source review and root authorization.

## Actual owned Users provisioning success, token NONPASS retained

Run 52730726113/job 163199311591/attempt1 exact de7fb90c:
all 230 source tests passed; actual fresh account initial direct/indirect
empty, actual NetLocalGroupAddMembers status0, both post queries exactly
one BUILTIN_USERS SidTypeAlias4 and reverse alias match. LogonUser succeeded
(boundary thereafter token); no primary token acceptance or child was
observed. Actual exact owned membership removal status0, both post-removal
queries empty, exact account deletion and absence verified. Overall
NONPASS token boundary remains immutable, not an inferred privilege or
session failure. Artifact18231164922 ZIP1006B SHA
eb054c76e8cc907c8fbb126288bdde95d50b374846b75266c368f068e5c47200,
inner2377B SHA4a22d28ca4b8b6d76940a9796acf55159188d86e5f8b48d3a6f9ac6895e187e4.
All legacy/compile/native/release steps skipped.

The narrow successor collects finite actual harmless token observations
before evaluating the same exact original predicate: account SID match
boolean (never raw SID), medium integrity RID, actual primary token type,
raw elevation type/value, group count plus exact admin/Users numeric
attribute bits and logon SID count, actual restricting count and
IsTokenRestricted, expected vs actual session, numeric privilege attribute
bits and bounded standard system privilege names from known LUID bindings
or actual LookupPrivilegeNameW. Unknown names remain null with lookup
error; no raw LUID, user name, password, other group IDs, paths, or
credentials. Query/shape failure carries finite stage and nullable
immediate Win32 error, without a guessed predicate. Complete predicate
failure carries the exact derived rejected predicate list. The exact
historical five-name privilege set, normal medium/noadmin/elevation,
Users/logon SID/session predicates are unchanged; no privilege is enabled
or disabled, no normal-token fallback, no policy relaxation by guessed
privilege. Child uses the same strict actual reader, no new native load.
Only actual future independently reviewed hosted harmless preflight can
establish the real token facts.

### Exact observed lower-privilege token profile (run 52731874708)

The historical attempt remains NONPASS: only its earlier exact five-privilege predicate failed. The actual primary medium-integrity, non-elevated normal Users-only token recorded just SeChangeNotifyPrivilege attributes 3 and SeIncreaseWorkingSetPrivilege attributes 0; no other privileges, Administrator SID, or restriction. Exact disposable account add/remove/deletion was verified. Prospective harmless admission requires precisely these two names and exact attributes, with every additional, absent, duplicate or changed flag rejected, and independently verifies the actual parent/suspended child token digest. No token adjustment, enable/disable, fallback or broader permissions. All other identity, group, session, integrity, profile, desktop, Job and cleanup requirements remain. This source-only profile is not a successful child/native/producer result; a changed runner fails closed.

### Bounded current host material failure diagnostic (run 52732697299)

Actual prior attempt reached host material and remained NONPASS; exact account cleanup passed. No precise material/substage or actual child proof was recorded. The prospective diagnostic reports only a finite stage, bounded role/index, applicable public expected/observed identity digest or size, actual access status/mapped mask, and explicit startup error when available, without paths, credentials, SIDs or arbitrary exception strings. The exact prior receipt stays immutable. Every material, privilege, access, restoration and close refusal remains fail-closed. No permission or token change, fallback, candidate load or compiler.

### Owned hosted stage after actual toolcache access NONPASS (run 52733792358)

The actual first Python module (row 0, _bz2.pyd) had matched its held SHA/size and AccessCheck API/status true, but mapped access 0x1301bf exceeded read/execute. The old run stays NONPASS. The prospective route never changes the original toolcache or checkout ACL: it copies only exact 11 Python module pins, actual bounded imported stdlib/startup closure and complete pinned runtime source closure from held originals into a fresh nonce-owned protected tree. The 67 System32 modules remain in place, with the same strict checks. New staged files are CREATE_NEW, exact parent owner + exact fresh user RX, held, byte/hash/size and identity verified, with source/destination signature recheck for Python modules and same-token nonmutating staged opens. New tree64MiB/651 files/256 directories bounded; temp alone is writable. Child executable and source are explicitly staged, with own actual source inventory proof and exact existing token/profile/desktop/Job gates. Owned exact file/directory cleanup follows actual Job drain; no recursive deletion or cleanup of unknown partial files. This is harmless hosted validation only, not full native, release, product trust or permission change.

### Primary failure and independent cleanup refusal evidence (run 52735640681)

The owned-stage attempt ended NONPASS with generic owner failure, exact membership add/post observed, but removal/account absence unverified. No child, stage completion or cleanup claim is inferred. The owned-account dependent-close check can override an earlier exception if resource completion is not known; the prospective diagnostic preserves the first finite lifecycle failure and separate cleanup failure, along with actual known/removed work, runtime directory and file counts, stage indices, Job call flag and ledger state (closed may mean no launch). Any earlier material diagnostic is retained separately. No exception text, credentials, SIDs, paths, IDs or broad new access; exact dependent cleanup gate remains unchanged and unknown state never authorizes cleanup.

### Exact bound native identity record and hold subpredicate (run 52737169656)

Actual first failure was runtime-dir-hold index0 after root creation; known runtime dirs/files0, work2 removed1, no Job call, account cleanup unverified. The raw result remains NONPASS; it did not identify the precise hold subpredicate. Source-only ctypes reproduction confirmed independently loaded FILE_ID classes have identical 52-byte/4-byte ABI but distinct pointer types; passing the stage namespace record to the actual account namespace callback raises ArgumentError before invocation. The prospective correction constructs the already bound pointer pointee only after exact reviewed field/size/alignment/offset verification, without casts, and retains all owner/path/type/link/DACL checks. Exact finite hold facts are reported. Also successful cleanup restores its prior diagnostic phase and repeated propagated primary exceptions are not labeled cleanup failures; historical runtime-release diagnostic is not retrospectively asserted success/failure. No safety/permission/provisioning/production change.

### Exact empty stdlib package marker (run 52738555064)

The bound-identity correction reached stdlib-hold row129 after 140 known copies; all 140 files, 19 runtime directories, 2 work directories and exact disposable membership/account removal were verified. No Job call. The historical row has no file name or native size, so its cause remains unproven. Separately, official CPython 3.12 and v3.12.10 Lib/urllib/__init__.py are exact zero-byte Git blob e69de29bb2d1d6434b8b29ae775ad8c2e48c5391; official Lib/pathlib.py blob02eb5c25981e31b9218de9c21e37de4ad2563ec2 imports urllib.parse. The existing parent imports pathlib; generic nonempty-only file_hash cannot hold that real package marker. The prospective stdlib-only holder recognizes only that exact relative marker, requiring native size0, exact empty SHA, real one-byte EOF0 read on the same held source/destination/child/impersonated handle, canonical identity/DACL and safe exact removal. All other stdlib, native modules, executables and generic file/marker readers remain nonempty. Future stdlib hold failures report public-relative path SHA, observed held native size and finite substage/actual error where available, without exposing paths. No new privileges, ACL change, mode or release.

### Exact profile caller and rollback observation (run 52740095977)

The actual material stage completed and all 175 files, 33 runtime directories and two work directories were removed; first failure profile, no Job call, account-dependent-close and account deletion unverified. No exact profile API cause can be inferred. Microsoft Learn LoadUserProfileW (https://learn.microsoft.com/windows/win32/api/userenv/nf-userenv-loaduserprofilew) requires caller SeBackupPrivilege and SeRestorePrivilege and actual administrator or LocalSystem. CreateProcessAsUserW does not load the user hive. Prospective finite read-only caller token observation records only those two privilege attributes and admin/system booleans; absent documented requirements refuse before load, no enabling/elevation. Actual profile root/path/load/unload/delete API statuses and exact mapping/identity/registry/rollback facts are recorded, no paths/SIDs/credentials. Read-only after-failure absence is not cleanup authorization; existing exact dependent-account gate and unknown profile safety remain. No profile-less substitute or new privilege/ACL changes.

Actual run 52742091125 loaded and unloaded the fresh profile successfully without changing caller privilege flags. Registry ProfileImagePath was REG_EXPAND_SZ with a string but rejected by the prior exact SystemDrive spelling predicate. The raw spelling was not observed. Deletion and account cleanup remained unverified. The successor compares only exact expected absolute literal, SystemDrive or SystemRoot forms constructed from independently queried canonical root and expected fresh profile (ASCII case-insensitive matching only); no ambient expansion, traversal or aliases. Exact SID registry key, returned profile path, physical held identity and cleanup rechecks remain required. No actual child/native proof is implied.

Run 52743118584 advanced through the profile mapping and physical hold, then failed at the UI owner phase. Job was not called; account and profile cleanup are not independently verified in that historical receipt. A source-only ctypes reproduction proves that the separate standard-scope SA class cannot satisfy the existing CreateWindowStationW/CreateDesktopW pointer class, even with identical x64 layout. The raw historical phase cannot prove this exact exception was reached. Successor constructs only the exact bound class after matching both signatures/layout, unchanged noninteractive masks/DACLs and cleanup; bounded separate UI primary/rollback phase and numeric API errors, no raw handles or names. Adjacent Job SIEX/SI/PI definitions originate from one U namespace; handles/scalars use shared ctypes builtins, and child token lookup uses the same R namespace passed to read_token_row. No candidate native execution or privilege/ACL broadening.

Actual run 52744251066 reached the owned UI binding and Job call; the historical raw receipt only identifies job-call, jobCalled=true and closed ledger, not actual process creation, resume, natural drain, or exact failed condition. Account cleanup unverified. The successor records finite Job admission/held input/pipe/attribute/create/assign/identity/token/resume/capture/close phases, immediately observed numeric errors for failed API return, actual owned lifecycle booleans, process counts/exit code/stream sizes and EOF, separate rollback. No raw process IDs, handles, output or paths; exact original Job scope/limits, launch/termination/ownership/cleanup predicates remain. No further proven cross-module pointer mismatch in adjacent Job/child; no speculative behavior change.

Independent review of unpushed diagnostic candidate 444f06f6 identified that a successful CreateProcess return with null process handle could otherwise produce a false no-process drain. Corrected successor distinguishes process and thread handle presence and refuses ledger closure/account cleanup when process creation succeeded but no usable returned process handle can prove drain; null/zero is never waited or killed. No lookup by name or new scope. The actual prior run remains unknown as to process launch.

Independent receipt replay also requires a verified assigned Job drain to have actual integer total=1 and active=0; missing or contradictory counts fail even if a caller reseals the diagnostic. The actual Job gate already required 1/0; this change only closes its diagnostic validation and does not alter unassigned/no-process cleanup.

Actual run 52746097448 proves CreateProcessAsUserW returned FALSE with error 1314, no process/assignment/resume, actual own Job closed with no child. Historical account cleanup remains unverified. Retire this activation pin: no retry, privilege enabling, or implicit alternate. Separate CPWL source-only lane (both gates unavailable) follows Microsoft Learn CreateProcessWithLogonW (https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-createprocesswithlogonw), CreateProcessWithTokenW prerequisites (https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-createprocesswithtokenw) and creation flags (https://learn.microsoft.com/windows/win32/procthread/process-creation-flags). Manual independently held already-loaded profile is documented alternative; flags zero avoid double profile load; CREATE_SUSPENDED|CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW; plain exact STARTUPINFO, explicit owned noninteractive desktop and parent+new account SID DACL, no default ACL edits or inheritance assumption. One-shot native WCHAR array zeroed after single credential invocation and on failure. Require actual new logon SID, same exact fresh account/session/ordinary medium noadmin/privileges, suspended returned process/thread identities, owned Job1 active before resume. Fixed fresh owner-controlled claim/result files use exact protected DACL and physical single-link identity, parent claim readonly to child, result minimal write/no delete, parent held no-delete during child and no-write after natural root0/Job1/0, bounded 4KiB canonical proof. Distinct pending file receipt, no invented stdout or stderr. Full child proof reused; exact old evidence unchanged. No actual CPWL, account, build, trust/release/default authorization until independent source activation review.

Independent source review corrected the unpushed CPWL success postcondition: actual accepted invocation, consumed native WCHAR buffer wiped, and capture removal must all be true. Unused or failed invocation cannot complete even after buffer wiping. CPWL and retired CPAS admission remain unavailable; future activation must explicitly select CPWL for shared helpers, never reactivate CPAS.

Explicit CPWL-only workflow activation candidate: observe_0111_standard_user_cpwl is default-false and exclusive of retired observe_0111_standard_user_preflight and every native/host/baseline mode. Shared helpers require exact CPWL hosted context and byte-projected CPWL policy pin; old CPAS caller/owner/child/launcher remain hard retired. Same exact non-main source/ref/attempt/head/tree, unique output directory and singular sanitized CPWL receipt artifact; compiler, producer, DLL, native/release flags remain false, independent external caller required for pending proof. Source approval and one exact manual dispatch remain separate.

Actual CPWL run 52749966159 stopped at material, no Job/process created and cleanup unverified. Pure source replay proves the new CPWL caller __main__ path is not an installed Python stdlib path and was absent from the old exact two-entry exclusions; the coarse historical receipt cannot prove that specific first subpredicate. Exclude only the four exact pinned entry files as __main__, not other modules or mismatched paths, and preserve actual source-row hold/copy checks. Restore finite original material/owner/profile/UI/membership and cleanup observations, including the existing narrow pre-profile cleanup condition. The historical 78 module pins contain profapi.dll but no userenv.dll; CPWL child profile query requires this explicit helper. Same next observation collects only the already-mapped parent canonical System32 userenv file, held identity/AMD64/hash/signature projection/same-token read-only access, no broad module allow or system modification. Complete candidate observation is review-required and unapproved; with reviewed pin absent, child creation is blocked even after successful material. No Cargo/native/release or CPAS retry.

### Exact CPWL profile helper pin (prospective child only)
Actual hosted observation run 52751914911 / job 163270751270 intentionally stopped at userenv-review (NONPASS), before profile, UI or child Job. The exact retained schema-2 receipt SHA-256 2805aaf8fb59fb02efef729ed899508fb060d33d6b0111ff974398ccc4ba2c19 records complete already-mapped System32 userenv.dll backing, AMD64, 187496 bytes SHA-256 278fc09cfb324f37f9c23bfdf98bfe0e040fe8dee40ec0b2acc3689e479b1d3d; embedded signature projection SHA-256 9c2e47758738a2fcec97ddefd04f7c7dc7c212afb463b20b66553ff9bb5d2f62, actual status zero/coherent, exact read-only normal-token access mask 0x1200a9. Independently reviewed observation only, no release/trust authority. Actual 185 staged files, 39 directories and 2 work roots removed; exact fresh Users membership removed and account deleted/absent. Prior generic material NONPASS and its unknown cleanup remain immutable.
Only the new CPWL harmless-child manifest schema 3 adds the single exact userenv row to the unchanged historical 78. Each actual run requires fresh mapped observation, held exact binary/signature and normal-token access through the material context, exact standard child profile API and mapped backing; userenv must appear in its proof. CPAS remains retired. Any drift, unknown module or missing proof fails closed. No native candidate, release, privilege adjustment, default, or actual child success is claimed by this source change.

### Actual first CPWL launch and subsequent diagnostic-only source
Run 52753397855/job 163275750216 actual CPWL material/userenv pin, profile mapping/physical and owned UI succeeded, process created, assigned and resumed. Root exit 2, job cumulative total 2 and active 0; overall NONPASS, extra identity unobserved, no child proof. Exact receipt SHA-256 bbb935d0af75c2440b724bdd8ccb97e1ccc172db3e151e8c56accfcef3e56bc7 retained. Cleanup refused on the existing exact Job1 condition, account/profile/UI/stage cleanup unverified, disposable CI VM only.
Prospective diagnostic retains the exact Job1 success and cleanup gate; no guessed extra role. The child may report only a finite stage/error through the already claimed fixed held result after valid private claim; parent verifies actual root signaled, active zero, exact file identity/bytes, nonce and canonical bounded diagnostic. An associated private completion port captures only Job-issued member notifications, query-only retained handles and exact canonical known staged root/System32 conhost backing and file hashes, token state digests and exit codes. Unknown, missing, duplicate or unverified members are not admitted. This is evidence only, no privilege/account changes or Cargo/native/release.

### Exact observed console role and finite entry failure, prospective only
Actual run 52755226390/job 163281964612 exact receipt SHA-256 d78d15422217d108219919384a2ed4f6321a63ad9abd2a92a9e9cd632dc34f64 remains NONPASS. Parent complete owned Job observation saw exact two naturally exited members: staged Python SHA-256 4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a / 104952B exit2, canonical System32 conhost SHA-256 baba49309239d69742d8c7508d21ae2141761b4c194049e42b31c27259b5eb6b / 1015808B exit0. Both matched same fresh own user/session/token-state, primary nonadmin unrestricted. Result empty 0; child proof absent and cleanup unknown. No retrospective role inference for earlier run.
Only prospective CPWL uses exact observed root+one exact System32 conhost role, full private Job notifications/held canonical backing/hash/token-state/session/exit and no unknown members, total2 active0. Active limit unchanged. Root0 plus exact child file proof and all guarded cleanup required for success; failed root may permit only actual exact owned dependent cleanup after both independently witnessed naturally exited, all handles/physical file checks retained. Before resume original root-only rollback unchanged. Any drift or missing role/exit/token/backing/notification fails closed. No generic secondary allowance.
Finite reserved root exits 0x60–0x71 are stage diagnostics only from exact independently verified owned root; unknown exit2 remains unknown. Child entry may map a failure to a finite phase before its existing claim-bound file report becomes possible; no additional writable channel or positive claim. Source only, no candidate native/Cargo/release.

### Actual complete failed-root cleanup and staged source closure correction
Run 52758107086/job 163291623046 exact receipt SHA-256 bf1c130cc63d2ef74020050b78e5c81d6218ccdaa7bd756771bf0615f13656ab remains NONPASS. Root exit96 identifies admission, not a positive child proof. Exact owned root/conhost naturally exited2/0; capture removed, ledger closed, no rollback, complete 189 files/42 directories/2 work roots removed, sole Users membership removed and fresh account deleted/absent. No native or release.
A pure isolated staged-source replay of the exact prior 41 paths with the exact child environment failed because the host signature projection module's top-level import of windows-0111-toolchain-observation.py was absent from the staged inventory. Adding only that exact existing 22681-byte helper SHA-256 556164bd1f8a67ab925ed4f0ad30c5c522d607aff9b00f75cd6d554b48530b4e makes the admission projection pass; WinDLL and subprocess creation mocked never called. This demonstrates a source closure omission consistent with actual admission96, not a reconstructed actual exception. The helper is now an exact held read-only source pin only; no compiler, tooling invocation or extra authority. Fresh staged-only negative/positive test preserves independent child verification.

### Harmless CPWL actual externally witnessed success; next one-build native plan (dormant)
Run 52759534341/job 163296465460 at recipe 7c2bd79b/tree55de0f83 passed actual harmless normal-user child and complete owned cleanup. Retained original schema3 pending 52340B SHA-256 c7b3f82619229bc10f10f09148044d330d50085e118ad046e66a48fbbdafe1de; its externalCallerVerified=false is immutable. Separate official run/job/step/artifact projection SHA-256 7ae898e5e6a772fc7530487eb27e737bb8b434fa2cbe635427fe07a04a4fb428 binds exact completed successful workflow step4 and upload5, raw member/hash, and compiler/native steps6–13 skipped; decoded log SHA-256 2b552f32ede5551bd9b65676ac4acacd1af218ccd844866b97a2d3eefbeac281. Actual medium nonadmin token, fresh logon, exact own profile and desktop, 137 stdlib, 79 pinned modules/34 actually mapped, 43 source files, exact held owned result, two independently observed naturally exited root/conhost, all 13 cleanup predicates true. Historical restricted baseline and CPAS failures remain NOT_PASS. Formal native/production acceptance remains NOT_RUN.
The next reviewed integrated build should use a new default-false **standard-user-native** mode, not the restricted mode. In one candidate-only hosted job: (1) reproduce fresh harmless CPWL, separate workflow-owned successful step + exact same-run receipt/hash and strict head/tree/run/attempt before Cargo; (2) reuse same-source locked producer CLI/DLL/fixture build and exact v6 PE43/6 exports/FH4 root link/toolchain/signature/current 431 registry+10 workspace source graph, license/source material acquisition and linked evidence; (3) from same locked build produce exact source test executable (not candidate DLL), 27 named source tests, actual WARP capability then exact ignored source D3D fixture. Report source execution separately; hosted source tests are not ordinary-user application or physical GPU acceptance. (4) Three separate typed CPWL foreign candidate cases using same held freshly built DLL and generic bundle; reverify exact standard primary token, canonical staged candidate and System32 runtime/path/mapped backing, read/execute-only effective access, fresh nonce, exact current DLL/fixture hashes and approved same-name runtime collision denial. Child only specific reviewed fixture and typed output, no arbitrary commands, no extra privilege or public raw paths. Private owned file capture and exact same root/conhost role, natural exit/drain and all cleanup guards; stop at first nonpass. (5) Verify final external actual job, manifest and fixtures, separate source/DLL/WARP scopes. Any unknown module, identity, access, provenance, stale claim or material gap blocks. Retention/public package/release require separately reviewed rights, linked BOM/notice correspondence, relink, package source and version-specific trust; this source does not authorize uploading raw binaries. Plan one build and retain only what separate review explicitly permits rather than repeated evidence-only compile.
windows-0111-standard-user-native-plan.py is a pure pinned historical witness and future common v6 plan contract; no execution backend, no workflow wiring, POLICY_SHA256=None and hardfalse admission. It preserves all existing common blockers and treats restricted stage evidence as evidence only, never as current standard-token access. No actual Cargo, native mapping, release or device/application UI acceptance. Actual product Windows login/catalog/player/settings, real UI/foreground/media, and Store MSIX/signing/install remain separate product validation.

### Candidate-only collision-free Python layout (dormant)

The actual harmless CPWL receipt mapped the app-local vcruntime140.dll (120400B SHA-256 052ad6a20d375957e82aa6a3c441ea548d89be0981516ca7eb306e063d5027f4). The candidate directly imports this basename and the independently held System32 version differs (176488B SHA-256 eb1ee979bf02324712346e5bdbfc59c785388bc50d18cc2688aae4b0734915a0). Reusing the harmless layout would therefore violate the existing direct-import mapped-backing guard. The separate candidate-only source layout removes just that exact app-local pin; System32 VC and FH4 are still independently held, verified and never copied or modified. Microsoft documents loaded-module/DLL search ordering (https://learn.microsoft.com/windows/win32/dlls/dynamic-link-library-search-order) and MSVC runtime binary compatibility (https://learn.microsoft.com/cpp/porting/binary-compat-2015-2017); neither proves actual candidate startup. Fresh pre-Cargo actual CPWL proof must show canonical System32 VC mapped, no concrete direct import under a different root, exact runtime/source inventory and normal token, before any expensive build. Unknown or startup failure stops.

The new dormant child contract binds the exact three reviewed foreign ABI entrypoints to the current same-run recipe/producer/fixture and candidate bytes, own token/nonce/root/profile/UI, exact readonly stage, held module backing and effective same-token access, System32-only search and before/after/final mapped evidence. No candidate load is admitted. The parent typed foreign-case material stage/lease and one-build workflow caller remain separate unfinished wiring; the existing harmless workflow/layout and historical proofs do not provide native authority. Actual candidate-layout startup, candidate DLL, source tests, WARP, foreign ABI, package rights, release and product UI remain NOT_RUN. The separate native gate is hardfalse, no workflow input added and no actual CI/build incurred.

### Dormant same-job parent and workflow integration

The additive parent source stages only exact held producer DLL/generic bundle/canonical plan in a separate bounded owner tree under each fresh account scope; the candidate-only runtime remains independent of ordinary harmless CPWL. A typed actual suspended-child token/root identity and manifest/module/path claim is captured in the fixed guarded files. Schema5 is distinct from harmless schema3 and no-load layout schema4; candidate load is recorded only for successful typed actual proof, unknown on failed foreign child. All exact prior root/conhost roles, natural drain, profile/UI/stage/credential/account cleanup remain mandatory. Each of three cases uses a fresh nonce and distinct held root/account; stop on first failure. No raw DLL/fixture/private paths are uploaded.

The existing workflow now offers a separate default-false, mutually exclusive standard-native input. It remains **hardfalse** via the absent immutable native policy pin; source-only admission tests must never provision or execute. One candidate-only layout step before Rust setup/Cargo reports raw pending and exact workflow outcome/hash; producer independently rechecks current run, recipe, policy and canonical mapped System32 VC proof before scratch or graph. It reuses the single existing producer build and strict common v6 graph/PE/FH4/link/source/material proof (no blockers waived), holds actual DLL/CLI/both fixtures and receipt/graph while compiling the distinct source test executable through the existing owner Job; exact 27 names, WARP capability and ignored source fixture remain separate from loaded-DLL proof. Current stable compiler toolchain is checked before build; source tests use explicitly separate gate and pinned observed build-only tools; old restricted approval never reactivated. Separate workflow step examines exact current source proof and performs three typed foreign cases only after producer/source success. All raw receipts remain pending external caller and require independent actual official workflow step/job; no self-attested final authority. Sanitized exact JSON outputs only, no release/tag/default/security/rights/package/real product UI claims. Later reviewed activation and actual one-time CI are still required.

### Exact prospective admission pin

The separate native runtime proposal canonical SHA-256 ea34b033d6f696b84141442cd260a1c9525fbc4f573aeeeb68c699509346aa67 is now pinned only for the exclusive standard-native workflow input. Default remains false, old CPAS/restricted full native remain retired, existing harmless CPWL is unchanged. The source tests exercise the actual nonexecuting policy gate and an explicitly test-only absent native pin without any Win32 or process spawn. This source activation is not an executed job, product acceptance or release; independent exact source review and one separately authorized actual hosted run are still required.

### Exact active-mode compatibility audit before dispatch

Source audit found three deterministic remaining CPWL-only checks on the new exclusive path: own-child profile mode and two reused helpers (held userenv observation and private Job completion-port observer). The successor requires exact native-layout versus harmless CPWL mode and profile truth table and routes only these shared CPWL-compatible helpers through their explicit independent native or CPWL admission; retired CPAS and no-mode remain denied. No token, file, Job, profile, ACL or privilege predicate changed. Active-hosted pure tests now explicitly set native=false for historical no-mode negatives, so an activated workflow cannot accidentally enter actual API code during a source test. No actual launch/run; previous source seals preserved.

### Tiny MSVC link-format diagnosis, separate validation only

Actual run 52766896137 retained producer v6 receipt 54540B SHA-256 d9a8c3b9de56fc30f50f8bd5cf38478ee1737c2cd9a7be87574446ebc9f2e808 and actual successful native-layout receipt 54045B SHA-256 58a43d53df17b45229aa4d552bf24fc5d9201b3590ca110d227edf12421992ee. Direct link exit0, exact guard object/archive/PE FH4 and dumpbin import were observed, but native plan correctly blocked on zero causal rows, zero loaded rows and old restricted stage-parent nonpass. Actual verbose projection has 243 Searching rows, 0 Loaded/unparsed loaded; map 260676 address rows all lacked recognized archive origin, zero unparsed. Raw link/map text was not retained in public artifacts; no actual alternate grammar or causal rows may be reconstructed.

Microsoft documents `/VERBOSE:LIB` search/symbol/reference information (https://learn.microsoft.com/en-us/cpp/build/reference/verbose-print-progress-messages) and `/MAP` object-origin symbol rows (https://learn.microsoft.com/en-us/cpp/build/reference/map-generate-mapfile), not a guaranteed text spelling/extension grammar. The new separate default-false, initially unadmitted tiny fixture mode compiles only the exact public `cxx_guard.cpp` and tiny inert entry, packages its single COFF member with canonical same-toolset library manager (exact independently held link signer), and links one `/NOENTRY /NODEFAULTLIB /VERBOSE:LIB /MAP` synthetic DLL with explicitly held VC import libraries. It never runs or loads the DLL, invokes no Cargo or product build, and uploads only bounded JSON (raw hashes/counts, known-safe synthetic token and punctuation line shapes plus opaque unknown tokens, existing parser projections; no raw paths/logs/map/binary). Exact archive member bytes and actual FH4 object/archive undefined and PE import observations are required for format observation; existing parser matches are separately reported, never fabricated if zero. The fixture cannot qualify product linked closure, native/release/rights or change historical restricted failure; separately reviewed activation and one tiny hosted run are required.

### Actual tiny fixture tool admission NONPASS and narrowly instrumented successor

Actual manual run 52778198066/job 163360032105 on recipe 36b3236e82586ba670ae513f22ec3e671808de18 passed the exact source guard but failed the tiny step before any observed fixture command/format. Artifact 18250914647 (856B SHA-256 a97ad4ebb6d3c95c8ce1ff04ceef686a28126c17b5e267167ac87a4a056f30b5) contains only the exact 1151B historical NONPASS receipt SHA-256 32ba1d49a5fc87d9fd8c43710a71972bb5a3a4f2541055c5203ac5eadba595c6, with failedStage tools and an empty observations object. All Rust setup, Cargo, source/product/native steps skipped; no format or signer inference. Exact historical receipt is preserved adjacent.

The successor preserves all existing tool, held-identity, signer and native gates; only a bounded finite tool-substage diagnostic, validated existing discovery failure, and exact stable-projection comparison digests/status are added. First body failure is recorded before held-context unwind; cleanup failures cannot manufacture positive status. The prior actual 52766896137 toolchain projection independently equals the existing expected stable policy SHA-256 649d919634f193a247bd7e1653e0929f73b95b0c97d45d5f5e49fd1946e16474; this does not establish the current host or library manager signer. No actual current mismatch or alternate grammar is inferred from the prior broad failure. No tool fallback, permission change, product compilation, DLL execution or release authority.

### Exact lib.exe signer mismatch and observation-only candidate pin

Actual manual run 52780742833/job 163368712805 at 28f7df80f7493e37be73f8eb74962f5e356f8005 passed source guard, failed the tiny step and retained artifact 18251984481 (1435B SHA-256 f225e104e86321ea7c145fbbe4558ccc1f550863076113df5dcf044e7256b02f). The exact 2342B receipt SHA-256 793c6ef3bf3499dcac0dcf4aba305c7f1655e5117b4307b73fb288fe842e27df remains NONPASS, stableToolchainComparison matches true with exact expected digest 649d919634f193a247bd7e1653e0929f73b95b0c97d45d5f5e49fd1946e16474, toolFailure lib.exe-signature-pin VALIDATION_FAILED. The source had already required canonical sibling path, held exact bytes, actual coherent lib signature, exact held link signature and distinct pin predicate. This localizes it to signer-chain equality, not signature invalidity or actual format grammar. No fixture command, Rust, Cargo or native proof was observed.

The prospective source-only policy now requires an independently reviewed exact lib.exe-specific canonical observation digest; current REVIEWED_LIBRARY_MANAGER_PIN is None and the same exclusive hosted fixture selector can only observe, then fail closed before any fixture compilation. The new bounded candidate observation includes same-toolset role, actual held file SHA-256/size, coherent signature projection digest and exact ordered signer DER digest vectors (lib and independently pinned held link), and derived equality. It cannot self-pin, accept matching linker signer alone, accept mere coherent signing or alternate tool/path. No new workflow mode or privilege, no raw path/certificate/secret/binary upload. The old actual receipt remains immutable. A later distinct source review and explicit exact pinned activation would be necessary to run the tiny fixture.

### Prospective exact library manager pin, tiny fixture only

The separate observation-only actual run 52782743722/job 163375571612 at 469a458262654477588c424bad967a284e232d28 passed source guard and retained artifact 18254173129, ZIP 1753B SHA-256 b467c77f8ca1ea7aed81c0c4147165853894415c51a7edf49d016271b3d4c7f2. The exact 3047B receipt SHA-256 19293999dc811770bd33da4a401d4f9f7cf8cd632778bac497651676769c631b is unchanged NONPASS because the library pin was deliberately absent. It observes exact canonical same-toolset held lib.exe 23416B SHA-256 f465886ec9054770085e19cc6240c3a25c44e91e8be229af98d74b6b8c443c54 and independently coherent projected signature SHA-256 b837587e4501918d29c3a5d740fa8502b743f5c2f3d6222fd3cc934f82da2c13. The lib leaf differs from the independently pinned held link leaf; exact intermediate/root match. No fixture command, Cargo, native or grammar proof was observed.

The prospective exact tiny-only policy pins the entire canonical observation row SHA-256 904af5efc998fc1d9f0bcdb028dc4c9d727c2c41df7f24d50f037c6c7dd4154f and immutable historical raw receipt hash. The actual fixture must freshly re-observe and match the entire row and exact reviewed historical receipt/run/source/scope, not mere valid/common signing or a mutable self-selected digest. Old actual NONPASS, stable compiler/linker gate, held inputs through invocation/postflight, exact synthetic no-entry fixture commands, no-load rule and final lineage-before-ready gate stay unchanged. This source pin is prospective until exact independent review and explicit hosted dispatch; not evidence of current-host match, linker grammar/product/rights/native/release acceptance.

### Actual held lib pin pass; tiny guard command NONPASS

Actual run 52784733708/job 163382428636 at f59e53b269de478535daa3be817835d664b75b31 passed the source guard, exact current stable toolchain, exact held library manager whole row and held import-library observations (vcruntime.lib 269956B SHA-256 54707f836c459a6bab635ca0f91f46f25bab88559b40c6d69ed36c7a1563481b; msvcrt.lib 8163522B SHA-256 e61d5927b64d5448675b403b3cb43c33ae737237408cc18a8944da3d27b8acdb). The tiny stage failed at guard with commands empty. Artifact 18254413738 ZIP1810B SHA-256 40e01f6657e054a583b7dbde21bdc9f66c80270e0d2175fbc51c4e2890cf8ea2 contains exact historical 3178B receipt SHA-256 39c611ba6cabdc64be68da142640ab2f72926c1af8af058539d1c36c8a26f959. No actual command exit, output, or linker grammar inferred.

Microsoft documents both colon and direct pathname forms of /Fo (https://learn.microsoft.com/en-us/cpp/build/reference/fo-object-file-name). The fixture now uses direct /Fo plus exact absolute path; this is a documented equivalent, not proven correction of the historical failure. The existing native owned capture is byte-unchanged and its strict nonempty UTF-8 stdout/root-zero/observed-empty-stderr contract remains. A separate fixture-only helper adapts its owned suspension/drain mechanism. Only the exact exclusive tiny hosted mode selects bounded fixture capture: exact absolute held argv, suspended Job before resume, finite root status/EOF/Job/partial stream counts and hashes, bounded MSVC-shaped diagnostic codes without text, nonpass still terminates only owned scope. Full natural nonzero exits are reported not accepted; a silent exit-zero compiler/archive command can proceed only with the exact held ordinary AMD64 COFF/BigObj or exact archive-member proof, no actual grammar claimed from silence. The no-entry AMD64 PE check and nonempty linker/dumpbin output gates precede format projection, and final held-context checks and source attestation still precede ready/success. No raw streams/paths/credentials/binaries uploaded. No Rust/Cargo, real product/native load, rights, release or default authority.

### Actual CL root exit zero, incomplete owned Job drain

Actual run 52787137851/job 163390653394 at 68bd03b46c2a50caa6bc1328656e1c51fd48b1d9 retained artifact 18256641417 ZIP2053B SHA-256 80a654b66119baeb6c348b2bcf3e2e0f9b50e6e617d153220c1143e00b472656 and exact 3654B NONPASS receipt SHA-256 cf67018e26a1fa7073e7f01dd22a1eada3fca72bb79f7f0db0356cfb98de299b. Current stable toolchain and full library pin matched. CL root exit0, stdout19B SHA-256 5fe18f3786751387338be84c892029f2e7aad5c7745a50b01328c8120888a079 (exact public fixture filename plus CRLF), stderr131B SHA-256 12113946f435cc53b30b767b3fb034efc64be3eae0bb7264bca202cd7a600006, both EOF; no recognized diagnostic code, owned Job total3/active1 at old drain deadline, termination required. No actual residual identity, stderr text, accepted object or grammar; not a successful compiler proof and not retrospectively classified as VCTIP or other known image.

The fixture-only capture retains the absolute 45-second deadline, but no longer imposes an artificial five-second post-root deadline. It verifies the exact suspended root process image against held canonical backing and expected digest before resume; samples only its current private Job active PID list at bounded intervals, retains exact queried residual process handles/birth and held image/NT backing hashes, and reports privacy-safe identity digests, fixed role class, size/hash and bounded unavailable counts. Reuse, foreign live identity, inconsistent or capped records, failed active observation or nonzero-active deadline remain fail closed; members that naturally disappeared before observation are explicitly unavailable, never claimed as fully observed lifetime membership or new admitted roles. Success still requires natural Job0+both EOF+root0+stderr0 and exact structural held output, without any allowance for live residuals. Prospective /nologo suppresses ordinary compiler banner without attributing the historic stderr; its bounded classification is informational only, unknown/nonempty stderr stays NONPASS. Original native helper remains byte-identical, no Cargo/product/native load/rights/release/default.

Independent source review additionally required a fresh monotonic absolute-deadline check after held-root binding immediately before resume and again after residual observation immediately before returning natural capture; late observations are NONPASS. Capture root identity digest must also exactly cross-bind the internal root PID and numeric creation time before those raw fields are omitted from evidence. No scope change.

### Exact residual image observation only

Actual run 52790499373/job 163402182891 on ffff751b9c3e01dd3ebafd8757fca1e62890c16e retained artifact 18257677101 ZIP2341B SHA-256 5317e8097d60d90121593df84511b88ec574231964323763391712306b18d50b and immutable exact 4342B NONPASS receipt SHA-256 d9f5754b57d4aef9ed08ea7b072ced7eba86bb498a789e8ff03ce28eff586ee7. CL root exit0, exact filename stdout19B, stderr empty and both EOF, Job total3/active1 at the full deadline. Exact root digest and one canonical held toolset sibling verified through 387 samples, residual size521696B SHA-256 726bdba9ae9c4de7a1085825bed6bdb6daee5d41e117059d634cecd5da0839db, latestUnknown0/invalid false. Termination required; no accepted held object, grammar or inferred basename.

The next source revision is deliberately observation-only after the prior exact current toolchain/link/library manager gate. It binds the exact historical NONPASS and residual row, checks only ten fixed probable executable basenames in the canonical same toolset directory (no glob, path search or child invocation); only one exact previously observed size+SHA match with canonical held identity and independently coherent signature yields a bounded candidate basename/role/file hash/size/held identity digest/signature and DER digests. None control pin and unconditional stop before any fixture source/command, even on matching observation. No auxiliary termination or execution is authorized; no actual compiler or Cargo/native/release. A later distinct reviewed source policy would be necessary for any controlled owned auxiliary behavior, and no historical natural-drain status is altered.

### Prospective controlled auxiliary drain, exact tiny CL only

Actual observation-only run 52792781786/job 163410087593 at 51bf5bf90d4def2113470f27d0affdd5296bde89 retained artifact 18258317559 ZIP1995B SHA-256 026358e91adfb5a095b4da38dda94b731c6cf89fbbe584654eacdbf257f284bf and exact 3715B NONPASS receipt SHA-256 d34572da4ae10243c5c51e8ee672775757e386575b6a77de589e077b931d10d2. The uniquely matched actual canonical same-toolset executable is vctip.exe 521696B SHA-256 726bdba9ae9c4de7a1085825bed6bdb6daee5d41e117059d634cecd5da0839db, coherently signed with exact projected signature SHA-256 6924ceb7bf428a0c0a6eb018c13f5e6010ecbfa72fa59deb9a5d7ebf9c6ac895. This exact stable observation row (excluding volatile held file identity) SHA-256 44ca2186268acc6cc224f3617117015f8c9d60f0294ff24d873d20638edd8fca binds the prospective policy, not an arbitrary name or publisher. No compile, auxiliary launch or termination occurred in the observation run; all old NONPASS remain immutable.

This prospective fixture-only policy freshly verifies the exact stable row/current held identity and rechecks coherent signer before any controlled action. Only guard/entry exact CL root-zero, both EOF, stderr-empty, three-member Job with exactly one live known residual and zero unknowns, after five seconds natural grace within the original absolute 45s, qualifies. Before requesting terminate access, validate and retain the actual exact expected structurally valid COFF object; recheck the same held object, root birth/exit, freshly reopened sole exact process PID/birth/Job/image/backing/file identity and matching stable signature. No name-based kill, no signal to foreign/unknown/multiple members, no lib/link/dumpbin control. Immediately before the signal enforce original deadline, use a distinct bounded five-second exit/Job drain and exact requested exit-code evidence. Successful controlled auxiliary result is explicitly non-natural with actual controlled exit and Job0, EOF/strict stderr/root0 plus the same held object before next command; failure remains NONPASS, finite attempt diagnostics only. Existing natural success and all fixture grammar/FH4 proofs remain mandatory (no grammar by object existence). Generic native/product helper unchanged; no product/native load, privileges, rights, release or default authority.

### Actual controlled CL and natural archive qualified; linker unresolved external

Actual run 52795171711/job 163418308219 at eeb592c2561e163554605274f22db0a0784eda0a retained artifact 18260670364 ZIP3118B SHA-256 fa6df526b0b9499f96418f375f9b650b4cfcc39364018a71d1b62b16b351a141 and exact 9067B NONPASS receipt SHA-256 c2c9ca968cc57b8a42945b112b0f656eb1c4a39c4c4a8b142448d6ff25fe0a4a. Guard and entry each qualified exact controlled VCTIP exit 0xe0000111 and Job3/0, root0, both EOF, empty stderr, controlled=true/natural=false/forced=true; held objects respectively 3485B SHA-256 e84bf1317fe76e298893ab94623dbc3f301156e0c5de5b2164c7237dac9d9fbf and 1000B SHA-256 5b215e9f46308d6b41cf8109418e25d0c7837ea413b0708185320b23f83b4d3c. Archive natural Job3/0 root0, exact held member proof, 4008B SHA-256 bb2757b295ed6c8c1938923e699f7415294a868f2fba59cca4cb487d59dc505d. Link then actual natural Job2/0, root1120, both EOF, stderr empty, stdout2192B SHA-256 6e356e739767a5ea1da040f26c5574a91eddedc9457de2b6fdd01301e1fe6393 with codes LNK2019 and LNK1120. The unresolved external name and raw stream were not retained. No accepted DLL/MAP, successful format or causal proof.

Microsoft documents the UCRT/vcruntime split and /NODEFAULTLIB explicitly supplied libraries (https://learn.microsoft.com/en-us/cpp/c-runtime-library/crt-library-features, https://learn.microsoft.com/en-us/cpp/build/reference/nodefaultlib-ignore-libraries, https://learn.microsoft.com/en-us/cpp/porting/upgrade-your-code-to-the-universal-crt). This synthetic fixture currently supplies only vcruntime.lib and msvcrt.lib; the actual unresolved symbol and exact current hosted SDK UCRT material have not been proved, so no new library is guessed. The prospective source retains only bounded failed-link diagnostics before the strict nonzero-exit rejection: known public runtime/fixture symbols, opaque digest/length of all other tokens and fields, fixed referencing role, LNK1120 summary count, malformed/unparsed/truncated counts, and a separate redacted failed-verbose shape. Failed-link output cannot become successful format/causal evidence or bypass the actual root0 and exact held PE/MAP gates. Commands, controlled scope, held identities and existing native/product paths unchanged.

### Actual single unresolved free; exact prospective SDK UCRT input

Actual run 52797701250/job 163426961581 at 3e862c00ee41fd22bb809747b730f8975e558e51 retained artifact 18259314109 ZIP4051B SHA-256 344469bd80f7f0ed0ed8b916344fbb8aa9ed6ef67d3c3e3aada64f1902aa9ec7 and exact 12875B NONPASS receipt SHA-256 c01886f63b955550b2d2838e32cf8ee6e37dc43b929d77b4d2aeb16f3f457c63. Guard/entry again qualified controlled non-natural, archive natural, link root1120 natural Job2/0/EOF/stderr0. Failed-link diagnostic contains exactly one 4-byte unresolved external field/token SHA-256 ad95d5fa651ba86d8923fe1238d24a4f1988a752acfe426ac72ac7c04471bc17, which matches exact public CRT symbol free; one LNK1120 count1, no unparsed/truncated. The lexical failed-line shape shows msvcrt.lib(~.obj), not exact object attribution or causal proof. No accepted DLL/MAP/grammar. Microsoft documents free as CRT (https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/free) and the split UCRT dynamic import library with /NODEFAULTLIB requiring explicit dependencies (prior references above).

Official prior actual runner job log establishes image windows-2025-vs2026 version20261213.340.1. Its exact included-software manifest (https://github.com/actions/runner-images/blob/win25-vs2026/20261213.340/images/windows/Windows2025-VS2026-Readme.md, commit e0e698c0069024388ecf0f892e63270d337dc4ca, README Git blob f323ae11dc12da17d98245bad897ad977790cc93) lists one installed SDK, 10.0.26100.0, and VS installed SDK component/package. Read-only local exact same SDK x64 ucrt.lib is 285588B SHA-256 7ef4eac926bf597d2f243f16cdfed7e0db22cb3ca34a1d7e088a84c994a03d66; both Microsoft COFF linker indexes uniquely bind free and __imp_free to the same AMD64 short import member offset137658, 56B SHA-256 4e2c510aa4e43c38f3512d6926c048329393e3214b9ce47e02b7554dbd5d4bea, import symbol free/DLL api-ms-win-crt-heap-l1-1-0.dll. Microsoft format documentation: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format. Exact local SDK archive uses NUL alignment on odd members; bounded fixture-only parser permits NUL/LF padding but the whole-archive pin remains exact. These are local reviewed bytes, not an actual prior hosted SDK material claim.

The prospective single tiny input is fixed canonical absolute current SDK path under ProgramFiles(x86)/Windows Kits/10/Lib/10.0.26100.0/ucrt/x64/ucrt.lib, requiring the exact current image version and both read-only HKLM KitsRoot10 views, no scan/PATH/fallback. Before any fixture source/command it holds/rechecks exact current archive hash/size and both complete index/member proofs; mismatch stops, no SDK install or privilege. Only one explicit ucrt.lib added after the existing vcruntime.lib/msvcrt.lib arguments; prior controlled CL scope, root-zero/no-entry PE/MAP/capture/source checks and all historical NONPASS remain unchanged. Existing linked projection remains its original scope (SDK library independently observed here, no retroactive closure). No real product/native load/release/rights.

### Exact tiny LINK controlled auxiliary, prospective only

Actual run 52800826278/job 163437578346 (ba531d2e) remains NONPASS. Held SDK 10.0.26100.0 UCRT matched the exact pinned 285588-byte archive and both free indexes; LINK returned 0, both EOF, empty stderr, with one exact previously reviewed 521696-byte VCTIP backing still active in its own Job at the deadline. No accepted DLL/MAP or positive format proof follows. The sole prospective extension is a distinct TINY_LINK_EXACT_VCTIP_ONLY record for this exact synthetic /NOENTRY command, with held structural AMD64 PE and MAP for the exact fixture entry, both hashes before and immediately before signaling, exact sole member and root checks, actual bounded controlled exit and Job0. It cannot claim natural drain, permit other commands, grant ordinary product/native teardown or waive any later grammar/FH4 proof. All previous actual receipts remain immutable; this is source-only, actual controlled LINK NOT_RUN.

The pre-signal structural export proof additionally requires a real backed IMAGE_EXPORT_DIRECTORY (at least 40 bytes), exact single named nonforwarded rf_fixture_entry export, valid ordinal and function/name table RVAs, exact NUL-terminated public DLL and symbol names, executable backed function bytes, and MAP symbol address equal to PE preferred base plus the exported function RVA. The malformed zeroed export directory, forwarder and mismatched MAP address are rejected.

### Actual MSVC MAP grammar and separate current member proof

Actual run 52803889349/job 163448079878, exact tiny fixture only, succeeded with held PE 3072B and MAP 6306B, source/object/archive/dumpbin FH4 observations, three explicitly controlled non-natural Job drains and four natural drains. The raw review receipt records 11 Searching, 0 Loaded/Found/Referenced; the original parser has zero causal rows and zero resolved members. Public MAP origins omit .lib: fixture_guard:<exact guard object>, vcruntime:VCRUNTIME140_1.dll for both the FH4 function and IAT symbol. No product causal or linked completeness claim.

The separate prospective current standard-native direct-link proof resolves only exact guard and vcruntime leaves from actual expanded direct operands and ordered search directory inventory, rejects missing/ambiguous/alias and nonreviewed paths, holds canonical paths and both exact archive bytes before link through output validation, independently rechecks the same candidate paths postlink. It binds the exact raw guard MAP member to same-run guard compiler/archive bytes, both COFF indexes and exact nonordinal short import member for FH4 to actual pinned VC bytes, and the MAP import address to same-root PE INT/IAT and exact DUMPBIN module/symbol. Parent independently replays raw MAP and PE under held files. Other MAP member origins remain explicitly unresolved, never Loaded. Historical v6 receipts and native blockers remain unchanged until separate reviewed ordinary-stage/standard-native integration. All rights, linked closure, release and native authority remain false. Current product proof NOT_RUN.

Parent reopens the same canonical exact VC archive under its own no-write/delete held identity, rehashes it against the observed whole archive, and deterministically replays both exact linker indexes and short import bytes to reject forged member offsets/digests. The PE proof requires actual unbound INT and IAT values equal for each named runtime import and the terminating zero; MAP __imp_ address remains exact. Path-bearing relative critical operands are rejected rather than guessed (including DEFAULTLIB/WHOLEARCHIVE); literal bare names use only actual search inputs. No generic search semantics or linked completeness claim.

### Separate ordinary-token candidate stage proof (source-only)

Actual v6 restricted token stage parent access remains a NONPASS (four parent masks 0x1200af, 0x1200af, 0x1200af, 0x1200ad); the existing common/restricted native plan and raw receipts are untouched. The separate ordinary plan records those original common blockers byte-for-byte and requires a new ordinary-token physical stage gate; only the nonstage common blockers drive this lane before its own actual stage proof. Replaying the exact retained run 52766896137 v6 graph/producer bytes keeps all three original common blockers, leaves the separate ordinary status unverified and retains the two FH4/linked-material blockers; it is not new native admission. The source-executable tests do not load the candidate and retain their independent scope. No rights/link closure/release waiver.

For each future ordinary foreign case, after the actual CPWL child is created suspended and placed in its exact owned Job but **before resume**, parent opens the actual child primary token QUERY|DUPLICATE, verifies it is the same independently observed fresh standard token (not original LogonUser token), derives matching ordinary impersonation effective state, holds exact candidate/bundle/plan/source proof files, each owned ancestor and external ancestors, records actual AccessCheck masks and physical IDs plus same-token nonmutating open/read/identity and normalized same-handle after revert. All owned scope (including nonce work root) must be exact read/execute/no write/delete; externally owned ancestors must allow traversal and no deletion/DELETE_CHILD/WRITE_DAC/WRITE_OWNER, with actual masks and readonly observed booleans retained, never represented as readonly merely because traversable. No original ACL edit or privilege adjustment. Actual parent rechecks same primary token and identical stage observation after exact natural root/conhost drain; child independently derives the current primary token, verifies exact matching held stage proof digest before LoadLibrary or search changes, and rechecks after fixture. New typed claim/result schema2 and pending foreign schema6 bind parent raw sanitized stage rows, actual root token-state digest, candidate/bundle hashes+sizes, plan/source observation hashes, child proof digest and parent post-drain recheck. No prior foreign actual receipt exists. Unknown or mismatch fails and cannot represent success. No actual execution or push from this source-only stage correction; link format evidence must still be resolved separately before any new producer run.

### Cohesive prospective current standard-native plan

The reviewed ordinary-stage source is semantically replayed onto the actual tiny-format source. The v6 common candidate's exact historical blocker list remains unchanged. In the separate current standard candidate plan only, the actual held MAP/PE/VC proof, parent-replayed raw inputs and exact canonical producer/direct-link/linked-observation digest and current run/head/tree bind the two obsolete link blockers: DIRECT_FH4_CAUSAL_PROOF only when actual verified guard/FH4 proof has zero legacy causal rows; LINKED_MATERIAL_OBSERVATION only when actual legacy Loaded/unparsed are both zero and not truncated. Any other original blocker remains, including signature/runtime. The separate ordinary gate never claims current stage verified; fresh suspended same-token stage proof is mandatory before each actual foreign fixture. Source-only compile/27/WARP fixture and candidate foreign3 remain independent. The later same-job foreign caller reopens actual held locator stdout, exact pinned link executable/VC import archive, sidecar, raw MAP, raw PE and dumpbin, and recomputes the identical bound plan before any foreign scope. The new map verifier is part of the exact staged candidate-only source inventory, with no new loaded modules. This final source contract leaves all linked closure/rights/relink/package/release/default/retention authority false. Current full product proof NOT_RUN.

### Actual standard native run 52809009129: v6 completed, source scope NONPASS

Actual fresh standard layout passed the official step, and this exact producer completed same-source CLI, held root DLL/link/MAP, object/archive FH4, actual PE INT and dumpbin, headers 3/3. Official job failure at source line 1623 was CPython UnboundLocalError on ExitStack because a function-local restricted-branch import shadowed the module global. The actual standard branch reached its source holding block after map binding/current plan write, but the exact plan/sidecar was not uploaded, and no source27/WARP or foreign fixture ran. The original v6 bytes, official full log and artifact identity are separately retained; sanitized precise failure reference is windows-0111-standard-native-actual-nonpass-52809009129.json. No retroactive MAP receipt or native pass. Actual layout and v6 metadata were the only two artifacts; current-ref Actions cache count was zero and setup explicitly had cache false; no reusable immutable product build was retained.

The correction removes only that conditional import, checks actual CPython branch scope/disassembly, and marks a canonical bounded private-path-screened plan metadata file ready after its actual write. The existing workflow uploads plan-only metadata on source-evidence nonpass if and only if the standard plan was validated and written and the normal source artifact is not ready. No duplicate on success, no candidate binary/raw map or logs, no execution success/rights/package/release/retention grant. Current corrected hosted source/native remains NOT_RUN.


### Separate source-test compile diagnostic (dormant)

Actual run 52821857344/job 163509347134 at recipe 6fab981d/tree 76bf31d2
retained the current v6 product observation and current MAP plan (artifact
18273379940). The exact two sanitized raw members above are preserved
byte-for-byte. The ordinary-stage authority remains false; source fixture
compilation was NONPASS at source-test-executable-compile; source execution
and foreign cases were NOT_RUN. No raw child Cargo diagnostics were captured,
so the cause is unknown. No raw CLI/DLL, reusable build target or Actions
cache was retained.

The separate default-false source compile diagnostic is not a producer or
native-mode fallback. It requires an independent exact policy pin before
setup; it verifies the same source, lock, graph, toolchain, release profile
and crate/features, observes exact Cargo pkgid first, then attempts only one
locked/offline release lib-test compile (--no-run) in a fresh private owned
Job with cold 3600s/child 3500s absolute bounds. It retains sanitized
compiler-message code/size/digest, raw stream digests/counts, root exit and
actual Job/EOF status, and if successful independently re-parses the
unique source-test PE without executing it. No CLI or product DLL build,
candidate load, test execution, raw executable upload, rights, or release.
The exact Cargo package URI accepts only the canonical same workspace crate
and compact #0.11.1 or explicit #nsh-platform-windows@0.11.1. This source
correction is not proof of the historical failure cause.


Actual separate source diagnostic 52837969183/job 163564016225
(recipe 515acdcf/tree a9c69640) retained a genuine compile-only subresult:
compact Cargo pkgid, real Cargo exit0 and build-finished true, zero compiler
errors, exact observed test executable 56,251,904B, root0 and natural
owned Job 848/0, both EOF and outer stderr empty, independently matched
post-drain stream summaries. Overall receipt remains NONPASS after compile
at source-compile-owned-job; the exact raw metadata is retained byte-exact.
The remaining held-input close, stream/PE postflight and source attestation
substage was not identified by that historical receipt. No raw executable
or actual test execution was retained. Future finite substage progress and
fixed reason classification distinguish these without inventing a cause or
publishing arbitrary exception/path text.


### Prospective same-job source-first standard-native gate (dormant)

Only the exact separately pinned standard-native source-first role may
compile the source lib-test once before CLI/DLL production, using the actual
same-job layout external step, exact locked graph, seven held build tools and
real pinned linker, target/release/features and ordinary isolated work root.
The earlier native/source-only policies are not substitutes for this separate
admission. A failed pre-source gate exports only bounded sanitized diagnostics
and prevents product Cargo. A successful gate independently rechecks actual
drained streams, PE32+ imports (existing source-only allowlist), source
attestation and the live exact executable plus its owned target ancestors.
A live no-delete lease remains held through product work. Existing current
product direct MAP, ordinary-token, source fixture and foreign ABI gates are
unchanged; the later source execution revalidates this exact live file and
receipt against the actual same-run plan, and never invokes a second Cargo test
compile. New standard source evidence schema 2 binds this receipt; historical
schema 1 stays readable, and the old restricted source route remains distinct.
No native or product test runs before the existing native grants; no raw
binaries, rights, release, retention or product UI authority. The prospective
full standard-native job has 150 minutes total (all other modes remain 90)
and the source compile retains its own 3600-second Job/3500-second child cap.


Actual source-first standard-native run 52848542609/job 163600114358 at
recipe 1c68c240/tree ca328725 retained real compact pkgid, Cargo exit0,
build-finished true, no compiler errors, test executable 56,250,880B,
natural owned Job845/0, EOFs and matching independent drained streams.
Held input release, retained stream recheck, artifact reparse and actual
EXE hold passed. Overall NONPASS at source-compile-executable-pe under
the old combined invalid-name/candidate-import/duplicate-name predicate.
No product CLI/DLL, source execution or foreign test ran; no raw PE was
retained. The historical receipt remains byte-exact.

Microsoft's PE/COFF format describes one import directory entry per referenced
DLL (https://learn.microsoft.com/en-us/windows/win32/debug/pe-format). There is
no unconditional duplicate-descriptor exception in that documented contract.
The prospective diagnostic retains existing strict rejection of malformed or
candidate names and duplicates, reports descriptor index, bounded name size
and SHA-256, numeric descriptor fields, and only exact existing reviewed
system-name vocabulary (unknown names are never exported raw). It does not
claim an IAT or descriptor-overlap proof or infer which old predicate fired.


Actual isolated descriptor run 52857327226/job 163629817405 at db35e02e/
7e5b31f3 retained actual Cargo exit0 and build-finished true; root0,
natural Job847/0, both EOF, held actual test executable 56,251,904B.
Overall strict PE NONPASS: 49 terminated import descriptors, 44 known
first occurrences, 2 exact case-alias duplicates and 3 unreviewed names,
zero invalid names or candidate-library imports. Name-byte SHA comparisons:
descriptor 0 KERNEL32.dll / 35 kernel32.dll; descriptor 10
advapi32.dll / 39 ADVAPI32.dll. The three public candidate names match
exact historical name length and SHA: descriptor 28 oleacc.dll, 33
propsys.dll, 48 api-ms-win-crt-locale-l1-1-0.dll. They are NOT admitted
module identities. No raw test PE, runtime test or native load was retained.

Microsoft describes case-independent mapped module lookup
(https://learn.microsoft.com/windows/win32/api/libloaderapi/nf-libloaderapi-getmodulehandlew)
and distinct loaded/known DLL search rules
(https://learn.microsoft.com/windows/win32/dlls/dynamic-link-library-search-order).
The static PE format still describes one descriptor per referenced DLL.
No duplicate acceptance is granted by this prospective diagnostic. The full
bounded all-descriptor static check requires exact unbound AMD64 64-bit INT
and IAT entries including terminal zero, valid ordinal/name bounds, unique
nonoverlapping virtual/raw table slots and nonoverlap with name data, exact
two observed case aliases only, and finite symbol/table digests. Its success
would be a static observation, not a runtime or module trust result.

Existing exact locked public windows 0.62.2 registry archive
527fadee13e0c05939a6a05d5bd6eec6cd2e3dbd648b9f8e447c6518133d8580
contains 17 oleacc.dll link declarations in Win32/UI/Accessibility and 65
propsys.dll declarations in UI/Shell/PropertiesSystem; windows-sys 0.61.2
archive ae137229bcbd6cdf0f7b80a31df61766145077ddf49416a728b02cb3921ff3fc
contains corresponding 17/65 declarations. Exact windows-link 0.2.1 archive
f0805222e57f7521d6a62e36fa9163bc891acd422f971defe97d64e70d0a4fe5
src/lib.rs ca9cf5a2a97cf72d855c677c936355b6d29e41682e5abfa505f28b3d216b5333
contains raw-dylib +verbatim link declarations. These are source
correspondences, not actual causality. Official accessibility library
(https://learn.microsoft.com/en-us/windows/win32/winauto/header-and-lib-files),
property-system DLL (https://learn.microsoft.com/en-us/windows/win32/api/propsys/nf-propsys-psgetpropertysystem),
and Universal CRT contracts (https://learn.microsoft.com/cpp/windows/universal-crt-deployment)
establish public roles, not current-host module trust.

The next proposed isolated metadata + source-only diagnostic is dormant.
Before Cargo, exact same-host canonical held AMD64 kernelbase/ucrtbase bytes
and coherent signature projections must match existing independently reviewed
host pins. Direct new oleacc/propsys are read only, held/signed candidate
observations with same known signer-root SHA, no standard-child access or
trust grant. Microsoft distinguishes API-set names from physical files; use
only the documented IsApiSetImplemented/GetApiSetModuleBaseName query
(https://learn.microsoft.com/en-us/windows/win32/api/apiquery2/nf-apiquery2-getapisetmodulebasename).
This permits exactly the System32 API-query helper contract
api-ms-win-core-apiquery-l2-1-1.dll, bound to the known verified already mapped
kernelbase backing, direct checked export addresses, exact locale contract
query and checked FreeLibrary. No target DLL load, target export lookup,
undocumented PEB/schema parsing, fallback, or generic helper. If unsupported,
ambiguous or noncoherent, fail before Cargo and retain a finite metadata
receipt. Even a successful host-base-name lookup does not establish target
loading or exports. Both diagnostic and full native activation slots remain
hard false until new exact review; only isolated role can be considered next.

### Isolated static source import diagnostic after API-set query unavailability

Actual hosted attempt 52867662481 stopped before Cargo: four held signed System32 module rows observed; documented query provider mapped to known kernelbase and released, but locale query returned E_NOTIMPL (0x80004001), no host name. The exact sanitized NONPASS receipt is preserved. A separate isolated compile-only policy may reobserve the four exact pinned files, carry the historical query as NOT_IMPLEMENTED with no current mapping, and continue static PE import/thunk diagnostics. No API-set query repeat, target load, duplicate acceptance, runtime mapping/trust, ordinary child access, native or release authority. An actual runtime mapping needs separately reviewed documented proof; static on-disk schema, if independently supported, would not itself be runtime proof.

### Dormant exact source PE structural qualification and separate locale loader scope

Actual 52870602348 retained a complete static proof (49 descriptors, 612 named imports, no ordinals, disjoint INT/IAT, exact two case-alias pairs, 5288-byte complete IAT), while the original strict parser intentionally returned PE_DUPLICATE_NAME. The immutable receipt is not a runtime execution result. Prospective static-only qualification must recompute from the current held PE, retain exactly the reviewed ordered descriptor/name/classification/duplicate and per-descriptor symbol projection, and check current raw/virtual table ranges and IAT coverage independently. RVA/offsets can move, not the semantic projection. Candidate system names remain explicit; no native trust or test admission. The new helper is dormant and not called by the existing compile or native path.

The failed documented metadata query is not retried. Microsoft documents API-set loader resolution and explicit LoadLibrary/LoadLibraryEx roles: https://learn.microsoft.com/windows/win32/apiindex/windows-apisets ; https://learn.microsoft.com/windows/win32/apiindex/api-set-loader-operation ; https://learn.microsoft.com/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw . A separate dormant locale-only mode is proposed within the existing workflow, with all other actual modes false. It needs explicit shared CPWL admission, exact source/manifest pins, typed private claim and result capture, fresh ordinary-user CPWL child and existing ownership, exact bounded Job and independent official caller proof. Never activate the old CPAS route or full native mode just to use a shared helper. The adapter must receive actual child token and mapped inventory callbacks tied to that owned scope, with held signed canonical ucrtbase.dll already mapped. Only LoadLibraryExW of the exact locale contract using SYSTEM32 is proposed; returned HMODULE must equal this already mapped host, verified canonical/NT backing, inventory/token equal before/during/after, FreeLibrary exactly the acquired reference. A failed/unexpected lookup remains nonpass. Microsoft loader semantics allow an unexpected OS module to initialize before return; this would be a separate synthetic loader observation, not metadata-only or a promise of zero initialization. No export calls or target fixture/product code. A static signed schema cannot substitute actual runtime mapping. Separate exact source integration and admission review are required; neither new helper has an actual caller or workflow input in this tranche.

The subsequent dormant integration introduces an exclusive default-false locale-loader input in the existing workflow. Full-native input is false; only the separately admitted locale caller sets an internal native-layout context within its process and exact CPWL child. No Rust setup, Cargo, product, source fixture, or foreign series. The typed owned-file payload binds the exact ordinary baseline plus locale-loader result, current known UCRT physical backing, baseline token and module subset, root0 exact two owned natural exits and cleanup. Dedicated finite child exits 139-148 describe failure only. The shared CPWL proposal remains byte-exact historical; old material validation intentionally rejects the new CPWL source hash, while a separate locale-only gate binds exactly that reviewed changed shared file and all other old policy fields. New admission is None until independent review. No broader native or old harmless repeat admission is implied.

Actual locale attempt 52881565993 stopped in owned capture after child resume; no root exit/member/typed result, observed total2/active0 only during cleanup and cleanup remained unverified. No knowledge of whether LoadLibrary was reached. Exact sanitized NONPASS retained. Revised dormant locale-only diagnostics keep the existing 30s absolute Job cap and original strict drain/cleanup requirements. They record first bounded capture phase, last held result size, elapsed, and independent before/after cleanup root exit and finite completion counts, never promote diagnostic exit to natural drain or authority. Existing reserved child phase codes are decoded only from an owned root observed before force or without any force. The child baseline checks exact current token/profile/UI/source/material once, then uses the same direct current-token row validation and complete held module census before/during/after the exact system loader call. No repeated full baseline projection in the hot path, no new permissions or timeout. A fresh independently reviewed literal is required; previous admission is retired.
