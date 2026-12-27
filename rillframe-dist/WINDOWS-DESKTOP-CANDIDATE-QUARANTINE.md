# Ephemeral hosted candidate-material quarantine (explicit review only)

The manual main-only Windows verification workflow exposes a default-off
`review_candidate_quarantine` input. It requires both link witness inputs, a
fresh attempt 1, and the exact full ABI and D3D owner-lease regression. No
reviewed-release packaging, skip-native or offline mode can enter this lane. It requires the evaluated historical material plan SHA,
recomputes the exact current audit/inventory and same-run link/PE/DLL identity,
including exact independent PE import/export/delay-import tables, existing
PE review JSON and actual map digest, and reacquires all 433 lock-pinned registry archives plus all 844 original,
upstream and specific-review material files in the bounded existing stage
loop. Exact per-package staged receipts must match the reviewed plan. The
workspace source tree/commit/lock, 10 manifests and three ABI headers are
verified; the full workspace source archive is not materialized.

A successful internal call assembles a deterministic material manifest and
receipt inside an exclusive `candidate-quarantine` directory under the current
owned hosted build scratch. All staged raw files are rehashed before the
quarantine is renamed into place. Before any material write the known archive,
notice, DLL, headers/workspace and metadata byte totals plus bounded remaining
receipt allowance must fit the 184 MiB aggregate cap. The exact notice budget
is charged before staging; each archive and remaining byte write is charged
before creation, and final aggregate rehash must equal the charged total.
Partial assembly is confined to an owned
temporary directory. The notice-material index retains actual original path,
origin, review path and digest mapping for subsequent independent review.
The 2 reference-only packages and native/CRT/SDK/source/relink rights remain
open. Only a bounded exact metadata receipt is uploaded at the literal
`candidate-quarantine-review-only.json` path after successful assembly; the
material manifest and raw payload directory are never uploaded. No raw source,
DLL, SDK or notice payload is approved for distribution. The hosted runner's disposal destroys the
ephemeral quarantine. The existing `--reviewed` gate and default metadata stage
remain unchanged. The assembler does not independently execute the native
regression or create a production candidate. A future publisher requires separate source/notice/right review and exact
approved artifact scope.

The preflight regenerates the exact reviewed plan (548536 bytes, pinned SHA256)
from three prior official single-JSON sanitized artifacts, validating exact
first-attempt run/head/workflow/branch, repository, ZIP and inner identity.
The token is scoped only to this preflight step. These prior artifacts expire
on 2027-01-02; the lane deliberately refuses missing, expired or drifted
material rather than assuming a durable plan. Renewing the plan requires a new
independently reviewed exact metadata acquisition, not changing an input URL
or hash in place. Hosted raw assembly and release rights remain NOT_RUN.

Native test stdout is read only through bounded available pipe data while the
root and descendants are owned by a kill-on-close Windows Job Object. The root
is assigned while suspended, before any code is allowed to run. A successful
root exit is not accepted until the owned job is empty and the pipe reaches
EOF; persistent descendants or overflow/timeouts terminate only the owned job.
No blocking reader task or raw native test stdout enters the uploaded receipt.

## Tested Cargo DLL file material

The first hosted quarantine attempt reached the assembler after successful
native regression and graph audit, then refused the ordinary single-link
material check at the exact Cargo target DLL. That run did not report the
actual file's link count or binary identity and produced no accepted upload.
The new narrow intake accepts a plain singly linked file or exactly two
hardlink names: the fixed target release DLL and the fixed release/deps DLL.
Both must hold the same native physical identity and metadata on a local
fixed NTFS volume; all ancestor directories and both filenames are held
without delete sharing, and the DLL handles disallow write sharing. Any
missing, different, relocated, reparse, extra-link or unbounded file refuses.

The actual bounded held bytes must match the native regression size/digest
and exact linked PE/map evidence. The separately created quarantine output
is an exclusive ordinary single-link snapshot of those bytes, verified by
the unchanged generic material checker. The source handles and exact digests
are rechecked before and after snapshot assembly. Only typed status/link count
is logged, not paths or native IDs, and the existing sanitized receipt/upload
boundary and all licensing/release denials remain unchanged. Actual hosted
quarantine remains NOT_RUN for this corrected source revision.

## Same-run workspace tracked-content inventory

The existing whole Windows quarantine lane now verifies all 3,906 expected
tracked regular files (81,574,825 payload bytes) in its owned post-build
worktree, against a fixed public Git listing that reconstructs the pinned
source tree. The listing is metadata, not source evidence. Each observed
file must match its exact Git blob and repeated-blob SHA-256, without text
normalization. A second complete observation after material staging must
match the first, and the worktree HEAD/tree and clean status must still
agree. No untracked files are read. The ordinary-file/path checks are for
the isolated hosted build scratch and do not attest a hostile host or prove
which bytes a compiler consumed. Executable modes are original Git metadata.

The private bounded inventory is retained and charged as another material in
the existing quarantine manifest. The same observation now also materializes
the exact verified tracked bytes as a canonical USTAR stream (original Git
mode, sorted paths, zero uid/gid/mtime and padding) compressed into one gzip
member with empty filename and zero timestamp. It uses the unchanged
184 MiB aggregate budget and a 64 MiB compressed bound plus the existing
128 MiB uncompressed bound; the compressed byte count is charged with all
other fixed material before staging. Bounded independent decompression must
match the complete original USTAR digest/count exactly, with no trailing
or concatenated members. The archived material is staged as
`workspace/source.tar.gz` and included in the final rehashed material set.
The second workspace inventory/read, native DLL, PE/map and Git checks remain
mandatory. Compression identity is exact for the observed run, not a promise
of identical gzip bytes across zlib implementations.

A source-only local checkout of the original pinned public tree verified the
same 3,906 tracked files and inventory SHA256
`5635184cdb427b80ce6e6e3f708cf1a1122bddef42c46776bafd48c42752f808`
as run 51953576583. Its USTAR stream was 84,602,880 bytes, SHA256
`3214174453b9c935a66772c3cf3bbc5716df4e1054dd53b62cf269146b476fd8`;
the compressed snapshot was 26,318,992 bytes, SHA256
`0ec0556ada8ec12b2cc75d8880b3b1aab51fb1d1091d36132da3cb1a3f6755d6`.
This is about 25.1 MiB, not the 80.7 MiB uncompressed companion; adding it
to the prior actual 110,280,327-byte material set would total 136,599,319
bytes before new metadata, well below the cap. This is capacity evidence,
not the next hosted candidate's actual same-run bound or identity.

Private manifest and receipt schema v2 records the compressed/uncompressed
sizes and hashes bound to the inventory digest; `sourceArchiveStaged` means
the private snapshot was staged, not uploaded. Public sanitized metadata
still has `fullWorkspaceSourceArchiveIncluded=false`, `rawPayloadIncluded=false`
and all existing negative distribution gates. No inventory paths, raw
archive/source/DLL/map/SDK enter any upload. Hosted runner disposal still
destroys the quarantine. The local proof does not establish the next hosted
assembly, which bytes a compiler consumed, complete corresponding source
including external/native/generated inputs, actual linked archive closure,
durable retention or relink rights. A separate approved durable handoff and
applicable source/notice/native-rights policy remain required.

## Independent verification of the successful source-archive candidate

Run the read-only operator review with a trusted, already authenticated
official GitHub CLI:

```
python -B rillframe-dist/review-windows-desktop-quarantine-pair.py
```

This review is deliberately bound to run 52033257906, job 160884537878,
attempt 1, recipe cf13aadbd9488b6e47c10ba35358c20e22e056ba. It checks the
successful native and upload steps, the exact two official artifacts
(17945669885 link and 17946261488 quarantine) and each original
transport ZIP digest, member shape, inner JSON digest and same-run
native/PE/workspace linkage. The reviewed material archive was staged,
not uploaded; its 3,906 tracked file observation and the 443-package
Cargo event cohort do not prove compiler input or linked membership.

This does not download raw materials or load the DLL. The native stdout
digest is not independent raw-log verification. The historical receipt's
18 unresolved arguments predate complete explicit search-configuration
projection and all 239,985 observed map rows lack archive origins.
Neither the source correspondence, notice policy, distribution rights,
toolchain, relink, durable raw handoff, production adoption nor publishing
gate is marked complete. Both official metadata artifacts expire on
2027-01-03; expired or drifted evidence is refused. A future independently
reviewed run must establish new exact pins, not substitute its own data.
Offline synthetic tests:

```
python -B rillframe-dist/test-review-windows-desktop-quarantine-pair.py
```
