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
