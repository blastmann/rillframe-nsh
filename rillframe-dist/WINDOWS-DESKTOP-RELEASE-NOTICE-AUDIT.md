# Windows desktop distribution notice evidence (unreleased)

Baseline: public manual Windows dry-run 49813691376 (attempt 1); exact public recipe
7d0e296c8eb62c17d8f2e418e1478abf9b80f09a and engine source
4373ac78b82c41bd564884b4e43adb7fa4c51ec2. The run succeeded and uploaded no files;
it cannot be promoted. The working-tree procedures here only collect evidence.

* Audit the unchanged engine tree with the existing pinned Windows Rust toolchain:
  `python rillframe-dist/audit-windows-counted-license-bom.py ENGINE_CHECKOUT BOM.json`.
* Review the recipe's exact source/features and provision a scratch cache containing
  matching Cargo archive bytes as CACHE/NAME-VERSION.crate and official reference text
  bytes as CACHE/references/NAME-VERSION/PATH. Obtain reference texts from the exact
  GitHub repository, Git revision and path in windows-desktop-notice-refs.json,
  not the default branch or a neighboring package's license. The verifier requires
  the metadata embedded in each lock-verified archive, exact Git blob SHA-1 identity
  and independently recorded SHA-256/size. Windows reparse files are refused.
* `python rillframe-dist/check-windows-desktop-notices.py BOM.json CACHE REPORT.json --require-closed`
  writes an auditable inventory and exits nonzero until full release evidence has been
  implemented and reviewed; it does not publish or package anything. Both the original
  scanner and reference verifier have targeted tests.

Exact Cargo graph: 443 packages (418 in the normal-edge traversal, 25 additional
build-edge; this classifies Cargo edges, not link membership). Ten workspace licenses
and 414 exact registry archives had corresponding notice candidates. This patch
supplies 16 additional exact upstream references; three packages remain without
reviewed complete notice payloads:

| Dependency | Exact authority reviewed | Why still open |
|---|---|---|
| crc32c 0.6.8 | zowens/crc32c 254a861f7cc71bfe455e86f0e1d86e3c83c33390 | README/manifest dual-license declaration only, plus Mark Adler-derived source references zlib.h; establish provenance and obligations before selecting replacement or exact source/license evidence. |
| hexf-parse 0.2.1 | lifthrasiir/hexf 4225763d744183d720f575ae96d04161b4d08ea0 | Exact manifest CC0 declaration only. Assess exact authoritative CC0 legal text and applicability under reviewed distribution policy; no inferred notice. |
| mac 0.1.1 | reem/rust-mac tag 0.1.1 at 66afc663b68a65633ea165c742b5a9c6734581c2 | README author and dual-license declaration, no terms shipped in tree/crate. Determine defensible exact evidence or upgrade html5ever/tendril stack in a separate tested change. |

QuickJS's Windows C compile lists libregexp.c, libunicode.c, quickjs.c and dtoa.c,
plus its reviewed patch set; the verified quickjs/LICENSE notice is distinct
from the Longbridge rquickjs root MIT text now confirmed for the core and macro.
The Windows branch doesn't compile WASI SDK/libc. Treat QuickJS standard-library
license notices and generated metadata separately from Cargo package membership.
WGL's glutin_wgl_sys build generates both static and extension bindings from
Khronos wgl.xml (verified locked source SHA-256
41e0a2182217b099b1628757956cb103cea9660e830f4d2f9fa07bf3a3679feb). Include
Khronos copyright/Apache notice and relevant generator attribution; build-only
Cargo status cannot exempt generated output.

The local exact release DLL audit (not hosted output) used MSVC dumpbin to
inventory direct PE imports. Only Windows system/API-set names plus VCRUNTIME140.dll
appeared, including Direct3D/D2D, Media Foundation, XAudio 2.8 and OpenGL. This
does not cover LoadLibrary or every linked native/static input. No MSVC
redistributable or app MPV/FFmpeg files may be copied into this public DLL archive.
Later packaging must declare its Windows runtime prerequisite rather than silently
require the developer environment.

The KaTeX font pack source keeps its exact SIL OFL and copyright text together;
review target features/link output before treating the license as distributable
closure. The LLRT type-text input tree pins awslabs/llrt
d9fd873e793c6551c5d92b2e31480f3279e3cd8d and its Apache source text; it is
included in the declarations generator, so verify actual output/embedded use
rather than assuming source assets do or do not link. Ring and zstd static
native source inventories, any emitted generated/native/data inputs, declared
obligations, exact final PE imports, release build receipt/attestations and
release artifact notices still need accountable closure. No legal conclusion
or official-release eligibility is asserted.

## Reversible compatible CRC patch after the baseline

Unpushed source-only candidate a8ebc8452 (parent 4373ac78) changes just two
Cargo.lock lines. In separate Cargo storage the Windows 418/443 graph has
exactly one substitution: crc32c 0.6.8 to 0.6.9, still reached from
quickjs-jit-stdlib. Official unyanked 0.6.9 crate matches SHA-256
7f132a176423ee852e8f0a35d43088d1850966b50745be818a88b76f64b1c6cb and published
VCS commit 3098a6edd7b1cb28198e3048889907b7160043e4; its attributable terms are
LICENSE-APACHE cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30
and LICENSE-MIT 10ee639af58890becf8c0751984e576cf6ef7d3f619cbfc47603d7be5eb77e01
(SHA-256). An independent x64 optimized Rust foreign-caller test against each
exact version matched known CRC-32C 0xe3069283, incremental writes and all split
combine positions across four vectors. This is not an NSH DLL rebuild.

The new project terms do not remove the Zlib-derived combine.rs attribution
obligation. Close that record separately, or verify and review precisely which
code the final linker retained; do not infer omission from one caller. Current
reference lock intentionally belongs to the reviewed baseline. Change its
source identity/record set and build anew for a future output, rather than
relabel the earlier dry-run or treat an old graph's evidence as the new graph.

## Exact declaration and third-party reference evidence for policy review

These are evidence additions, not a claim that a sufficient distribution policy
has been approved. Preserve the original attributable files with the canonical
terms; never substitute a guessed copyright owner.

* **hexf-parse 0.2.1:** the lock-verified publisher archive
  dfa686283ad6dd069f105e5ab091b04c62850d3e4cf5d67debad1933f55023df
  explicitly declares CC0-1.0 in both Cargo.toml
  dd7274968556f3f3309df5615d94437ec4e4823777cc440f91177b2170cbe2a7
  and original manifest 4a56dbdbc12054fd33b7a2634a45cbbe6fe12f5e6f4081002cbfa527f7220c70.
  Its published VCS identity is 4225763d744183d720f575ae96d04161b4d08ea0.
  The Creative Commons official CC0 1.0 legal text at
  https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt
  has SHA-256 a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499.
  Proposed preservation: include the original declaration plus the canonical
  text with its separate origin. No stand-alone upstream NOTICE appeared in
  the locked archive or exact Git tree.
* **mac 0.1.1:** locked archive
  c41e0c4fef86961ac6d6f8a82609f55f31b05e4fce149ac5710e439df7619ba4
  predates Cargo VCS metadata, but all 12 upstream regular Git blobs from
  release tag 0.1.1 (66afc663b68a65633ea165c742b5a9c6734581c2) match the .crate
  including every Rust file, Cargo.toml and README.md. The README attributes
  primary authorship to Jonathan Reem and explicitly declares dual
  MIT/Apache-2.0. Its SHA-256 is
  8edb7a912d295acf1e1cfeafdd19a6813a63b301c7bbfda3c67f65509bd8d8cc.
  The Apache Software Foundation's canonical text at
  https://www.apache.org/licenses/LICENSE-2.0.txt has SHA-256
  cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30.
  Proposed review: select one stated licensing option (Apache-2.0) and preserve
  original declaration/author alongside official text; the exact archive and
  commit carry no separate NOTICE/COPYING or dated copyright line to invent.
* **crc32c's Zlib derivative:** crc32c upstream added include-file references in
  93e252258b0353ca9b01df76ce3dc9529760b958 (2022-01-13). The locked Rust source
  explicitly labels its changed polynomial and identifies Mark Adler's crc32.c,
  but links an unpinned Zlib master URL. The exact original code cited by
  header is corroborated by byte-identical crc32.c in Zlib 1.2.9 commit
  2fa463bacfff79181df1a5270fb67cc679a53e71 and 1.2.11 commit
  cacf7f1d4e3d44d871b605da3b647f07d718623f (identical SHA-256
  a04af273e83ecc351bf3794974ab2098d8d960df4044b7b44734c41443ee26d0;
  exact Mark Adler copyright years and GF(2) combine implementation match).
  Their zlib.h files contain the official original redistribution notice;
  exact SHA-256 respectively f449530dc4cf182ab7acdaa4138e3cf8be6a9f1a7eaa7b7baf562c0e4f69af66
  and 4ddc82b4af931ab55f44d977bde81bfbc4151b5dcdccc03142831a301b5ec3c8.
  Proposed review: preserve exact derivative notice, label altered translation,
  and include the author-attributable original notice text/exact historical
  references. Header version and copyright end year vary; do not assert the
  Rust author specified which tag was copied. No proof of exact linked
  omission, independent of the normal-edge graph.

## Native output cross-check

Actual pre-pin local DLL SHA-256
c9eec9fca7fdc3b4164129180b9dfff7ee5b77fb1fde35962a0db6bd9e75b467
reports NotSigned under Windows Authenticode. Standalone public DLL identity
uses exact hosted provenance and hash; authentic signed MSIX is a separate
app-side hard gate. Local build outputs and emitted cargo:rustc-link-lib
records identify these integration archives (not proof every member links):

* QuickJS static quickjs.lib SHA-256 5a9179974558c887e73de8435c642f71416f8859fa2aa99a311454dd3952cd02.
  The sys crate's verified embedded quickjs/LICENSE is not the license for
  its Rust glue/patches. The exact Longbridge rquickjs root MIT license is
  also now bound to the sys crate's own .cargo_vcs_info identity (17 exact
  reference records, of which 16 filled empty notices).
* Ring main ring_core_0_17_14_.lib SHA-256
  1fa5748b916382bab76a3ebb2f269065a30a3c67b7acea1dd73bd95b4c5535e2;
  emitted link directives also list __test.lib SHA-256
  12955b128149ce47b4ce4b55dfbcee76a944fe4d84cfcea72c8909d94f1a9f78.
  Do not infer __test object contribution from link directive alone.
  Retain verified ring root terms, LICENSE-BoringSSL, LICENSE-other-bits
  and explicit Fiat/once_cell paths in the review output. Exact new
  linker/map evidence must classify any test-only object/link usage.
* Zstd static zstd.lib SHA-256 a0d8506fd8c9929d435093d5ee298f67fbefeb15b76db4f15020ca17638a66d2.
  Preserve verified root binding notices and the upstream zstd/COPYING and
  zstd/LICENSE original texts for reviewer selection under the upstream
  dual-license choice; no claim about obligations from build metadata.
* Normal/build feature tree for the exact Windows producer does not enable
  nsh-base/math, hence the feature-gated KaTeX font pack is not compiled
  through that input. The Pacifico literals in Windows source are test-only.
  LLRT Rust API declarations are not at the same cfg gate; retain their
  previously pinned text/Apache origin conservatively rather than assume
  LTO drops the type text. Exclude example/testing font files from ZIP.
* Windows import archives appear from OS bindings; direct imports identified
  earlier do not expose unrelated media_runtime artifacts and don't prove
  dynamic-library usage. Final stable workflow must repeat dependency
  inspection on exact bytes submitted to attestation.

## Stable recipe registration draft (dry-run-only)

Local builder uses exact new post-CRC-public-only source commit a8ebc8452,
tree 49ce52c5, Cargo lock 1c2566cf… and all nine recorded Windows features.
Proposed source ref `refs/heads/codex/windows-desktop-release-source-r1` is
not pushed. A future approved workflow checks origin's exact fetched ref
and requires GitHub-hosted, public repo/main, named workflow path, pinned
recipe HEAD and **attempt 1**. It compiles only synthetic fixtures with the
exact r4 compiler as a tool (not an output input); no earlier candidate
ZIP is consumed. Desktop transport and D3D11 tests run on the newly built DLL.

The driver records an independent PE import/export audit and an exact final
MSVC link map in the scratch directory. Direct imports are compared to the
reviewed DLL baseline; no delay imports, forwarded exports or additional export
names are accepted. The link map can contain sensitive build paths and is not
a distributable member. Dynamic loading and per-package obligations remain
separate review topics.

The checked-in review-policy file is deliberately absent. The workflow
has no upload action, no attestation or Release write permissions, and no
produce-on-input switch. It invokes only the builders/tests and logs a
limited digest/import report. A future change to stage an official receipt
must separately prove exact policy+BOM+notices and must be authorized for
the workflow/exact source ref/upload/attestation. The package schema already
matches the independent promoter; its synthetic tests never produce a
promotable input. Whenever enabled in a future authorized update, attest
both the exact ZIP and its receipt as two SHA-256 subjects from the official
workflow and expose the exact four named output files, not its scratch tree.
Do not create fake reviewed policy, use this run as an official input, or
write artifact data merely to confirm the producer.

Local executable proof commands:
`python -B rillframe-dist/test-build-windows-desktop-release.py` (schema,
ZIP/receipt exactness, policy, graph, trust failure paths);
`python -B rillframe-dist/build-windows-desktop-release.py --offline --out NEW_DIRECTORY --compiler EXACT_R4_CLI`
with Rust 1.99.1 and an already restored isolated registry. That builds the
new DLL, invokes both checks, and stays dry-run-only.

Local exact post-CRC Cargo review entry:
`python -B rillframe-dist/stage-windows-desktop-notice-review.py CARGO_REVIEW.json CARGO_REGISTRY_CACHE REFERENCE_CACHE EXACT_WORKSPACE_LICENSE FRESH_OUTPUT`.
It creates a separate review index, never an official BOM or approved policy.
Post-pin verification covered 443 package records and staged 837 hash-verified
candidate texts (including additive upstream references and build-only texts).
Only mac/hexf have no exact package-native terms in that index; see separately
verified declaration/canonical source bindings above. The corpus is raw review
material, not a claim every alternative license should be distributed.

The optional `--declarations REFERENCE_DIRECTORY` stages seven exact review
evidence texts (publisher originals and separately authoritative terms for
hexf/mac; derivative original plus two historical Zlib headers for CRC).
They are intentionally classified `requires-specific-policy-review`, not
treated as silently resolved package-native notices. Verified index SHA-256
2ed8ccd79206de5e9f15d14e81b8f3621ce094aa212c25172ef89eb4a801173a covers
all 443 graph entries and these supplemental review records, not legal approval.

## Fresh local native evidence

The a8ebc8452 post-CRC DLL compiled from a fresh isolated directory in
7m07s, exact SHA-256
1880dff6699395e177bce49cb357850561102bee185611413328f29274bdf892 (46,075,904
bytes), and independently passed the packaged JS round-trip, event,
bounds, owner and retire assertions. The PE verifier observed three
exact named exports and 42 normalized unique normal imports, zero delay imports and
no forwarded exports. The local link-map SHA-256 was
c08126f818ae7bb59f60f0f9deae208c67179bcb9efbaf640b0d9aca4008c814.
Actual map lines corroborate retained QuickJS, zstd, ring x64 functions
and WGL plus the crc32c architecture-specific checksum and stdlib
hasher. No explicit crc32c_combine, gf2_matrix, KaTeX, Pacifico or ring
test archive symbols were observed; a missing symbol is not a formal
absence proof under compiler optimization, and does not waive licensing
review. The raw map remains private to the isolated local run.

The full isolated local dry run then finished with exit 0. The pinned native
D3D11 owner/device lease test built in 4m31s and passed 1/1 (0.30s test).
Review-only evidence was emitted, no release receipt or ZIP because the
reviewed policy is absent, and no hosting operation was attempted.
The producer/promoter format was also checked independently in local WSL:
the producer emitted an outer fixture containing a deliberately
nonfunctional synthetic engine, and the promoter's policy/data parser
accepted exactly that schema only. This proves parser interoperability,
not hosted authentication or publish authorization. Receipt sourceRef is
the main invocation ref, while the separate checked engine ref is pinned
and represented by exact sourceRevision, sourceTree and cargoLockSha256.

## Local path-disclosure blocker and normalization follow-up

The first locally built proof at SHA-256 1880dff6… is not a distributable
DLL. The path scanner rejected 1020 ASCII private-tree marker occurrences
from mixed Rust remaps and five UTF-16 native-source paths, with no raw
local paths emitted. The five native diagnostics correspond to QuickJS's
quickjs.c, libregexp.c, libunicode.c, dtoa.c and included cutils.h.
This does not invalidate the synthetic ABI behavior tested earlier.

The producer now computes both separator variants and drive-letter case
variants. Rust's last matching prefix wins, so order broad-to-specific.
Microsoft C compiler takes the first matching prefix, so order
specific-to-broad. Native CL needs /experimental:deterministic before
/pathmap; without it, the actual compiler warns and ignores /pathmap,
and wide assert diagnostics leak generated OUT_DIR paths. QuickJS
overwrites CFLAGS internally, so use CL itself for native mapping. Use
linker /Brepro and a generic basename for the alternate PDB reference.
Diagnostics retain the relative file and line, rather than stripping
them or rewriting the already-built DLL.

For hosted verification, require the actual GitHub workspace, contained
runner scratch build roots, and a dedicated runner scratch Cargo home.
The generic ASCII/UTF16LE scanner checks both alignments, Windows
user/hosted workspace patterns and exact current runtime path signals.
It logs only marker classes/counts. Any match stops before packaging
or attestation. A fixed naming scheme does not waive this verification.

Independent non-Cargo MSVC probes confirmed ignored /pathmap without
deterministic mode, correct precedence, and identical native fixture
DLLs built in two distinct directories with spaces (SHA-256
fa819cabaf9cbbc53f0dce09d293aab12c29a4894148d7f3384950596f37a4fd). Both narrow
and wide diagnostics returned the same normalized source filename.
Rust MIR compiler probes separately confirmed remap order. Seven
synthetic disclosure tests passed. The full NSH fix still needs fresh
hosted verification; these focused probes are not a promise that its
full build will be byte-identical across different runner images or SDKs.

Compiler references: https://learn.microsoft.com/en-us/cpp/build/reference/cl-environment-variables
and https://blog.llvm.org/2019/11/deterministic-builds-with-clang-and-lld.html
(operational behavior above verified with the actual Microsoft toolchain).

The focused MSVC probe was also applied to all four exact generated QuickJS
C files from the earlier isolated compiler output. The private path
occurrence counts fell from 142/11/7/8 to zero; that many equivalent
normalized native diagnostic filenames were kept. This probe did not
invoke Cargo or alter any existing object or DLL.

Full normalized post-pin x64 proof subsequently completed with exit 0.
Exact source remains a8ebc845274f0780a5138e8e693568ec8ee54648. The fresh
DLL (46,018,560 bytes) had SHA-256
ae47039955712b75606fa7b9bb8d838a4f2f53c22e59bcf0a2f5745990006edf and its
local linker map (not shipped) had SHA-256
c32bcfb9d5c880f467128973d6c74fe827b9e454ccfec2b9aed20371653b632b.
The active stage and an independent repeat scanned that DLL without any
of the known workspace disclosures; five normalized UTF-16 C diagnostic
locations remained intact. Both the foreign generic bridge/lifecycle
check and native counted D3D11 device-lease test (1/1) passed. The PE
still had exactly three named exports, 42 normalized unique imports,
no forwarded exports and no delay-load imports. The
compiled DLL was not signed; Authenticode for the final app package is
a separate release consumer gate. The exact Windows Cargo graph was
418 normal-edge and 443 normal/build-edge packages as expected.

This is local producer verification, not GitHub provenance or an
official release package. Reviewed policy was still absent so no input
ZIP or attestation receipt was created, and no bytes were uploaded.

## Cold hosted metadata cache correction

The pre-normalization Windows dry run
https://github.com/blastmann/rillframe-nsh/actions/runs/49827885097
(attempt 1) compiled the DLL and passed the native ABI and D3D11 lease
check, then failed on the offline Cargo inventory: its target-filtered
metadata resolution needed anstream 1.0.0, missing from the compile
cache. GitHub returned zero artifacts. It did not establish an official
release receipt; it will not be rerun to mask the problem.

Online verification now warms only the exact same locked metadata query
(target filter x86_64-pc-windows-msvc and the same feature set). The
inventory and source/archive/notice checks then execute offline, exactly
as before; an authentication or fetch failure stops the workflow rather
than falling back. Offline builds do not run the warm-up and still
require a cache provisioned for the same query. No application lock or
feature pin changed.

A local cold-cache reproduction cloned the isolated index and crate
cache except anstream, then invoked the same target-filtered query:
offline failed as reported; the exact locked online metadata warm-up
downloaded only the missing anstream archive; the offline audit then
succeeded at the same 418/443 package scope. The resulting JSON was
byte-identical to the already-warm normalized proof
(SHA-256 71dbaaefab205e1ff615c4cb4cb48c7d4b75ff8b76eebc35464524810d087b2e).
The extra archive is metadata resolution evidence, not a new linked
package. Synthetic tests prove no online preparation for an offline
audit, identical prefetch/offline target and features, and no audit
fallback after fetch/auth failure.

## Ordinary versioned Windows desktop package candidate

The release recipe now has an explicit reviewed notice policy for the exact
443-package locked graph (418 normal and 25 additional build entries), based
on the independently pinned public source and notice inventory. All declared
crate license expressions in this locked cohort are permissive. The sole
copyleft notice text in the 844-file review corpus is Zstandard's alternative
GPL COPYING; the BSD-3-Clause option is selected and the BSD terms retained.
There is no claim of exhaustive LTO per-crate link membership or redistribution
rights for MSVC/Windows SDK binaries, which are not shipped.

The exact review corpus was materialized with 433 lock-matching public registry
archives, 844 notices (4,468,294 bytes), inventory SHA256
`caca3c397f9c93ea726c6655e489235506e37559c8f0a8e8150c0fa7551a1901`,
matching every earlier package receipt and archive commitment. The final
ordinary engine package includes the exact notice candidates, except the
Zstandard unselected license and the raw CRC sources. For CRC the original
derivative attribution and zlib copyright/license blocks are included, not
the raw implementation/header; hexf-parse and mac include exact author
declarations and canonical CC0 and Apache terms respectively. In addition,
the native source notices explicitly cover KaTeX OFL 1.1 (font bundling only,
unmodified), emoji/Unicode CLDR V3 (English currency data from CLDR 49),
the vendored LLRT declarations (including the exact 72-byte upstream Apache
NOTICE at awslabs/llrt d9fd873e, SHA256
53c5c653b7164c02212717b494d8010704cf966286b5f6a6e6d185fe8d29ceaf),
and the actual WGL XML Khronos attribution
from the lock-matching khronos_api archive. Exact source/lock links and the
Windows VC runtime prerequisite are included; no private application files,
proprietary SDK/CRT binaries, raw maps, logs or source archives are shipped.

The reviewed policy and BOM contain 853 static member pins (4,296,717 bytes),
with exact policy SHA256
`9e2770ae047adb6553647e863ac22a30e37fcfc2602c813e5a1e49d504da3ab0`
and BOM SHA256
`b8e189fb566e6be6d79fa90d203669c30adb878c3cbfa8e7cd0ae3842b9c705f`.
The production collector has been executed against the exact pinned public
notice sources and existing read-only local crate cache, furnishing the same
853 hashes and both exact files without a native build.

The main-only first-attempt workflow's new default-off
`package_reviewed_desktop` input cannot be combined with review-only,
skip-native or offline modes. It builds and runs the full real native ABI
and D3D11 regression as before; verifies the exact original PE, path
disclosure, locked audit and reviewed material hashes; reuses the existing
ordinary engine ZIP builder and verifier. It uploads only the four expected
candidate files under artifact name
`nsh-windows-desktop-v1-r1-package-candidate` (intended tag
`nsh-windows-desktop-v1-r1`). A separate package-only job downloads that
same immutable artifact, rechecks the actual build's ZIP, receipt and DLL
hashes, ordinary ZIP membership, native format and exact notices, attests
only the ZIP and receipt, and rechecks those same bytes after attestation.
No extra build or artifact write permission for metadata-only runs is added.

No release is written by this workflow. A subsequent promotion must use the
exact attested candidate bytes (not a re-created local ZIP or a separate
build), confirm target tag and both subject digests, and only then create the
versioned Release. The private Rillframe consumer remains unpinned until that
actual official Release and its compatibility validation. This policy is
specific to this standalone engine source, not the external media-runtime
library or the application package.
