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
